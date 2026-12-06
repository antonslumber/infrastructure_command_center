use crate::collectors::sanitize_error_message;
use crate::telemetry::{CpuMetrics, LoadAverage, LogicalCpuMetrics, MetricState};
use std::time::Instant;
use sysinfo::{CpuRefreshKind, RefreshKind, System, MINIMUM_CPU_UPDATE_INTERVAL};

/// Static CPU metadata read once at collector initialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuMetadata {
    pub model: MetricState<String>,
    pub logical_cpu_count: MetricState<u32>,
}

/// Raw CPU sample prior to normalization into [`CpuMetrics`].
#[derive(Debug, Clone, PartialEq)]
pub struct RawCpuSample {
    pub enabled: bool,
    pub sampled: bool,
    pub aggregate_percent: Option<f64>,
    pub per_core_percent: Option<Vec<f64>>,
    pub logical_cpu_count: Option<u32>,
    pub load_average: MetricState<LoadAverage>,
}

/// Stateful CPU collector that reuses a single `sysinfo::System` instance
/// across sampling intervals and enforces `sysinfo` warmup semantics.
pub struct CpuCollector {
    system: System,
    metadata: CpuMetadata,
    last_sample_at: Option<Instant>,
}

impl Default for CpuCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuCollector {
    /// Initializes the CPU collector and caches static CPU metadata (`model`, `logical_cpu_count`).
    pub fn new() -> Self {
        let mut system = System::new_with_specifics(
            RefreshKind::nothing().with_cpu(CpuRefreshKind::nothing().with_cpu_usage()),
        );
        system.refresh_cpu_list(CpuRefreshKind::nothing());

        let metadata = extract_cpu_metadata(&system);
        Self {
            system,
            metadata,
            last_sample_at: None,
        }
    }

    /// Returns static CPU metadata cached at initialization.
    pub fn metadata(&self) -> &CpuMetadata {
        &self.metadata
    }

    /// Samples aggregate and per-logical-CPU utilization for the current interval.
    ///
    /// On the first call (or if called before `MINIMUM_CPU_UPDATE_INTERVAL` has elapsed
    /// since the baseline), returns `MetricState::NotSampled` for utilization fields
    /// rather than reporting an inaccurate `0.0` startup value.
    pub fn sample(&mut self, enabled: bool) -> CpuMetrics {
        if !enabled {
            return build_cpu_metrics(RawCpuSample {
                enabled: false,
                sampled: false,
                aggregate_percent: None,
                per_core_percent: None,
                logical_cpu_count: None,
                load_average: MetricState::Disabled,
            });
        }

        let now = Instant::now();
        let logical_count = self.metadata.logical_cpu_count.measured_value().copied();
        let load_average = query_load_average();

        match self.last_sample_at {
            None => {
                self.system.refresh_cpu_usage();
                self.last_sample_at = Some(now);
                build_cpu_metrics(RawCpuSample {
                    enabled: true,
                    sampled: false,
                    aggregate_percent: None,
                    per_core_percent: None,
                    logical_cpu_count: logical_count,
                    load_average,
                })
            }
            Some(prev) if now.duration_since(prev) < MINIMUM_CPU_UPDATE_INTERVAL => {
                build_cpu_metrics(RawCpuSample {
                    enabled: true,
                    sampled: false,
                    aggregate_percent: None,
                    per_core_percent: None,
                    logical_cpu_count: logical_count,
                    load_average,
                })
            }
            Some(_) => {
                self.system.refresh_cpu_usage();
                self.last_sample_at = Some(now);

                let aggregate = f64::from(self.system.global_cpu_usage());
                let per_core: Vec<f64> = self
                    .system
                    .cpus()
                    .iter()
                    .map(|cpu| f64::from(cpu.cpu_usage()))
                    .collect();

                build_cpu_metrics(RawCpuSample {
                    enabled: true,
                    sampled: true,
                    aggregate_percent: Some(aggregate),
                    per_core_percent: if per_core.is_empty() {
                        None
                    } else {
                        Some(per_core)
                    },
                    logical_cpu_count: logical_count,
                    load_average,
                })
            }
        }
    }
}

/// Normalizes a [`RawCpuSample`] into [`CpuMetrics`] with explicit [`MetricState`] values.
pub fn build_cpu_metrics(raw: RawCpuSample) -> CpuMetrics {
    if !raw.enabled {
        return CpuMetrics {
            utilization_percent: MetricState::Disabled,
            per_core: MetricState::Disabled,
            logical_cpu_count: MetricState::Disabled,
            load_average: MetricState::Disabled,
        };
    }

    let logical_cpu_count = match raw.logical_cpu_count {
        Some(count) if count > 0 => MetricState::Measured(count),
        _ => MetricState::Unavailable {
            reason: sanitize_error_message("OS did not report logical CPU count"),
        },
    };

    if !raw.sampled {
        return CpuMetrics {
            utilization_percent: MetricState::NotSampled,
            per_core: MetricState::NotSampled,
            logical_cpu_count,
            load_average: raw.load_average,
        };
    }

    let utilization_percent = match raw.aggregate_percent {
        Some(val) => validate_cpu_percent(val),
        None => MetricState::Unavailable {
            reason: sanitize_error_message("aggregate CPU utilization unavailable"),
        },
    };

    let per_core = match raw.per_core_percent {
        Some(cores) if !cores.is_empty() => {
            let normalized = cores
                .into_iter()
                .enumerate()
                .map(|(idx, val)| LogicalCpuMetrics {
                    id: format!("cpu{idx}"),
                    utilization_percent: validate_cpu_percent(val),
                })
                .collect();
            MetricState::Measured(normalized)
        }
        Some(_) | None => MetricState::Unavailable {
            reason: sanitize_error_message("per-core CPU utilization unavailable"),
        },
    };

    CpuMetrics {
        utilization_percent,
        per_core,
        logical_cpu_count,
        load_average: raw.load_average,
    }
}

fn validate_cpu_percent(value: f64) -> MetricState<f64> {
    if !value.is_finite() {
        return MetricState::Error {
            message: sanitize_error_message("non-finite CPU utilization reading"),
        };
    }
    if !(0.0..=100.0).contains(&value) {
        return MetricState::Error {
            message: sanitize_error_message("CPU utilization reading out of 0..=100 range"),
        };
    }
    // Normalize negative zero (-0.0) to 0.0.
    let clean = if value == 0.0 { 0.0 } else { value };
    MetricState::Measured(clean)
}

fn extract_cpu_metadata(system: &System) -> CpuMetadata {
    let cpus = system.cpus();
    let logical_cpu_count = match u32::try_from(cpus.len()) {
        Ok(n) if n > 0 => MetricState::Measured(n),
        _ => MetricState::Unavailable {
            reason: sanitize_error_message("OS did not report logical CPU count"),
        },
    };

    let model = cpus
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .map(MetricState::Measured)
        .unwrap_or_else(|| MetricState::Unavailable {
            reason: sanitize_error_message("OS did not report CPU model"),
        });

    CpuMetadata {
        model,
        logical_cpu_count,
    }
}

#[cfg(unix)]
fn query_load_average() -> MetricState<LoadAverage> {
    let avg = System::load_average();
    if avg.one.is_finite()
        && avg.five.is_finite()
        && avg.fifteen.is_finite()
        && avg.one >= 0.0
        && avg.five >= 0.0
        && avg.fifteen >= 0.0
    {
        MetricState::Measured(LoadAverage {
            one_minute: avg.one,
            five_minutes: avg.five,
            fifteen_minutes: avg.fifteen,
        })
    } else {
        MetricState::Error {
            message: sanitize_error_message("invalid load average reading"),
        }
    }
}

#[cfg(not(unix))]
fn query_load_average() -> MetricState<LoadAverage> {
    MetricState::Unsupported
}
