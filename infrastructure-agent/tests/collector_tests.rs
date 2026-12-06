use infrastructure_agent::collectors::cpu::{build_cpu_metrics, CpuCollector, RawCpuSample};
use infrastructure_agent::collectors::memory::{
    build_memory_metrics, MemoryCollector, RawMemorySample,
};
use infrastructure_agent::collectors::system::{
    build_system_snapshot, collect_system, parse_proc_uptime, read_proc_uptime_from, RawSystemInfo,
};
use infrastructure_agent::collectors::{sanitize_error_message, MAX_ERROR_MESSAGE_LEN};
use infrastructure_agent::config::resolve_or_create_agent_id;
use infrastructure_agent::telemetry::{
    CpuMetrics, IntervalSummary, LoadAverage, MemoryMetrics, MetricState, SwapMetrics,
    TelemetryEnvelope, TelemetryMetrics,
};
use std::fs;
use std::time::Duration;
use sysinfo::MINIMUM_CPU_UPDATE_INTERVAL;
use tempfile::TempDir;

#[test]
fn collects_live_system_information_on_current_platform() {
    let snapshot = collect_system();

    assert!(!snapshot.metrics.architecture.is_empty());
    assert_eq!(snapshot.platform.architecture, std::env::consts::ARCH);
    assert_eq!(snapshot.platform.os, std::env::consts::OS);

    if let MetricState::Measured(ref host) = snapshot.metrics.hostname {
        assert!(!host.trim().is_empty());
    }
    if let MetricState::Measured(ref os_name) = snapshot.metrics.os_name {
        assert!(!os_name.trim().is_empty());
    }
    if let MetricState::Measured(uptime) = snapshot.metrics.uptime_seconds {
        // u64 guarantees non-negative uptime; on any running test host it is >= 0.
        let _ = uptime;
    } else {
        panic!("expected Measured uptime_seconds on live host");
    }

    // Must not duplicate CPU collector fields in system collector.
    assert_eq!(snapshot.metrics.cpu_model, MetricState::NotSampled);
    assert_eq!(snapshot.metrics.logical_cpu_count, MetricState::NotSampled);
}

#[test]
fn missing_or_blank_optional_fields_become_unavailable_never_empty_or_zero() {
    let raw = RawSystemInfo {
        hostname: Some("   ".to_string()),
        os_name: None,
        os_version: Some(String::new()),
        kernel_version: None,
        architecture: "x86_64".to_string(),
        uptime_seconds: MetricState::Unavailable {
            reason: "OS did not report uptime".to_string(),
        },
        boot_time_epoch_seconds: None,
    };

    let snapshot = build_system_snapshot(raw);

    assert!(matches!(
        snapshot.metrics.hostname,
        MetricState::Unavailable { .. }
    ));
    assert!(matches!(
        snapshot.metrics.os_name,
        MetricState::Unavailable { .. }
    ));
    assert!(matches!(
        snapshot.metrics.os_version,
        MetricState::Unavailable { .. }
    ));
    assert!(matches!(
        snapshot.metrics.kernel_version,
        MetricState::Unavailable { .. }
    ));
    assert!(matches!(
        snapshot.metrics.uptime_seconds,
        MetricState::Unavailable { .. }
    ));
    assert!(matches!(
        snapshot.metrics.boot_time_utc,
        MetricState::Unavailable { .. }
    ));
}

#[test]
fn handles_zero_uptime_and_out_of_range_boot_time_explicitly() {
    let raw = RawSystemInfo {
        hostname: Some("host-01".to_string()),
        os_name: Some("Linux".to_string()),
        os_version: Some("24.04".to_string()),
        kernel_version: Some("6.8.0".to_string()),
        architecture: "x86_64".to_string(),
        uptime_seconds: MetricState::Measured(0),
        boot_time_epoch_seconds: Some(u64::MAX),
    };

    let snapshot = build_system_snapshot(raw);
    assert_eq!(snapshot.metrics.uptime_seconds, MetricState::Measured(0));
    assert!(matches!(
        snapshot.metrics.boot_time_utc,
        MetricState::Unavailable { .. }
    ));
}

#[test]
fn proc_uptime_parses_valid_zero_positive_and_fractional_values() {
    assert_eq!(parse_proc_uptime("0 0\n"), Ok(0));
    assert_eq!(parse_proc_uptime("0.00 0.00\n"), Ok(0));
    assert_eq!(parse_proc_uptime("0.95 1.20"), Ok(0));
    assert_eq!(parse_proc_uptime("42 10\n"), Ok(42));
    assert_eq!(parse_proc_uptime("12345.67 98765.43\n"), Ok(12345));

    // Largest IEEE-754 f64 strictly below 2^64 (2^64 - 2048).
    assert_eq!(
        parse_proc_uptime("18446744073709549568.0 0.0\n"),
        Ok(18_446_744_073_709_549_568)
    );
}

#[test]
fn proc_uptime_rejects_boundary_and_invalid_values() {
    for bad in [
        "",
        "   \n",
        "abc 123",
        "-0.01 0.0",
        "-5.0 0.0",
        "NaN 0.0",
        "inf 0.0",
        "-inf 0.0",
        "18446744073709551616 0.0",
        "18446744073709551616.0 0.0",
        "1e20 0.0",
    ] {
        assert!(
            parse_proc_uptime(bad).is_err(),
            "expected parse_proc_uptime({bad:?}) to fail"
        );
    }
}

#[test]
fn proc_uptime_missing_file_returns_error_not_measured_zero() {
    let temp = TempDir::new().expect("tempdir");
    let missing_path = temp.path().join("secret_user_dir_missing_uptime");

    let state = read_proc_uptime_from(&missing_path);
    match state {
        MetricState::Error { message } => {
            assert_eq!(message, "failed to read system uptime");
            assert!(!message.contains("secret_user_dir_missing_uptime"));
        }
        other => panic!("expected Error state for missing uptime file, got {other:?}"),
    }
}

#[test]
fn proc_uptime_malformed_inputs_return_error_never_measured_zero() {
    let temp = TempDir::new().expect("tempdir");
    let bad_path = temp.path().join("uptime");

    for bad in ["", "   \n", "abc 123", "-5.0 0.0", "NaN 0.0", "inf 0.0"] {
        fs::write(&bad_path, bad).expect("write malformed uptime");
        let state = read_proc_uptime_from(&bad_path);
        assert!(
            matches!(state, MetricState::Error { .. }),
            "malformed uptime '{bad}' must yield MetricState::Error, got {state:?}"
        );
    }
}

#[test]
fn serializes_collected_system_snapshot_into_telemetry_envelope() {
    let temp = TempDir::new().expect("tempdir");
    let agent_id = resolve_or_create_agent_id(temp.path()).expect("agent_id");
    let snapshot = collect_system();

    let envelope = TelemetryEnvelope::new(
        agent_id,
        "configured-node-01",
        snapshot.metrics.hostname.clone(),
        snapshot.platform,
        IntervalSummary {
            cpu_seconds: 15,
            memory_seconds: 15,
            network_seconds: 15,
            disk_seconds: 60,
            system_seconds: 300,
        },
        TelemetryMetrics {
            system: snapshot.metrics,
            cpu: CpuMetrics {
                utilization_percent: MetricState::NotSampled,
                per_core: MetricState::NotSampled,
                logical_cpu_count: MetricState::NotSampled,
                load_average: MetricState::NotSampled,
            },
            memory: MemoryMetrics {
                total_bytes: MetricState::NotSampled,
                used_bytes: MetricState::NotSampled,
                available_bytes: MetricState::NotSampled,
                free_bytes: MetricState::NotSampled,
                utilization_percent: MetricState::NotSampled,
                swap: SwapMetrics {
                    total_bytes: MetricState::NotSampled,
                    used_bytes: MetricState::NotSampled,
                    free_bytes: MetricState::NotSampled,
                    utilization_percent: MetricState::NotSampled,
                },
            },
            disks: MetricState::NotSampled,
            network: MetricState::NotSampled,
        },
    );

    let json = serde_json::to_string(&envelope).expect("serialize envelope");
    let decoded: TelemetryEnvelope = serde_json::from_str(&json).expect("deserialize envelope");
    assert_eq!(decoded.node_id, "configured-node-01");
    assert_eq!(decoded.agent_id, agent_id);
    assert_eq!(decoded.schema_version, "1.0");
}

#[test]
fn error_sanitizer_strips_control_chars_and_bounds_length() {
    let noisy = format!("err\nwith\tcontrol\rchars {}", "x".repeat(400));
    let sanitized = sanitize_error_message(&noisy);
    assert!(sanitized.chars().count() <= MAX_ERROR_MESSAGE_LEN);
    assert!(!sanitized.contains('\n'));
    assert!(!sanitized.contains('\r'));
    assert!(!sanitized.contains('\t'));
    assert!(sanitized.ends_with("..."));

    assert_eq!(
        sanitize_error_message("   \n\t "),
        "unspecified collector error"
    );
}

// --- CPU collector deterministic unit tests ---

#[test]
fn cpu_first_sample_returns_not_sampled_and_preserves_zero_distinction() {
    let not_sampled = build_cpu_metrics(RawCpuSample {
        enabled: true,
        sampled: false,
        aggregate_percent: None,
        per_core_percent: None,
        logical_cpu_count: Some(4),
        load_average: MetricState::Unsupported,
    });

    assert_eq!(not_sampled.utilization_percent, MetricState::NotSampled);
    assert_eq!(not_sampled.per_core, MetricState::NotSampled);
    assert_eq!(not_sampled.logical_cpu_count, MetricState::Measured(4));

    let measured_zero = build_cpu_metrics(RawCpuSample {
        enabled: true,
        sampled: true,
        aggregate_percent: Some(0.0),
        per_core_percent: Some(vec![0.0, 0.0, 0.0, 0.0]),
        logical_cpu_count: Some(4),
        load_average: MetricState::Unsupported,
    });

    assert_eq!(
        measured_zero.utilization_percent,
        MetricState::Measured(0.0)
    );
    if let MetricState::Measured(cores) = measured_zero.per_core {
        assert_eq!(cores.len(), 4);
        assert_eq!(cores[0].id, "cpu0");
        assert_eq!(cores[3].id, "cpu3");
        assert_eq!(cores[0].utilization_percent, MetricState::Measured(0.0));
    } else {
        panic!("expected Measured per_core");
    }
}

#[test]
fn cpu_disabled_collector_returns_disabled_states() {
    let disabled = build_cpu_metrics(RawCpuSample {
        enabled: false,
        sampled: false,
        aggregate_percent: None,
        per_core_percent: None,
        logical_cpu_count: Some(8),
        load_average: MetricState::Unsupported,
    });

    assert_eq!(disabled.utilization_percent, MetricState::Disabled);
    assert_eq!(disabled.per_core, MetricState::Disabled);
    assert_eq!(disabled.logical_cpu_count, MetricState::Disabled);
    assert_eq!(disabled.load_average, MetricState::Disabled);
}

#[test]
fn cpu_rejects_non_finite_and_out_of_range_values_without_zeroing_valid_cores() {
    let metrics = build_cpu_metrics(RawCpuSample {
        enabled: true,
        sampled: true,
        aggregate_percent: Some(f64::NAN),
        per_core_percent: Some(vec![23.4, f64::INFINITY, -0.5, 100.5, 67.1]),
        logical_cpu_count: Some(5),
        load_average: MetricState::Measured(LoadAverage {
            one_minute: 0.5,
            five_minutes: 0.4,
            fifteen_minutes: 0.3,
        }),
    });

    assert!(matches!(
        metrics.utilization_percent,
        MetricState::Error { .. }
    ));

    let cores = match metrics.per_core {
        MetricState::Measured(c) => c,
        other => panic!("expected Measured per_core container, got {other:?}"),
    };
    assert_eq!(cores.len(), 5);
    assert_eq!(cores[0].id, "cpu0");
    assert_eq!(cores[0].utilization_percent, MetricState::Measured(23.4));
    assert!(matches!(
        cores[1].utilization_percent,
        MetricState::Error { .. }
    ));
    assert!(matches!(
        cores[2].utilization_percent,
        MetricState::Error { .. }
    ));
    assert!(matches!(
        cores[3].utilization_percent,
        MetricState::Error { .. }
    ));
    assert_eq!(cores[4].id, "cpu4");
    assert_eq!(cores[4].utilization_percent, MetricState::Measured(67.1));
}

#[test]
fn cpu_metrics_roundtrip_in_telemetry_envelope_json() {
    let temp = TempDir::new().expect("tempdir");
    let agent_id = resolve_or_create_agent_id(temp.path()).expect("agent_id");
    let mut sys_snapshot = collect_system();
    let cpu = build_cpu_metrics(RawCpuSample {
        enabled: true,
        sampled: true,
        aggregate_percent: Some(18.25),
        per_core_percent: Some(vec![12.5, 24.0]),
        logical_cpu_count: Some(2),
        load_average: MetricState::Unsupported,
    });
    sys_snapshot.metrics.cpu_model = MetricState::Measured("Example CPU".to_string());
    sys_snapshot.metrics.logical_cpu_count = MetricState::Measured(2);

    let envelope = TelemetryEnvelope::new(
        agent_id,
        "node-cpu-json",
        sys_snapshot.metrics.hostname.clone(),
        sys_snapshot.platform,
        IntervalSummary {
            cpu_seconds: 15,
            memory_seconds: 15,
            network_seconds: 15,
            disk_seconds: 60,
            system_seconds: 300,
        },
        TelemetryMetrics {
            system: sys_snapshot.metrics,
            cpu,
            memory: MemoryMetrics {
                total_bytes: MetricState::NotSampled,
                used_bytes: MetricState::NotSampled,
                available_bytes: MetricState::NotSampled,
                free_bytes: MetricState::NotSampled,
                utilization_percent: MetricState::NotSampled,
                swap: SwapMetrics {
                    total_bytes: MetricState::NotSampled,
                    used_bytes: MetricState::NotSampled,
                    free_bytes: MetricState::NotSampled,
                    utilization_percent: MetricState::NotSampled,
                },
            },
            disks: MetricState::NotSampled,
            network: MetricState::NotSampled,
        },
    );

    let json = serde_json::to_string(&envelope).expect("serialize");
    let decoded: TelemetryEnvelope = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded.metrics.cpu, envelope.metrics.cpu);
}

// --- CPU collector live system smoke test ---

#[test]
fn cpu_live_smoke_test_after_warmup() {
    let mut collector = CpuCollector::new();

    let count = match collector.metadata().logical_cpu_count {
        MetricState::Measured(n) => {
            assert!(n > 0);
            n
        }
        ref other => panic!("expected Measured logical_cpu_count, got {other:?}"),
    };

    // First sample must report NotSampled rather than a bogus 0.0 startup reading.
    let first = collector.sample(true);
    assert_eq!(first.utilization_percent, MetricState::NotSampled);
    assert_eq!(first.per_core, MetricState::NotSampled);

    std::thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(50));

    let second = collector.sample(true);
    match second.utilization_percent {
        MetricState::Measured(pct) => {
            assert!(pct.is_finite());
            assert!((0.0..=100.0).contains(&pct));
        }
        other => panic!("expected Measured aggregate CPU after warmup, got {other:?}"),
    }

    match second.per_core {
        MetricState::Measured(cores) => {
            assert_eq!(cores.len(), count as usize);
            for (idx, core) in cores.iter().enumerate() {
                assert_eq!(core.id, format!("cpu{idx}"));
                match core.utilization_percent {
                    MetricState::Measured(pct) => {
                        assert!(pct.is_finite());
                        assert!((0.0..=100.0).contains(&pct));
                    }
                    ref other => panic!("expected Measured core {idx} usage, got {other:?}"),
                }
            }
        }
        other => panic!("expected Measured per_core after warmup, got {other:?}"),
    }
}

// --- Memory collector deterministic unit tests ---

#[test]
fn memory_computes_ram_and_swap_utilization_and_distinguishes_available_from_free() {
    let metrics = build_memory_metrics(RawMemorySample {
        enabled: true,
        sampled: true,
        total_bytes: MetricState::Measured(16_000_000_000),
        used_bytes: MetricState::Measured(4_000_000_000),
        available_bytes: MetricState::Measured(12_000_000_000),
        free_bytes: MetricState::Measured(2_000_000_000),
        swap_total_bytes: MetricState::Measured(4_000_000_000),
        swap_used_bytes: MetricState::Measured(1_000_000_000),
        swap_free_bytes: MetricState::Measured(3_000_000_000),
    });

    assert_eq!(metrics.total_bytes, MetricState::Measured(16_000_000_000));
    assert_eq!(metrics.used_bytes, MetricState::Measured(4_000_000_000));
    assert_eq!(
        metrics.available_bytes,
        MetricState::Measured(12_000_000_000)
    );
    assert_eq!(metrics.free_bytes, MetricState::Measured(2_000_000_000));
    assert_eq!(metrics.utilization_percent, MetricState::Measured(25.0));

    assert_eq!(
        metrics.swap.total_bytes,
        MetricState::Measured(4_000_000_000)
    );
    assert_eq!(
        metrics.swap.used_bytes,
        MetricState::Measured(1_000_000_000)
    );
    assert_eq!(
        metrics.swap.free_bytes,
        MetricState::Measured(3_000_000_000)
    );
    assert_eq!(
        metrics.swap.utilization_percent,
        MetricState::Measured(25.0)
    );
}

#[test]
fn memory_handles_zero_total_and_zero_swap_without_nan_or_div_by_zero() {
    let metrics = build_memory_metrics(RawMemorySample {
        enabled: true,
        sampled: true,
        total_bytes: MetricState::Measured(0),
        used_bytes: MetricState::Measured(0),
        available_bytes: MetricState::Measured(0),
        free_bytes: MetricState::Unsupported,
        swap_total_bytes: MetricState::Measured(0),
        swap_used_bytes: MetricState::Measured(0),
        swap_free_bytes: MetricState::Measured(0),
    });

    assert!(matches!(
        metrics.utilization_percent,
        MetricState::Unavailable { .. }
    ));
    assert_eq!(metrics.swap.total_bytes, MetricState::Measured(0));
    assert_eq!(metrics.swap.used_bytes, MetricState::Measured(0));
    assert_eq!(metrics.swap.free_bytes, MetricState::Measured(0));
    assert!(matches!(
        metrics.swap.utilization_percent,
        MetricState::Unavailable { .. }
    ));
}

#[test]
fn memory_rejects_out_of_range_utilization_without_invalidating_other_fields() {
    let metrics = build_memory_metrics(RawMemorySample {
        enabled: true,
        sampled: true,
        total_bytes: MetricState::Measured(1_000),
        used_bytes: MetricState::Measured(1_200),
        available_bytes: MetricState::Measured(0),
        free_bytes: MetricState::Unsupported,
        swap_total_bytes: MetricState::Measured(1_000),
        swap_used_bytes: MetricState::Measured(0),
        swap_free_bytes: MetricState::Measured(1_000),
    });

    assert!(matches!(
        metrics.utilization_percent,
        MetricState::Error { .. }
    ));
    assert_eq!(metrics.total_bytes, MetricState::Measured(1_000));
    assert_eq!(metrics.swap.utilization_percent, MetricState::Measured(0.0));
}

#[test]
fn memory_swap_error_does_not_invalidate_ram_metrics() {
    let err = MetricState::Error {
        message: "failed to enumerate Windows pagefiles".to_string(),
    };
    let metrics = build_memory_metrics(RawMemorySample {
        enabled: true,
        sampled: true,
        total_bytes: MetricState::Measured(10_000),
        used_bytes: MetricState::Measured(2_500),
        available_bytes: MetricState::Measured(7_500),
        free_bytes: MetricState::Unsupported,
        swap_total_bytes: err.clone(),
        swap_used_bytes: err.clone(),
        swap_free_bytes: err,
    });

    assert_eq!(metrics.utilization_percent, MetricState::Measured(25.0));
    assert_eq!(metrics.total_bytes, MetricState::Measured(10_000));
    assert!(matches!(
        metrics.swap.total_bytes,
        MetricState::Error { .. }
    ));
    assert!(matches!(
        metrics.swap.utilization_percent,
        MetricState::Error { .. }
    ));
}

#[test]
fn memory_disabled_and_not_sampled_states_apply_to_ram_and_swap() {
    let disabled = build_memory_metrics(RawMemorySample {
        enabled: false,
        sampled: false,
        total_bytes: MetricState::Measured(1),
        used_bytes: MetricState::Measured(1),
        available_bytes: MetricState::Measured(0),
        free_bytes: MetricState::Measured(0),
        swap_total_bytes: MetricState::Measured(1),
        swap_used_bytes: MetricState::Measured(0),
        swap_free_bytes: MetricState::Measured(1),
    });

    assert_eq!(disabled.total_bytes, MetricState::Disabled);
    assert_eq!(disabled.utilization_percent, MetricState::Disabled);
    assert_eq!(disabled.swap.total_bytes, MetricState::Disabled);
    assert_eq!(disabled.swap.utilization_percent, MetricState::Disabled);

    let not_sampled = build_memory_metrics(RawMemorySample {
        enabled: true,
        sampled: false,
        total_bytes: MetricState::NotSampled,
        used_bytes: MetricState::NotSampled,
        available_bytes: MetricState::NotSampled,
        free_bytes: MetricState::NotSampled,
        swap_total_bytes: MetricState::NotSampled,
        swap_used_bytes: MetricState::NotSampled,
        swap_free_bytes: MetricState::NotSampled,
    });

    assert_eq!(not_sampled.total_bytes, MetricState::NotSampled);
    assert_eq!(not_sampled.utilization_percent, MetricState::NotSampled);
    assert_eq!(not_sampled.swap.total_bytes, MetricState::NotSampled);
    assert_eq!(
        not_sampled.swap.utilization_percent,
        MetricState::NotSampled
    );
}

#[test]
fn memory_metrics_roundtrip_in_telemetry_envelope_json() {
    let temp = TempDir::new().expect("tempdir");
    let agent_id = resolve_or_create_agent_id(temp.path()).expect("agent_id");
    let sys_snapshot = collect_system();
    let memory = build_memory_metrics(RawMemorySample {
        enabled: true,
        sampled: true,
        total_bytes: MetricState::Measured(32_000_000_000),
        used_bytes: MetricState::Measured(8_000_000_000),
        available_bytes: MetricState::Measured(24_000_000_000),
        free_bytes: MetricState::Unsupported,
        swap_total_bytes: MetricState::Measured(0),
        swap_used_bytes: MetricState::Measured(0),
        swap_free_bytes: MetricState::Measured(0),
    });

    let envelope = TelemetryEnvelope::new(
        agent_id,
        "node-mem-json",
        sys_snapshot.metrics.hostname.clone(),
        sys_snapshot.platform,
        IntervalSummary {
            cpu_seconds: 15,
            memory_seconds: 60,
            network_seconds: 15,
            disk_seconds: 60,
            system_seconds: 300,
        },
        TelemetryMetrics {
            system: sys_snapshot.metrics,
            cpu: CpuMetrics {
                utilization_percent: MetricState::NotSampled,
                per_core: MetricState::NotSampled,
                logical_cpu_count: MetricState::NotSampled,
                load_average: MetricState::NotSampled,
            },
            memory,
            disks: MetricState::NotSampled,
            network: MetricState::NotSampled,
        },
    );

    let json = serde_json::to_string(&envelope).expect("serialize");
    let decoded: TelemetryEnvelope = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded.metrics.memory, envelope.metrics.memory);
}

// --- Memory collector live system smoke test ---

#[test]
fn memory_live_smoke_test() {
    let mut collector = MemoryCollector::new();
    let metrics = collector.sample(true);

    let total = match metrics.total_bytes {
        MetricState::Measured(v) => {
            assert!(v > 0, "total_bytes must be > 0 on live host");
            v
        }
        other => panic!("expected Measured total_bytes, got {other:?}"),
    };

    let used = match metrics.used_bytes {
        MetricState::Measured(v) => {
            assert!(
                v <= total,
                "used_bytes ({v}) must not exceed total_bytes ({total})"
            );
            v
        }
        other => panic!("expected Measured used_bytes, got {other:?}"),
    };

    match metrics.available_bytes {
        MetricState::Measured(v) => {
            assert!(
                v <= total,
                "available_bytes ({v}) must not exceed total_bytes ({total})"
            );
        }
        other => panic!("expected Measured available_bytes, got {other:?}"),
    }

    match metrics.utilization_percent {
        MetricState::Measured(pct) => {
            assert!(pct.is_finite());
            assert!((0.0..=100.0).contains(&pct));
        }
        other => panic!("expected Measured utilization_percent, got {other:?}"),
    }

    #[cfg(target_os = "windows")]
    assert_eq!(metrics.free_bytes, MetricState::Unsupported);
    #[cfg(target_os = "linux")]
    match metrics.free_bytes {
        MetricState::Measured(v) => assert!(v <= total),
        other => panic!("expected Measured free_bytes on Linux, got {other:?}"),
    }

    let swap_total = match metrics.swap.total_bytes {
        MetricState::Measured(v) => v,
        other => panic!("expected Measured swap.total_bytes, got {other:?}"),
    };
    let swap_used = match metrics.swap.used_bytes {
        MetricState::Measured(v) => v,
        other => panic!("expected Measured swap.used_bytes, got {other:?}"),
    };
    let swap_free = match metrics.swap.free_bytes {
        MetricState::Measured(v) => v,
        other => panic!("expected Measured swap.free_bytes, got {other:?}"),
    };
    assert!(swap_used <= swap_total);
    assert_eq!(swap_free, swap_total.saturating_sub(swap_used));
    if swap_total > 0 {
        match metrics.swap.utilization_percent {
            MetricState::Measured(pct) => {
                assert!(pct.is_finite());
                assert!((0.0..=100.0).contains(&pct));
            }
            other => panic!("expected Measured swap.utilization_percent, got {other:?}"),
        }
    } else {
        assert!(matches!(
            metrics.swap.utilization_percent,
            MetricState::Unavailable { .. }
        ));
    }

    let _ = used;
}
