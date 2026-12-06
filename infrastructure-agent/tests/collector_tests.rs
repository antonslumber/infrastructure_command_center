use infrastructure_agent::collectors::cpu::{build_cpu_metrics, CpuCollector, RawCpuSample};
use infrastructure_agent::collectors::disk::{
    build_filesystem_metrics, classify_windows_disk_error, compute_io_deltas, parse_proc_diskstats,
    should_include_filesystem, DiskCollector, IoCounterBaseline, PlatformDiskIoError,
    RawDiskIoSample, RawFilesystemSample,
};
use infrastructure_agent::collectors::memory::{
    build_memory_metrics, MemoryCollector, RawMemorySample,
};
use infrastructure_agent::collectors::network::{
    classify_linux_interface, classify_windows_interface, combine_packet_counters,
    compute_network_deltas, enumerate_linux_interfaces_in, map_windows_oper_status,
    parse_linux_operstate, parse_u64_counter, read_linux_interface_from_dir,
    should_include_interface, NetworkBaseline, NetworkCollector, RawNetworkInterfaceSample,
};
use infrastructure_agent::collectors::system::{
    build_system_snapshot, collect_system, parse_proc_uptime, read_proc_uptime_from, RawSystemInfo,
};
use infrastructure_agent::collectors::{sanitize_error_message, MAX_ERROR_MESSAGE_LEN};
use infrastructure_agent::config::resolve_or_create_agent_id;
use infrastructure_agent::config::settings::{DiskFilterConfig, NetworkFilterConfig};
use infrastructure_agent::telemetry::{
    CpuMetrics, DiskTelemetry, FilesystemKind, InterfaceKind, InterfaceState, IntervalSummary,
    LoadAverage, MemoryMetrics, MetricState, SwapMetrics, TelemetryEnvelope, TelemetryMetrics,
};
use std::collections::HashMap;
use std::fs;
use std::time::{Duration, Instant};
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
            memory_seconds: 60,
            network_seconds: 15,
            disk_seconds: 60,
            disk_io_seconds: 15,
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
            disks: DiskTelemetry {
                filesystems: MetricState::NotSampled,
                devices: MetricState::NotSampled,
            },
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
            memory_seconds: 60,
            network_seconds: 15,
            disk_seconds: 60,
            disk_io_seconds: 15,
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
            disks: DiskTelemetry {
                filesystems: MetricState::NotSampled,
                devices: MetricState::NotSampled,
            },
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
            disk_io_seconds: 15,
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
            disks: DiskTelemetry {
                filesystems: MetricState::NotSampled,
                devices: MetricState::NotSampled,
            },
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

// --- Disk collector deterministic unit tests ---

#[test]
fn disk_computes_capacity_used_and_utilization_including_zero_usage() {
    let fs = build_filesystem_metrics(RawFilesystemSample {
        mount_point: "/".to_string(),
        device_name: Some("/dev/nvme0n1p2".to_string()),
        filesystem: Some("ext4".to_string()),
        kind: Some(FilesystemKind::Ssd),
        is_removable: false,
        total_bytes: 1_000_000,
        available_bytes: 250_000,
    });

    assert_eq!(fs.id, "/");
    assert_eq!(fs.total_bytes, MetricState::Measured(1_000_000));
    assert_eq!(fs.available_bytes, MetricState::Measured(250_000));
    assert_eq!(fs.used_bytes, MetricState::Measured(750_000));
    assert_eq!(fs.utilization_percent, MetricState::Measured(75.0));

    let empty_fs = build_filesystem_metrics(RawFilesystemSample {
        mount_point: "D:\\".to_string(),
        device_name: Some("Data".to_string()),
        filesystem: Some("NTFS".to_string()),
        kind: Some(FilesystemKind::Hdd),
        is_removable: false,
        total_bytes: 500_000,
        available_bytes: 500_000,
    });

    assert_eq!(empty_fs.used_bytes, MetricState::Measured(0));
    assert_eq!(empty_fs.utilization_percent, MetricState::Measured(0.0));
}

#[test]
fn disk_zero_total_and_available_exceeding_total_are_handled_safely() {
    let unready = build_filesystem_metrics(RawFilesystemSample {
        mount_point: "E:\\".to_string(),
        device_name: None,
        filesystem: None,
        kind: None,
        is_removable: true,
        total_bytes: 0,
        available_bytes: 0,
    });

    assert!(matches!(
        unready.total_bytes,
        MetricState::Unavailable { .. }
    ));
    assert!(matches!(
        unready.used_bytes,
        MetricState::Unavailable { .. }
    ));
    assert!(matches!(
        unready.utilization_percent,
        MetricState::Unavailable { .. }
    ));
    assert!(matches!(unready.kind, MetricState::Unavailable { .. }));

    let invalid = build_filesystem_metrics(RawFilesystemSample {
        mount_point: "/mnt/bad".to_string(),
        device_name: Some("/dev/sdb1".to_string()),
        filesystem: Some("ext4".to_string()),
        kind: None,
        is_removable: false,
        total_bytes: 1_000,
        available_bytes: 1_500,
    });

    assert_eq!(invalid.total_bytes, MetricState::Measured(1_000));
    assert!(matches!(invalid.used_bytes, MetricState::Error { .. }));
    assert!(matches!(
        invalid.utilization_percent,
        MetricState::Error { .. }
    ));

    // Another filesystem built alongside it remains unaffected.
    let healthy = build_filesystem_metrics(RawFilesystemSample {
        mount_point: "/".to_string(),
        device_name: Some("/dev/sda1".to_string()),
        filesystem: Some("ext4".to_string()),
        kind: Some(FilesystemKind::Ssd),
        is_removable: false,
        total_bytes: 1_000,
        available_bytes: 500,
    });
    assert_eq!(healthy.utilization_percent, MetricState::Measured(50.0));
}

#[test]
fn disk_filtering_excludes_virtual_network_and_prefix_mounts() {
    let mut filter = DiskFilterConfig::default();

    let samples = [
        RawFilesystemSample {
            mount_point: "/".to_string(),
            device_name: Some("/dev/vda1".to_string()),
            filesystem: Some("ext4".to_string()),
            kind: Some(FilesystemKind::Ssd),
            is_removable: false,
            total_bytes: 100,
            available_bytes: 50,
        },
        RawFilesystemSample {
            mount_point: "/var/lib/docker/overlay2/abc/merged".to_string(),
            device_name: Some("overlay".to_string()),
            filesystem: Some("overlay".to_string()),
            kind: None,
            is_removable: false,
            total_bytes: 100,
            available_bytes: 50,
        },
        RawFilesystemSample {
            mount_point: "/dev/shm".to_string(),
            device_name: Some("tmpfs".to_string()),
            filesystem: Some("tmpfs".to_string()),
            kind: None,
            is_removable: false,
            total_bytes: 100,
            available_bytes: 50,
        },
        RawFilesystemSample {
            mount_point: "/mnt/nas".to_string(),
            device_name: Some("//nas/share".to_string()),
            filesystem: Some("cifs".to_string()),
            kind: None,
            is_removable: false,
            total_bytes: 100,
            available_bytes: 50,
        },
        RawFilesystemSample {
            mount_point: "/snap/core22/123".to_string(),
            device_name: Some("/dev/loop0".to_string()),
            filesystem: Some("squashfs".to_string()),
            kind: None,
            is_removable: false,
            total_bytes: 100,
            available_bytes: 0,
        },
        RawFilesystemSample {
            mount_point: "F:\\".to_string(),
            device_name: Some("USB".to_string()),
            filesystem: Some("exFAT".to_string()),
            kind: None,
            is_removable: true,
            total_bytes: 100,
            available_bytes: 80,
        },
    ];

    let kept: Vec<String> = samples
        .iter()
        .filter(|s| should_include_filesystem(s, &filter))
        .map(|s| s.mount_point.clone())
        .collect();
    assert_eq!(kept, vec!["/".to_string(), "F:\\".to_string()]);

    filter.exclude_removable = true;
    let kept_non_removable: Vec<String> = samples
        .iter()
        .filter(|s| should_include_filesystem(s, &filter))
        .map(|s| s.mount_point.clone())
        .collect();
    assert_eq!(kept_non_removable, vec!["/".to_string()]);
}

#[test]
fn disk_io_first_sample_delta_and_counter_reset_behave_safely() {
    let mut baselines: HashMap<String, IoCounterBaseline> = HashMap::new();
    let t0 = Instant::now();

    let first = compute_io_deltas(
        &mut baselines,
        vec![RawDiskIoSample {
            id: "nvme0n1".to_string(),
            instance_key: "259:0".to_string(),
            read_bytes: 10_000,
            written_bytes: 5_000,
            read_operations: 100,
            write_operations: 50,
        }],
        t0,
    );
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].read_bytes, MetricState::Measured(10_000));
    assert_eq!(first[0].read_bytes_per_sec, MetricState::NotSampled);
    assert_eq!(first[0].write_bytes_per_sec, MetricState::NotSampled);

    let t1 = t0 + Duration::from_secs(2);
    let second = compute_io_deltas(
        &mut baselines,
        vec![RawDiskIoSample {
            id: "nvme0n1".to_string(),
            instance_key: "259:0".to_string(),
            read_bytes: 14_000,
            written_bytes: 7_000,
            read_operations: 120,
            write_operations: 60,
        }],
        t1,
    );
    assert_eq!(second[0].read_bytes_per_sec, MetricState::Measured(2_000.0));
    assert_eq!(
        second[0].write_bytes_per_sec,
        MetricState::Measured(1_000.0)
    );

    // Counter reset (curr < prev) must never underflow or produce negative throughput.
    let t2 = t1 + Duration::from_secs(2);
    let reset = compute_io_deltas(
        &mut baselines,
        vec![RawDiskIoSample {
            id: "nvme0n1".to_string(),
            instance_key: "259:0".to_string(),
            read_bytes: 500,
            written_bytes: 8_000,
            read_operations: 5,
            write_operations: 70,
        }],
        t2,
    );
    assert!(matches!(
        reset[0].read_bytes_per_sec,
        MetricState::Unavailable { .. }
    ));
    assert_eq!(reset[0].write_bytes_per_sec, MetricState::Measured(500.0));
}

#[test]
fn disk_io_device_removal_rediscovery_and_identity_change_reset_baseline() {
    let mut baselines: HashMap<String, IoCounterBaseline> = HashMap::new();
    let t0 = Instant::now();

    let _ = compute_io_deltas(
        &mut baselines,
        vec![RawDiskIoSample {
            id: "sdb".to_string(),
            instance_key: "8:16".to_string(),
            read_bytes: 10_000,
            written_bytes: 2_000,
            read_operations: 10,
            write_operations: 5,
        }],
        t0,
    );
    assert!(baselines.contains_key("sdb"));

    // Device removed on t1 -> baseline must be pruned.
    let t1 = t0 + Duration::from_secs(1);
    let removed = compute_io_deltas(&mut baselines, vec![], t1);
    assert!(removed.is_empty());
    assert!(!baselines.contains_key("sdb"));

    // Re-discovered on t2 -> first sample after re-discovery must be NotSampled.
    let t2 = t1 + Duration::from_secs(1);
    let rediscovered = compute_io_deltas(
        &mut baselines,
        vec![RawDiskIoSample {
            id: "sdb".to_string(),
            instance_key: "8:16".to_string(),
            read_bytes: 12_000,
            written_bytes: 3_000,
            read_operations: 12,
            write_operations: 6,
        }],
        t2,
    );
    assert_eq!(rediscovered[0].read_bytes_per_sec, MetricState::NotSampled);
    assert_eq!(rediscovered[0].write_bytes_per_sec, MetricState::NotSampled);

    // Same id `"sdb"` but different instance_key (`8:32`) -> must reset to NotSampled.
    let t3 = t2 + Duration::from_secs(1);
    let replaced = compute_io_deltas(
        &mut baselines,
        vec![RawDiskIoSample {
            id: "sdb".to_string(),
            instance_key: "8:32".to_string(),
            read_bytes: 20_000,
            written_bytes: 9_000,
            read_operations: 20,
            write_operations: 10,
        }],
        t3,
    );
    assert_eq!(replaced[0].read_bytes_per_sec, MetricState::NotSampled);
    assert_eq!(replaced[0].write_bytes_per_sec, MetricState::NotSampled);
}

#[test]
fn proc_diskstats_parses_whole_devices_and_excludes_partitions_and_loops() {
    let sample = "\
   7       0 loop0 10 0 20 0 0 0 0 0 0 0 0
   8       0 sda 100 0 2000 0 50 0 1000 0 0 0 0
   8       1 sda1 80 0 1600 0 40 0 800 0 0 0 0
 253       0 vda 10 0 100 0 5 0 50 0 0 0 0
 253       1 vda1 8 0 80 0 4 0 40 0 0 0 0
 202       0 xvda 12 0 200 0 6 0 100 0 0 0 0
 179       0 mmcblk0 20 0 400 0 10 0 200 0 0 0 0
 179       1 mmcblk0p1 15 0 300 0 8 0 150 0 0 0 0
 253       2 dm-0 90 0 1500 0 45 0 900 0 0 0 0
 259       0 nvme0n1 300 0 4000 0 150 0 2000 0 0 0 0
 259       1 nvme0n1p1 290 0 3900 0 140 0 1900 0 0 0 0
 252       0 zram0 1 0 2 0 1 0 2 0 0 0 0
";
    let parsed = parse_proc_diskstats(sample);
    let ids: Vec<&str> = parsed.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["dm-0", "mmcblk0", "nvme0n1", "sda", "vda", "xvda"]
    );
    let nvme = parsed.iter().find(|d| d.id == "nvme0n1").expect("nvme0n1");
    assert_eq!(nvme.instance_key, "259:0");
    assert_eq!(nvme.read_bytes, 4000 * 512);
    assert_eq!(nvme.written_bytes, 2000 * 512);
    assert_eq!(nvme.read_operations, 300);
    assert_eq!(nvme.write_operations, 150);
}

#[test]
fn windows_disk_error_classification_is_conservative() {
    assert!(matches!(
        classify_windows_disk_error(5),
        PlatformDiskIoError::Unavailable(_)
    ));
    assert_eq!(
        classify_windows_disk_error(1),
        PlatformDiskIoError::Unsupported
    );
    assert_eq!(
        classify_windows_disk_error(50),
        PlatformDiskIoError::Unsupported
    );
    for transient_or_removed in [2, 3, 21, 31, 1117, 1167] {
        assert!(
            matches!(
                classify_windows_disk_error(transient_or_removed),
                PlatformDiskIoError::Unavailable(_)
            ),
            "code {transient_or_removed} should map to Unavailable"
        );
    }
    assert!(matches!(
        classify_windows_disk_error(87),
        PlatformDiskIoError::Error(_)
    ));
    assert!(matches!(
        classify_windows_disk_error(9999),
        PlatformDiskIoError::Error(_)
    ));
}

#[test]
fn disk_disabled_and_envelope_roundtrip() {
    let mut collector = DiskCollector::new();
    let filter = DiskFilterConfig::default();
    let disabled = collector.sample(false, false, &filter);
    assert_eq!(disabled.filesystems, MetricState::Disabled);
    assert_eq!(disabled.devices, MetricState::Disabled);

    let temp = TempDir::new().expect("tempdir");
    let agent_id = resolve_or_create_agent_id(temp.path()).expect("agent_id");
    let sys_snapshot = collect_system();
    let filesystems = MetricState::Measured(vec![build_filesystem_metrics(RawFilesystemSample {
        mount_point: "/".to_string(),
        device_name: Some("/dev/vda1".to_string()),
        filesystem: Some("ext4".to_string()),
        kind: Some(FilesystemKind::Ssd),
        is_removable: false,
        total_bytes: 100_000,
        available_bytes: 40_000,
    })]);

    let envelope = TelemetryEnvelope::new(
        agent_id,
        "node-disk-json",
        sys_snapshot.metrics.hostname.clone(),
        sys_snapshot.platform,
        IntervalSummary {
            cpu_seconds: 15,
            memory_seconds: 60,
            network_seconds: 15,
            disk_seconds: 60,
            disk_io_seconds: 15,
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
            disks: DiskTelemetry {
                filesystems,
                devices: MetricState::Unsupported,
            },
            network: MetricState::NotSampled,
        },
    );

    let json = serde_json::to_string(&envelope).expect("serialize");
    let decoded: TelemetryEnvelope = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded.metrics.disks, envelope.metrics.disks);
}

// --- Disk collector live system smoke test ---

#[test]
fn disk_live_smoke_test() {
    let mut collector = DiskCollector::new();
    let filter = DiskFilterConfig::default();

    let first = collector.sample(true, true, &filter);

    match &first.filesystems {
        MetricState::Measured(list) => {
            eprintln!(
                "disk_live_smoke_test: discovered filesystems = {}",
                list.len()
            );
            assert!(!list.is_empty(), "expected at least one mounted filesystem");
            for fs in list {
                eprintln!(
                    "  fs mount={} type={:?} kind={:?} removable={:?}",
                    fs.mount_point, fs.filesystem, fs.kind, fs.is_removable
                );
                assert!(!fs.mount_point.is_empty());
                if let (
                    MetricState::Measured(total),
                    MetricState::Measured(avail),
                    MetricState::Measured(used),
                    MetricState::Measured(pct),
                ) = (
                    &fs.total_bytes,
                    &fs.available_bytes,
                    &fs.used_bytes,
                    &fs.utilization_percent,
                ) {
                    assert!(*total > 0);
                    assert!(*avail <= *total);
                    assert_eq!(*used, *total - *avail);
                    assert!(pct.is_finite() && (0.0..=100.0).contains(pct));
                }
            }
        }
        other => panic!("expected Measured filesystems on live host, got {other:?}"),
    }

    match &first.devices {
        MetricState::Measured(devs) => {
            eprintln!(
                "disk_live_smoke_test: discovered physical devices = {}",
                devs.len()
            );
            for dev in devs {
                eprintln!(
                    "  dev={} first_read_bps={:?} first_write_bps={:?}",
                    dev.id, dev.read_bytes_per_sec, dev.write_bytes_per_sec
                );
                assert!(!dev.id.is_empty());
                assert_eq!(dev.read_bytes_per_sec, MetricState::NotSampled);
                assert_eq!(dev.write_bytes_per_sec, MetricState::NotSampled);
            }

            std::thread::sleep(Duration::from_millis(50));
            let second = collector.sample_devices(true);
            if let MetricState::Measured(devs2) = second {
                for dev in devs2 {
                    eprintln!(
                        "  dev={} second_read_bps={:?} second_write_bps={:?}",
                        dev.id, dev.read_bytes_per_sec, dev.write_bytes_per_sec
                    );
                    assert!(
                        matches!(
                            dev.read_bytes_per_sec,
                            MetricState::Measured(_) | MetricState::Unavailable { .. }
                        ),
                        "unexpected read_bytes_per_sec state: {:?}",
                        dev.read_bytes_per_sec
                    );
                }
            }
        }
        other @ (MetricState::Unsupported | MetricState::Unavailable { .. }) => {
            eprintln!("disk_live_smoke_test: physical devices state = {other:?}");
        }
        other => panic!("unexpected devices state on live host: {other:?}"),
    }
}

// --- Network collector deterministic unit tests ---

#[test]
fn network_counter_parsing_handles_zero_max_u64_and_invalid_inputs() {
    assert_eq!(parse_u64_counter("0\n"), Ok(0));
    assert_eq!(parse_u64_counter("18446744073709551615\n"), Ok(u64::MAX));
    assert_eq!(parse_u64_counter("  123456789 "), Ok(123_456_789));

    for bad in ["", "   \n", "-1", "abc", "18446744073709551616", "12.34"] {
        assert!(
            parse_u64_counter(bad).is_err(),
            "expected parse_u64_counter({bad:?}) to fail"
        );
    }
}

#[test]
fn network_classification_and_operstate_are_conservative() {
    assert_eq!(classify_linux_interface(772, None), InterfaceKind::Loopback);
    assert_eq!(classify_linux_interface(65534, None), InterfaceKind::Tunnel);
    assert_eq!(classify_linux_interface(768, None), InterfaceKind::Tunnel);
    assert_eq!(
        classify_linux_interface(
            1,
            Some("/sys/devices/pci0000:00/0000:00:1c.0/0000:02:00.0/net/enp2s0")
        ),
        InterfaceKind::Physical
    );
    assert_eq!(
        classify_linux_interface(1, Some("/sys/devices/virtual/net/docker0")),
        InterfaceKind::Virtual
    );
    assert_eq!(
        classify_linux_interface(1, Some("/sys/devices/LNXSYSTM:00/VMBUS:00/net/eth0")),
        InterfaceKind::Unknown
    );
    assert_eq!(classify_linux_interface(1, None), InterfaceKind::Unknown);
    assert_eq!(classify_linux_interface(9999, None), InterfaceKind::Unknown);

    assert_eq!(
        classify_windows_interface(24, 0, false),
        InterfaceKind::Loopback
    );
    assert_eq!(
        classify_windows_interface(131, 0, false),
        InterfaceKind::Tunnel
    );
    assert_eq!(
        classify_windows_interface(6, 2, false),
        InterfaceKind::Tunnel
    );
    assert_eq!(
        classify_windows_interface(6, 0, true),
        InterfaceKind::Physical
    );
    assert_eq!(
        classify_windows_interface(6, 0, false),
        InterfaceKind::Unknown
    );

    assert_eq!(parse_linux_operstate("up\n"), InterfaceState::Up);
    assert_eq!(parse_linux_operstate("down\n"), InterfaceState::Down);
    assert_eq!(
        parse_linux_operstate("lowerlayerdown"),
        InterfaceState::Down
    );
    assert_eq!(parse_linux_operstate("notpresent"), InterfaceState::Down);
    assert_eq!(parse_linux_operstate("dormant"), InterfaceState::Unknown);
    assert_eq!(parse_linux_operstate("testing"), InterfaceState::Unknown);
    assert_eq!(parse_linux_operstate("unknown"), InterfaceState::Unknown);
    assert_eq!(parse_linux_operstate("bogus"), InterfaceState::Unknown);

    assert_eq!(map_windows_oper_status(1), InterfaceState::Up);
    assert_eq!(map_windows_oper_status(2), InterfaceState::Down);
    assert_eq!(map_windows_oper_status(3), InterfaceState::Unknown);
    assert_eq!(map_windows_oper_status(4), InterfaceState::Unknown);
    assert_eq!(map_windows_oper_status(5), InterfaceState::Unknown);
    assert_eq!(map_windows_oper_status(6), InterfaceState::Down);
    assert_eq!(map_windows_oper_status(7), InterfaceState::Down);
    assert_eq!(map_windows_oper_status(99), InterfaceState::Unknown);
}

#[test]
fn network_windows_packet_combine_checks_overflow_independently() {
    assert_eq!(combine_packet_counters(0, 0), MetricState::Measured(0));
    assert_eq!(combine_packet_counters(100, 25), MetricState::Measured(125));
    assert!(matches!(
        combine_packet_counters(u64::MAX, 1),
        MetricState::Error { .. }
    ));
}

#[test]
fn network_deltas_compute_actual_elapsed_rates_and_handle_resets_and_disappearance() {
    let mut baselines: HashMap<String, NetworkBaseline> = HashMap::new();
    let t0 = Instant::now();

    let first = compute_network_deltas(
        &mut baselines,
        vec![RawNetworkInterfaceSample {
            id: "ifindex:2:eth0".to_string(),
            name: "eth0".to_string(),
            instance_key: "ifindex:2:eth0".to_string(),
            identity_stable: true,
            classification: MetricState::Measured(InterfaceKind::Physical),
            operational_state: MetricState::Measured(InterfaceState::Up),
            received_bytes: MetricState::Measured(1_000),
            transmitted_bytes: MetricState::Measured(500),
            received_packets: MetricState::Measured(10),
            transmitted_packets: MetricState::Measured(5),
        }],
        t0,
    );
    assert_eq!(first[0].rx_bytes_per_sec, MetricState::NotSampled);
    assert_eq!(first[0].tx_bytes_per_sec, MetricState::NotSampled);
    assert_eq!(first[0].rx_packets_per_sec, MetricState::NotSampled);
    assert_eq!(first[0].tx_packets_per_sec, MetricState::NotSampled);

    // 2.5 seconds elapsed -> actual elapsed time division, including 0 delta.
    let t1 = t0 + Duration::from_millis(2500);
    let second = compute_network_deltas(
        &mut baselines,
        vec![RawNetworkInterfaceSample {
            id: "ifindex:2:eth0".to_string(),
            name: "eth0".to_string(),
            instance_key: "ifindex:2:eth0".to_string(),
            identity_stable: true,
            classification: MetricState::Measured(InterfaceKind::Physical),
            operational_state: MetricState::Measured(InterfaceState::Up),
            received_bytes: MetricState::Measured(3_500),
            transmitted_bytes: MetricState::Measured(500),
            received_packets: MetricState::Measured(35),
            transmitted_packets: MetricState::Measured(5),
        }],
        t1,
    );
    assert_eq!(second[0].rx_bytes_per_sec, MetricState::Measured(1_000.0));
    assert_eq!(second[0].tx_bytes_per_sec, MetricState::Measured(0.0));
    assert_eq!(second[0].rx_packets_per_sec, MetricState::Measured(10.0));
    assert_eq!(second[0].tx_packets_per_sec, MetricState::Measured(0.0));

    // Counter reset on rx_bytes -> Unavailable; tx_bytes continues normally; baseline updates.
    let t2 = t1 + Duration::from_secs(2);
    let reset = compute_network_deltas(
        &mut baselines,
        vec![RawNetworkInterfaceSample {
            id: "ifindex:2:eth0".to_string(),
            name: "eth0".to_string(),
            instance_key: "ifindex:2:eth0".to_string(),
            identity_stable: true,
            classification: MetricState::Measured(InterfaceKind::Physical),
            operational_state: MetricState::Measured(InterfaceState::Up),
            received_bytes: MetricState::Measured(200),
            transmitted_bytes: MetricState::Measured(1_500),
            received_packets: MetricState::Measured(2),
            transmitted_packets: MetricState::Measured(15),
        }],
        t2,
    );
    assert!(matches!(
        reset[0].rx_bytes_per_sec,
        MetricState::Unavailable { .. }
    ));
    assert!(matches!(
        reset[0].rx_packets_per_sec,
        MetricState::Unavailable { .. }
    ));
    assert_eq!(reset[0].tx_bytes_per_sec, MetricState::Measured(500.0));
    assert_eq!(reset[0].tx_packets_per_sec, MetricState::Measured(5.0));

    // Identity change for same id -> resets throughput to NotSampled.
    let t3 = t2 + Duration::from_secs(2);
    let replaced = compute_network_deltas(
        &mut baselines,
        vec![RawNetworkInterfaceSample {
            id: "ifindex:2:eth0".to_string(),
            name: "eth0".to_string(),
            instance_key: "ifindex:9:eth0".to_string(),
            identity_stable: true,
            classification: MetricState::Measured(InterfaceKind::Physical),
            operational_state: MetricState::Measured(InterfaceState::Up),
            received_bytes: MetricState::Measured(9_000),
            transmitted_bytes: MetricState::Measured(9_000),
            received_packets: MetricState::Measured(90),
            transmitted_packets: MetricState::Measured(90),
        }],
        t3,
    );
    assert_eq!(replaced[0].rx_bytes_per_sec, MetricState::NotSampled);
    assert_eq!(replaced[0].tx_bytes_per_sec, MetricState::NotSampled);

    // Interface disappears -> baseline removed; reappears -> NotSampled.
    let t4 = t3 + Duration::from_secs(1);
    let empty = compute_network_deltas(&mut baselines, vec![], t4);
    assert!(empty.is_empty());
    assert!(baselines.is_empty());

    let t5 = t4 + Duration::from_secs(1);
    let reappeared = compute_network_deltas(
        &mut baselines,
        vec![RawNetworkInterfaceSample {
            id: "ifindex:2:eth0".to_string(),
            name: "eth0".to_string(),
            instance_key: "ifindex:9:eth0".to_string(),
            identity_stable: true,
            classification: MetricState::Measured(InterfaceKind::Physical),
            operational_state: MetricState::Measured(InterfaceState::Up),
            received_bytes: MetricState::Measured(10_000),
            transmitted_bytes: MetricState::Measured(10_000),
            received_packets: MetricState::Measured(100),
            transmitted_packets: MetricState::Measured(100),
        }],
        t5,
    );
    assert_eq!(reappeared[0].rx_bytes_per_sec, MetricState::NotSampled);
}

#[test]
fn network_independent_failures_and_zero_elapsed_do_not_corrupt_other_metrics() {
    let mut baselines: HashMap<String, NetworkBaseline> = HashMap::new();
    let t0 = Instant::now();

    let s1 = vec![
        RawNetworkInterfaceSample {
            id: "if1".to_string(),
            name: "eth0".to_string(),
            instance_key: "if1".to_string(),
            identity_stable: true,
            classification: MetricState::Measured(InterfaceKind::Physical),
            operational_state: MetricState::Measured(InterfaceState::Up),
            received_bytes: MetricState::Error {
                message: "read error".to_string(),
            },
            transmitted_bytes: MetricState::Measured(100),
            received_packets: MetricState::Unsupported,
            transmitted_packets: MetricState::Measured(1),
        },
        RawNetworkInterfaceSample {
            id: "if2".to_string(),
            name: "tailscale0".to_string(),
            instance_key: "if2".to_string(),
            identity_stable: true,
            classification: MetricState::Measured(InterfaceKind::Tunnel),
            operational_state: MetricState::Measured(InterfaceState::Up),
            received_bytes: MetricState::Measured(500),
            transmitted_bytes: MetricState::Measured(500),
            received_packets: MetricState::Measured(5),
            transmitted_packets: MetricState::Measured(5),
        },
    ];
    let _ = compute_network_deltas(&mut baselines, s1, t0);

    // Same timestamp (elapsed == 0) -> NotSampled instead of div-by-zero.
    let zero_elapsed = compute_network_deltas(
        &mut baselines,
        vec![RawNetworkInterfaceSample {
            id: "if2".to_string(),
            name: "tailscale0".to_string(),
            instance_key: "if2".to_string(),
            identity_stable: true,
            classification: MetricState::Measured(InterfaceKind::Tunnel),
            operational_state: MetricState::Measured(InterfaceState::Up),
            received_bytes: MetricState::Measured(600),
            transmitted_bytes: MetricState::Measured(600),
            received_packets: MetricState::Measured(6),
            transmitted_packets: MetricState::Measured(6),
        }],
        t0,
    );
    assert_eq!(zero_elapsed[0].rx_bytes_per_sec, MetricState::NotSampled);
}

#[test]
fn network_linux_sysfs_fixture_and_filtering_and_disabled_roundtrip() {
    let temp = TempDir::new().expect("tempdir");
    let iface_dir = temp.path().join("eth0");
    let stats_dir = iface_dir.join("statistics");
    fs::create_dir_all(&stats_dir).expect("create stats");
    fs::create_dir_all(iface_dir.join("device")).expect("create device");
    fs::write(iface_dir.join("ifindex"), "2\n").expect("ifindex");
    fs::write(iface_dir.join("operstate"), "up\n").expect("operstate");
    fs::write(iface_dir.join("type"), "1\n").expect("type");
    fs::write(stats_dir.join("rx_bytes"), "4096\n").expect("rx_bytes");
    fs::write(stats_dir.join("tx_bytes"), "2048\n").expect("tx_bytes");
    fs::write(stats_dir.join("rx_packets"), "bad\n").expect("rx_packets");
    // tx_packets intentionally omitted to verify missing file -> Unavailable.

    let parsed = read_linux_interface_from_dir(&iface_dir, "eth0");
    assert_eq!(parsed.id, "ifindex:2:eth0");
    assert!(parsed.identity_stable);
    assert_eq!(
        parsed.operational_state,
        MetricState::Measured(InterfaceState::Up)
    );
    assert_eq!(parsed.received_bytes, MetricState::Measured(4096));
    assert_eq!(parsed.transmitted_bytes, MetricState::Measured(2048));
    assert!(matches!(parsed.received_packets, MetricState::Error { .. }));
    assert!(matches!(
        parsed.transmitted_packets,
        MetricState::Unavailable { .. }
    ));

    // Missing/malformed ifindex -> identity_stable = false -> rates remain NotSampled across ticks.
    fs::write(iface_dir.join("ifindex"), "not-an-int\n").expect("corrupt ifindex");
    let unstable = read_linux_interface_from_dir(&iface_dir, "eth0");
    assert!(!unstable.identity_stable);
    let mut baselines: HashMap<String, NetworkBaseline> = HashMap::new();
    let t0 = Instant::now();
    let _ = compute_network_deltas(&mut baselines, vec![unstable.clone()], t0);
    assert!(baselines.is_empty());
    let second =
        compute_network_deltas(&mut baselines, vec![unstable], t0 + Duration::from_secs(2));
    assert_eq!(second[0].rx_bytes_per_sec, MetricState::NotSampled);

    // Missing net root directory must fail explicitly rather than returning empty list.
    let missing_root = temp.path().join("nonexistent_net");
    assert!(enumerate_linux_interfaces_in(&missing_root, &NetworkFilterConfig::default()).is_err());

    let mut filter = NetworkFilterConfig::default();
    assert!(should_include_interface("docker0", &filter));
    assert!(should_include_interface("tailscale0", &filter));
    assert!(should_include_interface("lo", &filter));
    filter.exclude_interfaces.push("lo".to_string());
    assert!(!should_include_interface("LO", &filter));
    assert!(should_include_interface("eth0", &filter));

    let mut collector = NetworkCollector::new();
    assert_eq!(collector.sample(false, &filter), MetricState::Disabled);
}

// --- Network collector live system smoke test ---

#[test]
fn network_live_smoke_test() {
    let mut collector = NetworkCollector::new();
    let filter = NetworkFilterConfig::default();

    let first = collector.sample(true, &filter);
    let ifaces = match first {
        MetricState::Measured(list) => {
            eprintln!(
                "network_live_smoke_test: discovered interfaces = {}",
                list.len()
            );
            assert!(
                !list.is_empty(),
                "expected at least one network interface on live host"
            );
            for iface in &list {
                eprintln!(
                    "  iface={} id={} class={:?} state={:?} rx={:?} tx={:?}",
                    iface.name,
                    iface.id,
                    iface.classification,
                    iface.operational_state,
                    iface.received_bytes,
                    iface.transmitted_bytes
                );
                assert!(!iface.id.is_empty());
                assert!(!iface.name.is_empty());
                assert_eq!(iface.rx_bytes_per_sec, MetricState::NotSampled);
                assert_eq!(iface.tx_bytes_per_sec, MetricState::NotSampled);
                assert_eq!(iface.rx_packets_per_sec, MetricState::NotSampled);
                assert_eq!(iface.tx_packets_per_sec, MetricState::NotSampled);
            }
            list
        }
        other => panic!("expected Measured network interfaces on live host, got {other:?}"),
    };

    std::thread::sleep(Duration::from_millis(50));
    let second = collector.sample(true, &filter);
    match second {
        MetricState::Measured(list2) => {
            assert!(!list2.is_empty());
            for iface in &list2 {
                if ifaces.iter().any(|prev| prev.id == iface.id) {
                    assert!(
                        matches!(
                            iface.rx_bytes_per_sec,
                            MetricState::Measured(_) | MetricState::Unavailable { .. }
                        ),
                        "unexpected rx_bytes_per_sec: {:?}",
                        iface.rx_bytes_per_sec
                    );
                }
            }
        }
        other => panic!("expected Measured network interfaces on second sample, got {other:?}"),
    }
}
