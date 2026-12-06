use chrono::{DateTime, Utc};
use infrastructure_agent::config::{load_config_from_str, resolve_or_create_agent_id};
use infrastructure_agent::telemetry::{
    CpuMetrics, DiskIoMetrics, DiskTelemetry, FilesystemKind, FilesystemMetrics, InterfaceKind,
    InterfaceState, IntervalSummary, LogicalCpuMetrics, MemoryMetrics, MetricState, NetworkMetrics,
    PlatformInfo, SwapMetrics, SystemMetrics, TelemetryEnvelope, TelemetryMetrics, SCHEMA_VERSION,
};
use serde_json::Value;
use tempfile::TempDir;
use uuid::Version;

#[test]
fn metric_state_roundtrips_all_six_variants() {
    let states: Vec<MetricState<u64>> = vec![
        MetricState::Measured(42),
        MetricState::Unsupported,
        MetricState::Disabled,
        MetricState::NotSampled,
        MetricState::Error {
            message: "permission denied".to_string(),
        },
        MetricState::Unavailable {
            reason: "driver not loaded".to_string(),
        },
    ];

    for state in &states {
        let json = serde_json::to_string(state).expect("serialize MetricState");
        let decoded: MetricState<u64> =
            serde_json::from_str(&json).expect("deserialize MetricState");
        assert_eq!(&decoded, state);
    }
}

#[test]
fn measured_zero_is_distinct_from_unavailable_and_missing_states() {
    let zero_u64 = MetricState::Measured(0_u64);
    let zero_f64 = MetricState::Measured(0.0_f64);
    let unavailable: MetricState<u64> = MetricState::Unavailable {
        reason: "sensor offline".to_string(),
    };
    let not_sampled: MetricState<u64> = MetricState::NotSampled;
    let disabled: MetricState<u64> = MetricState::Disabled;
    let unsupported: MetricState<u64> = MetricState::Unsupported;

    let zero_json: Value = serde_json::to_value(&zero_u64).expect("serialize zero");
    assert_eq!(zero_json["state"], "measured");
    assert_eq!(zero_json["value"], 0);
    assert!(zero_u64.is_measured());
    assert_eq!(zero_u64.measured_value(), Some(&0));

    let zero_f64_json: Value = serde_json::to_value(&zero_f64).expect("serialize zero f64");
    assert_eq!(zero_f64_json["state"], "measured");
    assert_eq!(zero_f64_json["value"], 0.0);

    let unavailable_val: Value = serde_json::to_value(&unavailable).expect("serialize unavailable");
    assert_eq!(unavailable_val["state"], "unavailable");
    assert_eq!(unavailable_val["value"]["reason"], "sensor offline");
    assert!(!unavailable.is_measured());
    assert_eq!(unavailable.measured_value(), None);

    for (state, expected_tag) in [
        (&not_sampled, "not_sampled"),
        (&disabled, "disabled"),
        (&unsupported, "unsupported"),
    ] {
        let val: Value = serde_json::to_value(state).expect("serialize non-measured");
        assert_eq!(val["state"], expected_tag);
        assert!(val.get("value").is_none());
        assert!(!state.is_measured());
        assert_eq!(state.measured_value(), None);
    }
}

#[test]
fn envelope_serializes_and_deserializes_with_expected_schema_and_utc_timestamp() {
    let temp = TempDir::new().expect("tempdir");
    let config = load_config_from_str(
        r#"
[agent]
node_id = "prod-win-01"
"#,
    )
    .expect("valid config");
    let agent_id = resolve_or_create_agent_id(temp.path()).expect("agent_id");

    let envelope = sample_envelope(agent_id, &config.agent.node_id, (&config.intervals).into());

    let json = serde_json::to_string_pretty(&envelope).expect("serialize envelope");
    let parsed_value: Value = serde_json::from_str(&json).expect("parse as json value");

    assert_eq!(parsed_value["schema_version"], SCHEMA_VERSION);
    assert_eq!(parsed_value["schema_version"], "1.0");
    assert_eq!(parsed_value["node_id"], "prod-win-01");
    assert_eq!(parsed_value["agent_id"], agent_id.to_string());
    assert_eq!(parsed_value["agent_version"], env!("CARGO_PKG_VERSION"));

    let ts_str = parsed_value["timestamp_utc"]
        .as_str()
        .expect("timestamp_utc must be string");
    let parsed_ts = DateTime::parse_from_rfc3339(ts_str).expect("valid RFC3339 UTC timestamp");
    assert_eq!(parsed_ts.with_timezone(&Utc), envelope.timestamp_utc);

    let roundtrip: TelemetryEnvelope =
        serde_json::from_str(&json).expect("deserialize envelope roundtrip");
    assert_eq!(roundtrip, envelope);
}

#[test]
fn envelope_generates_unique_v4_message_ids_while_preserving_stable_identities() {
    let temp = TempDir::new().expect("tempdir");
    let agent_id_first = resolve_or_create_agent_id(temp.path()).expect("first agent_id");
    let agent_id_second = resolve_or_create_agent_id(temp.path()).expect("second agent_id");
    assert_eq!(agent_id_first, agent_id_second);

    let intervals = IntervalSummary {
        cpu_seconds: 15,
        memory_seconds: 60,
        network_seconds: 15,
        disk_seconds: 60,
        disk_io_seconds: 15,
        system_seconds: 300,
    };

    let env1 = sample_envelope(agent_id_first, "stable-node-01", intervals.clone());
    let env2 = sample_envelope(agent_id_second, "stable-node-01", intervals);

    assert_eq!(env1.message_id.get_version(), Some(Version::Random));
    assert_eq!(env2.message_id.get_version(), Some(Version::Random));
    assert_ne!(env1.message_id, env2.message_id);
    assert_eq!(env1.agent_id, env2.agent_id);
    assert_eq!(env1.node_id, env2.node_id);
}

#[test]
fn handles_empty_and_disabled_collection_groups_explicitly() {
    let temp = TempDir::new().expect("tempdir");
    let agent_id = resolve_or_create_agent_id(temp.path()).expect("agent_id");
    let mut envelope = sample_envelope(
        agent_id,
        "node-empty-groups",
        IntervalSummary {
            cpu_seconds: 15,
            memory_seconds: 60,
            network_seconds: 15,
            disk_seconds: 60,
            disk_io_seconds: 15,
            system_seconds: 300,
        },
    );

    envelope.metrics.disks.filesystems = MetricState::Disabled;
    envelope.metrics.disks.devices = MetricState::Disabled;
    envelope.metrics.network = MetricState::Measured(Vec::new());

    let json = serde_json::to_string(&envelope).expect("serialize");
    let val: Value = serde_json::from_str(&json).expect("parse value");

    assert_eq!(val["metrics"]["disks"]["filesystems"]["state"], "disabled");
    assert!(val["metrics"]["disks"]["filesystems"]
        .get("value")
        .is_none());
    assert_eq!(val["metrics"]["disks"]["devices"]["state"], "disabled");
    assert_eq!(val["metrics"]["network"]["state"], "measured");
    assert_eq!(val["metrics"]["network"]["value"], serde_json::json!([]));
}

fn sample_envelope(
    agent_id: uuid::Uuid,
    node_id: &str,
    intervals: IntervalSummary,
) -> TelemetryEnvelope {
    let platform = PlatformInfo {
        os: "windows".to_string(),
        os_version: MetricState::Measured("11".to_string()),
        architecture: "x86_64".to_string(),
        kernel_version: MetricState::Measured("26100".to_string()),
    };

    let metrics = TelemetryMetrics {
        system: SystemMetrics {
            hostname: MetricState::Measured("workstation-01".to_string()),
            os_name: MetricState::Measured("Windows".to_string()),
            os_version: MetricState::Measured("11".to_string()),
            kernel_version: MetricState::Measured("26100".to_string()),
            architecture: "x86_64".to_string(),
            cpu_model: MetricState::Measured("Intel Core i7-14700KF".to_string()),
            logical_cpu_count: MetricState::Measured(28),
            uptime_seconds: MetricState::Measured(3600),
            boot_time_utc: MetricState::Measured(Utc::now()),
        },
        cpu: CpuMetrics {
            utilization_percent: MetricState::Measured(0.0),
            per_core: MetricState::Measured(vec![
                LogicalCpuMetrics {
                    id: "cpu0".to_string(),
                    utilization_percent: MetricState::Measured(0.0),
                },
                LogicalCpuMetrics {
                    id: "cpu1".to_string(),
                    utilization_percent: MetricState::Measured(1.5),
                },
            ]),
            logical_cpu_count: MetricState::Measured(28),
            load_average: MetricState::Unsupported,
        },
        memory: MemoryMetrics {
            total_bytes: MetricState::Measured(34_359_738_368),
            used_bytes: MetricState::Measured(12_884_901_888),
            available_bytes: MetricState::Measured(21_474_836_480),
            free_bytes: MetricState::Unsupported,
            utilization_percent: MetricState::Measured(37.5),
            swap: SwapMetrics {
                total_bytes: MetricState::Measured(4_294_967_296),
                used_bytes: MetricState::Measured(0),
                free_bytes: MetricState::Measured(4_294_967_296),
                utilization_percent: MetricState::Measured(0.0),
            },
        },
        disks: DiskTelemetry {
            filesystems: MetricState::Measured(vec![FilesystemMetrics {
                id: "C:\\".to_string(),
                mount_point: "C:\\".to_string(),
                device_name: MetricState::Measured("NVMe0".to_string()),
                filesystem: MetricState::Measured("NTFS".to_string()),
                kind: MetricState::Measured(FilesystemKind::Ssd),
                is_removable: MetricState::Measured(false),
                total_bytes: MetricState::Measured(1_000_000_000_000),
                available_bytes: MetricState::Measured(600_000_000_000),
                used_bytes: MetricState::Measured(400_000_000_000),
                utilization_percent: MetricState::Measured(40.0),
            }]),
            devices: MetricState::Measured(vec![DiskIoMetrics {
                id: "PhysicalDrive0".to_string(),
                read_bytes: MetricState::Measured(1024),
                written_bytes: MetricState::Measured(2048),
                read_operations: MetricState::Measured(4),
                write_operations: MetricState::Measured(8),
                read_bytes_per_sec: MetricState::NotSampled,
                write_bytes_per_sec: MetricState::NotSampled,
            }]),
        },
        network: MetricState::Measured(vec![NetworkMetrics {
            id: "guid:00000000-0000-0000-0000-000000000001".to_string(),
            name: "Ethernet".to_string(),
            classification: MetricState::Measured(InterfaceKind::Physical),
            operational_state: MetricState::Measured(InterfaceState::Up),
            received_bytes: MetricState::Measured(1024),
            transmitted_bytes: MetricState::Measured(0),
            received_packets: MetricState::Measured(10),
            transmitted_packets: MetricState::Measured(0),
            rx_bytes_per_sec: MetricState::NotSampled,
            tx_bytes_per_sec: MetricState::NotSampled,
            rx_packets_per_sec: MetricState::NotSampled,
            tx_packets_per_sec: MetricState::NotSampled,
        }]),
    };

    TelemetryEnvelope::new(
        agent_id,
        node_id,
        MetricState::Measured("workstation-01".to_string()),
        platform,
        intervals,
        metrics,
    )
}
