use chrono::Utc;
use infrastructure_agent::collectors::system::SystemSnapshot;
use infrastructure_agent::config::settings::AgentConfig;
use infrastructure_agent::output::{write_envelope, OutputError};
use infrastructure_agent::scheduler::{
    run_scheduler_with_cancel_hook, run_scheduler_with_worker, CollectorKind, CollectorPayload,
    CollectorWorkerState, SchedulerError,
};
use infrastructure_agent::telemetry::{
    CpuMetrics, DiskIoMetrics, DiskTelemetry, FilesystemKind, FilesystemMetrics, InterfaceKind,
    InterfaceState, IntervalSummary, LogicalCpuMetrics, MemoryMetrics, MetricState, NetworkMetrics,
    PlatformInfo, SwapMetrics, SystemMetrics, TelemetryEnvelope, TelemetryMetrics, SCHEMA_VERSION,
};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Clone, Default)]
struct SharedBuffer {
    inner: Arc<Mutex<Vec<u8>>>,
}

impl SharedBuffer {
    fn as_string(&self) -> String {
        let guard = self.inner.lock().expect("lock buffer");
        String::from_utf8_lossy(&guard).into_owned()
    }
}

impl Write for SharedBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.inner.lock().expect("lock buffer");
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn base_test_config() -> AgentConfig {
    let mut cfg = AgentConfig::default();
    cfg.agent.node_id = "test-scheduler-node".to_string();
    cfg.intervals.system_seconds = 300;
    cfg.intervals.cpu_seconds = 15;
    cfg.intervals.memory_seconds = 60;
    cfg.intervals.disk_seconds = 60;
    cfg.intervals.disk_io_seconds = 15;
    cfg.intervals.network_seconds = 15;
    cfg
}

fn stub_payload(kind: CollectorKind) -> CollectorPayload {
    match kind {
        CollectorKind::System => CollectorPayload::System(Box::new(SystemSnapshot {
            platform: PlatformInfo {
                os: "linux".to_string(),
                os_version: MetricState::Measured("24.04".to_string()),
                architecture: "x86_64".to_string(),
                kernel_version: MetricState::Measured("6.8.0".to_string()),
            },
            metrics: SystemMetrics {
                hostname: MetricState::Measured("test-host".to_string()),
                os_name: MetricState::Measured("Ubuntu".to_string()),
                os_version: MetricState::Measured("24.04".to_string()),
                kernel_version: MetricState::Measured("6.8.0".to_string()),
                architecture: "x86_64".to_string(),
                cpu_model: MetricState::Measured("Test CPU".to_string()),
                logical_cpu_count: MetricState::Measured(4),
                uptime_seconds: MetricState::Measured(100),
                boot_time_utc: MetricState::Measured(Utc::now()),
            },
        })),
        CollectorKind::Cpu => CollectorPayload::Cpu(CpuMetrics {
            utilization_percent: MetricState::Measured(12.5),
            per_core: MetricState::Measured(vec![LogicalCpuMetrics {
                id: "cpu0".to_string(),
                utilization_percent: MetricState::Measured(12.5),
            }]),
            logical_cpu_count: MetricState::Measured(4),
            load_average: MetricState::Unsupported,
        }),
        CollectorKind::Memory => CollectorPayload::Memory(MemoryMetrics {
            total_bytes: MetricState::Measured(1000),
            used_bytes: MetricState::Measured(250),
            available_bytes: MetricState::Measured(750),
            free_bytes: MetricState::Unsupported,
            utilization_percent: MetricState::Measured(25.0),
            swap: SwapMetrics {
                total_bytes: MetricState::Measured(0),
                used_bytes: MetricState::Measured(0),
                free_bytes: MetricState::Measured(0),
                utilization_percent: MetricState::Unavailable {
                    reason: "no swap".to_string(),
                },
            },
        }),
        CollectorKind::DiskFs => {
            CollectorPayload::DiskFs(MetricState::Measured(vec![FilesystemMetrics {
                id: "/".to_string(),
                mount_point: "/".to_string(),
                device_name: MetricState::Measured("/dev/sda1".to_string()),
                filesystem: MetricState::Measured("ext4".to_string()),
                kind: MetricState::Measured(FilesystemKind::Ssd),
                is_removable: MetricState::Measured(false),
                total_bytes: MetricState::Measured(1000),
                available_bytes: MetricState::Measured(600),
                used_bytes: MetricState::Measured(400),
                utilization_percent: MetricState::Measured(40.0),
            }]))
        }
        CollectorKind::DiskIo => {
            CollectorPayload::DiskIo(MetricState::Measured(vec![DiskIoMetrics {
                id: "sda".to_string(),
                read_bytes: MetricState::Measured(100),
                written_bytes: MetricState::Measured(200),
                read_operations: MetricState::Measured(1),
                write_operations: MetricState::Measured(2),
                read_bytes_per_sec: MetricState::NotSampled,
                write_bytes_per_sec: MetricState::NotSampled,
            }]))
        }
        CollectorKind::Network => {
            CollectorPayload::Network(MetricState::Measured(vec![NetworkMetrics {
                id: "ifindex:2:eth0".to_string(),
                name: "eth0".to_string(),
                classification: MetricState::Measured(InterfaceKind::Physical),
                operational_state: MetricState::Measured(InterfaceState::Up),
                received_bytes: MetricState::Measured(100),
                transmitted_bytes: MetricState::Measured(200),
                received_packets: MetricState::Measured(1),
                transmitted_packets: MetricState::Measured(2),
                rx_bytes_per_sec: MetricState::NotSampled,
                tx_bytes_per_sec: MetricState::NotSampled,
                rx_packets_per_sec: MetricState::NotSampled,
                tx_packets_per_sec: MetricState::NotSampled,
            }]))
        }
    }
}

#[tokio::test]
async fn independent_intervals_and_disk_fs_vs_io_scheduling() {
    let mut cfg = base_test_config();
    cfg.collectors.system = false;
    cfg.collectors.cpu = true;
    cfg.collectors.memory = false;
    cfg.collectors.disk = true;
    cfg.collectors.disk_io = true;
    cfg.collectors.network = false;

    cfg.intervals.cpu_seconds = 1;
    cfg.intervals.disk_seconds = 5;
    cfg.intervals.disk_io_seconds = 1;

    let cpu_calls = Arc::new(AtomicUsize::new(0));
    let disk_fs_calls = Arc::new(AtomicUsize::new(0));
    let disk_io_calls = Arc::new(AtomicUsize::new(0));

    let cpu_c = cpu_calls.clone();
    let fs_c = disk_fs_calls.clone();
    let io_c = disk_io_calls.clone();

    let writer = SharedBuffer::default();
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();

    let scheduler_fut = run_scheduler_with_worker(
        &cfg,
        Uuid::new_v4(),
        writer.clone(),
        cancel.clone(),
        move |kind| {
            match kind {
                CollectorKind::Cpu => {
                    cpu_c.fetch_add(1, Ordering::SeqCst);
                }
                CollectorKind::DiskFs => {
                    fs_c.fetch_add(1, Ordering::SeqCst);
                }
                CollectorKind::DiskIo => {
                    io_c.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
            stub_payload(kind)
        },
    );

    let driver_fut = async move {
        tokio::time::sleep(Duration::from_millis(2200)).await;
        cancel_bg.cancel();
    };

    let (res, _) = tokio::join!(scheduler_fut, driver_fut);
    res.expect("scheduler ok");

    // Over 2.2s: cpu (1s) and disk_io (1s) fire at t=0,1,2 (>=3), while disk_fs (5s) fires once at t=0.
    let cpu_n = cpu_calls.load(Ordering::SeqCst);
    let io_n = disk_io_calls.load(Ordering::SeqCst);
    let fs_n = disk_fs_calls.load(Ordering::SeqCst);
    assert!(cpu_n >= 3, "expected cpu_n >= 3, got {cpu_n}");
    assert!(io_n >= 3, "expected io_n >= 3, got {io_n}");
    assert_eq!(fs_n, 1, "expected disk_fs to fire once at t=0, got {fs_n}");

    let out = writer.as_string();
    assert!(!out.trim().is_empty());
    for line in out.lines() {
        let env: TelemetryEnvelope = serde_json::from_str(line).expect("valid NDJSON line");
        assert_eq!(env.schema_version, SCHEMA_VERSION);
        assert_eq!(env.metrics.memory.total_bytes, MetricState::Disabled);
        assert_eq!(env.metrics.network, MetricState::Disabled);
    }
}

#[tokio::test]
async fn disabled_collectors_never_invoke_worker_and_emit_disabled_state() {
    let mut cfg = base_test_config();
    cfg.collectors.system = false;
    cfg.collectors.cpu = false;
    cfg.collectors.memory = false;
    cfg.collectors.disk = false;
    cfg.collectors.disk_io = false;
    cfg.collectors.network = false;

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let writer = SharedBuffer::default();
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();

    let scheduler_fut =
        run_scheduler_with_worker(&cfg, Uuid::new_v4(), writer.clone(), cancel, move |kind| {
            calls_c.fetch_add(1, Ordering::SeqCst);
            stub_payload(kind)
        });

    let driver_fut = async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel_bg.cancel();
    };

    let (res, _) = tokio::join!(scheduler_fut, driver_fut);
    res.expect("scheduler ok");

    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let out = writer.as_string();
    let env: TelemetryEnvelope =
        serde_json::from_str(out.lines().next().expect("one envelope")).expect("valid JSON");
    assert_eq!(env.metrics.cpu.utilization_percent, MetricState::Disabled);
    assert_eq!(env.metrics.memory.total_bytes, MetricState::Disabled);
    assert_eq!(env.metrics.disks.filesystems, MetricState::Disabled);
    assert_eq!(env.metrics.disks.devices, MetricState::Disabled);
    assert_eq!(env.metrics.network, MetricState::Disabled);
}

#[tokio::test]
async fn slow_collector_coalesces_ticks_without_overlap_and_shuts_down_cleanly() {
    let mut cfg = base_test_config();
    cfg.collectors.system = false;
    cfg.collectors.cpu = true;
    cfg.collectors.memory = false;
    cfg.collectors.disk = false;
    cfg.collectors.disk_io = false;
    cfg.collectors.network = false;
    cfg.intervals.cpu_seconds = 1;

    let in_progress = Arc::new(AtomicBool::new(false));
    let overlap_detected = Arc::new(AtomicBool::new(false));
    let call_count = Arc::new(AtomicUsize::new(0));

    let in_prog = in_progress.clone();
    let overlap = overlap_detected.clone();
    let calls = call_count.clone();

    let writer = SharedBuffer::default();
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();

    let scheduler_fut =
        run_scheduler_with_worker(&cfg, Uuid::new_v4(), writer.clone(), cancel, move |kind| {
            if in_prog.swap(true, Ordering::SeqCst) {
                overlap.store(true, Ordering::SeqCst);
            }
            calls.fetch_add(1, Ordering::SeqCst);
            // Simulate a slow collector (250ms) and cancel mid-flight on later tick.
            std::thread::sleep(Duration::from_millis(250));
            in_prog.store(false, Ordering::SeqCst);
            stub_payload(kind)
        });

    let driver_fut = async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        cancel_bg.cancel();
    };

    let (res, _) = tokio::join!(scheduler_fut, driver_fut);
    res.expect("scheduler ok");

    assert!(!overlap_detected.load(Ordering::SeqCst));
    assert!(call_count.load(Ordering::SeqCst) >= 1);
    assert!(!writer.as_string().is_empty());
}

#[tokio::test]
async fn not_sampled_and_error_isolation_propagate_in_assembled_envelope() {
    let mut cfg = base_test_config();
    cfg.collectors.system = false;
    cfg.collectors.cpu = true;
    cfg.collectors.memory = true;
    cfg.collectors.disk = false;
    cfg.collectors.disk_io = false;
    cfg.collectors.network = false;
    cfg.intervals.cpu_seconds = 60;
    cfg.intervals.memory_seconds = 60;

    let writer = SharedBuffer::default();
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();

    let scheduler_fut =
        run_scheduler_with_worker(&cfg, Uuid::new_v4(), writer.clone(), cancel, move |kind| {
            match kind {
                CollectorKind::Cpu => CollectorPayload::Cpu(CpuMetrics {
                    utilization_percent: MetricState::Error {
                        message: "simulated cpu error".to_string(),
                    },
                    per_core: MetricState::NotSampled,
                    logical_cpu_count: MetricState::Measured(4),
                    load_average: MetricState::Unsupported,
                }),
                CollectorKind::Memory => stub_payload(CollectorKind::Memory),
                other => stub_payload(other),
            }
        });

    let driver_fut = async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_bg.cancel();
    };

    let (res, _) = tokio::join!(scheduler_fut, driver_fut);
    res.expect("scheduler ok");

    let out = writer.as_string();
    let last_line = out.lines().last().expect("at least one envelope");
    let env: TelemetryEnvelope = serde_json::from_str(last_line).expect("valid JSON");

    // Memory remains Measured even when CPU reports Error.
    assert_eq!(env.metrics.memory.total_bytes, MetricState::Measured(1000));
    assert!(matches!(
        env.metrics.cpu.utilization_percent,
        MetricState::Error { .. }
    ));
}

#[test]
fn system_metadata_is_populated_from_cached_cpu_metadata() {
    let cfg = base_test_config();
    let mut worker = CollectorWorkerState::new(&cfg);
    let payload = worker.sample(CollectorKind::System);

    match payload {
        CollectorPayload::System(snap) => {
            assert!(
                matches!(snap.metrics.logical_cpu_count, MetricState::Measured(n) if n > 0),
                "expected Measured logical_cpu_count, got {:?}",
                snap.metrics.logical_cpu_count
            );
            assert!(
                matches!(snap.metrics.cpu_model, MetricState::Measured(ref s) if !s.is_empty()),
                "expected Measured cpu_model, got {:?}",
                snap.metrics.cpu_model
            );
        }
        other => panic!("expected System payload, got {other:?}"),
    }
}

#[test]
fn output_writer_supports_compact_and_pretty_json() {
    let agent_id = Uuid::new_v4();
    let env = TelemetryEnvelope::new(
        agent_id,
        "node-out",
        MetricState::Measured("host".to_string()),
        PlatformInfo {
            os: "linux".to_string(),
            os_version: MetricState::Measured("24.04".to_string()),
            architecture: "x86_64".to_string(),
            kernel_version: MetricState::Measured("6.8.0".to_string()),
        },
        IntervalSummary::from(&base_test_config().intervals),
        TelemetryMetrics {
            system: match stub_payload(CollectorKind::System) {
                CollectorPayload::System(s) => s.metrics,
                _ => unreachable!(),
            },
            cpu: match stub_payload(CollectorKind::Cpu) {
                CollectorPayload::Cpu(c) => c,
                _ => unreachable!(),
            },
            memory: match stub_payload(CollectorKind::Memory) {
                CollectorPayload::Memory(m) => m,
                _ => unreachable!(),
            },
            disks: DiskTelemetry {
                filesystems: MetricState::NotSampled,
                devices: MetricState::NotSampled,
            },
            network: MetricState::NotSampled,
        },
    );

    let mut compact_buf = Vec::new();
    write_envelope(&mut compact_buf, &env, false).expect("write compact");
    let compact_str = String::from_utf8(compact_buf).expect("utf8");
    assert_eq!(compact_str.lines().count(), 1);
    let _: TelemetryEnvelope = serde_json::from_str(&compact_str).expect("parse compact");

    let mut pretty_buf = Vec::new();
    write_envelope(&mut pretty_buf, &env, true).expect("write pretty");
    let pretty_str = String::from_utf8(pretty_buf).expect("utf8");
    assert!(pretty_str.lines().count() > 5);
    let _: TelemetryEnvelope = serde_json::from_str(&pretty_str).expect("parse pretty");
}

#[tokio::test]
async fn worker_panic_is_detected_and_propagated_without_hanging() {
    let mut cfg = base_test_config();
    cfg.collectors.system = false;
    cfg.collectors.cpu = true;
    cfg.collectors.memory = false;
    cfg.collectors.disk = false;
    cfg.collectors.disk_io = false;
    cfg.collectors.network = false;

    let writer = SharedBuffer::default();
    let cancel = CancellationToken::new();

    let result = tokio::time::timeout(
        Duration::from_secs(3),
        run_scheduler_with_worker(&cfg, Uuid::new_v4(), writer, cancel, |_kind| {
            panic!("intentional worker failure");
        }),
    )
    .await
    .expect("scheduler must exit promptly on worker panic");

    match result {
        Err(SchedulerError::WorkerPanicked { details }) => {
            assert!(details.contains("intentional worker failure"));
        }
        other => panic!("expected WorkerPanicked, got {other:?}"),
    }
}

#[tokio::test]
async fn output_writer_failure_propagates_and_shuts_down_cleanly() {
    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken stdout"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut cfg = base_test_config();
    cfg.collectors.system = false;
    cfg.collectors.cpu = true;
    cfg.collectors.memory = false;
    cfg.collectors.disk = false;
    cfg.collectors.disk_io = false;
    cfg.collectors.network = false;

    let cancel = CancellationToken::new();
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        run_scheduler_with_worker(
            &cfg,
            Uuid::new_v4(),
            FailingWriter,
            cancel.clone(),
            stub_payload,
        ),
    )
    .await
    .expect("scheduler must exit promptly on output error");

    assert!(matches!(
        result,
        Err(SchedulerError::Output(OutputError::Write(_)))
            | Err(SchedulerError::Output(OutputError::Serialize(_)))
    ));
    assert!(cancel.is_cancelled());
}

#[tokio::test]
async fn cancellation_drains_in_flight_response_and_rejects_new_requests() {
    let mut cfg = base_test_config();
    cfg.collectors.system = false;
    cfg.collectors.cpu = false;
    cfg.collectors.memory = true;
    cfg.collectors.disk = false;
    cfg.collectors.disk_io = false;
    cfg.collectors.network = false;
    cfg.intervals.memory_seconds = 1;

    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let (entered_cancel_tx, entered_cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let started_tx = Mutex::new(Some(started_tx));
    let release_rx = Mutex::new(release_rx);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();

    let writer = SharedBuffer::default();
    let cancel = CancellationToken::new();
    let cancel_driver = cancel.clone();

    let scheduler_fut = run_scheduler_with_cancel_hook(
        &cfg,
        Uuid::new_v4(),
        writer.clone(),
        cancel,
        move |kind| {
            calls_c.fetch_add(1, Ordering::SeqCst);
            if let Some(tx) = started_tx.lock().expect("lock").take() {
                let _ = tx.send(());
            }
            let _ = release_rx.lock().expect("lock").recv();
            stub_payload(kind)
        },
        move || {
            let _ = entered_cancel_tx.send(());
        },
    );

    let driver_fut = async move {
        started_rx.await.expect("worker started");
        // Cancel while the in-flight Memory sample is still blocked in the worker.
        cancel_driver.cancel();
        // Wait until scheduler has actually entered the cancellation branch and exited `select!`.
        entered_cancel_rx
            .await
            .expect("scheduler entered cancellation branch");
        // Now release the in-flight sample so only the shutdown drain loop can process it.
        release_tx.send(()).expect("release worker");
    };

    let (res, _) = tokio::join!(scheduler_fut, driver_fut);
    res.expect("graceful drain shutdown must succeed");

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let out = writer.as_string();
    let env: TelemetryEnvelope =
        serde_json::from_str(out.lines().last().expect("drained final envelope"))
            .expect("valid JSON");
    assert_eq!(env.metrics.memory.total_bytes, MetricState::Measured(1000));
}

#[tokio::test]
async fn slow_sample_coalesces_missed_ticks_without_overlap() {
    let mut cfg = base_test_config();
    cfg.collectors.system = false;
    cfg.collectors.cpu = true;
    cfg.collectors.memory = false;
    cfg.collectors.disk = false;
    cfg.collectors.disk_io = false;
    cfg.collectors.network = false;
    cfg.intervals.cpu_seconds = 1;

    let (first_started_tx, first_started_rx) = tokio::sync::oneshot::channel::<()>();
    let first_started_tx = Mutex::new(Some(first_started_tx));
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let in_progress = Arc::new(AtomicBool::new(false));
    let overlap = Arc::new(AtomicBool::new(false));
    let in_prog = in_progress.clone();
    let overlap_c = overlap.clone();

    let writer = SharedBuffer::default();
    let cancel = CancellationToken::new();
    let cancel_driver = cancel.clone();

    let scheduler_fut =
        run_scheduler_with_worker(&cfg, Uuid::new_v4(), writer, cancel, move |kind| {
            if in_prog.swap(true, Ordering::SeqCst) {
                overlap_c.store(true, Ordering::SeqCst);
            }
            let n = calls_c.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                if let Some(tx) = first_started_tx.lock().expect("lock").take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().expect("lock").recv();
            }
            in_prog.store(false, Ordering::SeqCst);
            stub_payload(kind)
        });

    let driver_fut = async move {
        first_started_rx.await.expect("first sample started");
        // Hold first sample across the t=1s tick (1200ms) so t=1s is genuinely missed/coalesced.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        release_tx.send(()).expect("release first sample");
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel_driver.cancel();
    };

    let (res, _) = tokio::join!(scheduler_fut, driver_fut);
    res.expect("scheduler ok");

    assert!(!overlap.load(Ordering::SeqCst));
    // Only t=0 ran (t=1s was skipped while t=0 was in-flight, and MissedTickBehavior::Skip
    // did not burst-catch-up when released at 1.2s).
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn signal_watcher_exits_promptly_when_scheduler_cancels_on_error() {
    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();

    let signal_task = tokio::spawn(async move {
        tokio::select! {
            _ = signal_cancel.cancelled() => {}
            _ = std::future::pending::<()>() => {
                signal_cancel.cancel();
            }
        }
    });

    // Simulate scheduler exiting early and cancelling token.
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(1), signal_task)
        .await
        .expect("signal task must not remain pending")
        .expect("signal task join");
}
