use crate::collectors::cpu::{CpuCollector, CpuMetadata};
use crate::collectors::disk::DiskCollector;
use crate::collectors::memory::MemoryCollector;
use crate::collectors::network::NetworkCollector;
use crate::collectors::system::{collect_system, SystemSnapshot};
use crate::config::settings::{
    AgentConfig, CollectorToggleConfig, DiskFilterConfig, NetworkFilterConfig,
};
use crate::output::{write_envelope, OutputError};
use crate::telemetry::{
    CpuMetrics, DiskIoMetrics, DiskTelemetry, FilesystemMetrics, IntervalSummary, MemoryMetrics,
    MetricState, NetworkMetrics, PlatformInfo, SwapMetrics, SystemMetrics, TelemetryEnvelope,
    TelemetryMetrics,
};
use std::any::Any;
use std::io::Write;
use std::sync::mpsc::{self, TrySendError};
use std::thread;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::mpsc as tokio_mpsc;
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

const WORKER_CHANNEL_CAPACITY: usize = 8;

/// Errors returned by the agent scheduler and collector worker lifecycle.
#[derive(Debug, Error)]
pub enum SchedulerError {
    #[error("failed to spawn collector worker thread: {0}")]
    WorkerSpawn(#[source] std::io::Error),

    #[error("telemetry output failed: {0}")]
    Output(#[from] OutputError),

    #[error("collector worker panicked: {details}")]
    WorkerPanicked { details: String },

    #[error("collector worker exited unexpectedly")]
    WorkerExitedUnexpectedly,
}

/// Identifies each independently scheduled collector operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CollectorKind {
    System = 0,
    Cpu = 1,
    Memory = 2,
    DiskFs = 3,
    DiskIo = 4,
    Network = 5,
}

impl CollectorKind {
    const COUNT: usize = 6;

    fn index(self) -> usize {
        self as usize
    }

    fn label(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::DiskFs => "disk_filesystems",
            Self::DiskIo => "disk_io",
            Self::Network => "network",
        }
    }
}

/// Result returned by the dedicated collector worker thread.
#[derive(Debug, Clone)]
pub enum CollectorPayload {
    System(Box<SystemSnapshot>),
    Cpu(CpuMetrics),
    Memory(MemoryMetrics),
    DiskFs(MetricState<Vec<FilesystemMetrics>>),
    DiskIo(MetricState<Vec<DiskIoMetrics>>),
    Network(MetricState<Vec<NetworkMetrics>>),
}

impl CollectorPayload {
    pub fn kind(&self) -> CollectorKind {
        match self {
            Self::System(_) => CollectorKind::System,
            Self::Cpu(_) => CollectorKind::Cpu,
            Self::Memory(_) => CollectorKind::Memory,
            Self::DiskFs(_) => CollectorKind::DiskFs,
            Self::DiskIo(_) => CollectorKind::DiskIo,
            Self::Network(_) => CollectorKind::Network,
        }
    }
}

/// Owns all stateful collectors exclusively on the dedicated worker thread.
///
/// Trade-off: A single worker thread serializes collector calls across ticks, so a slow
/// disk or network enumeration can briefly delay another collector queued in the same
/// tick. In exchange, we avoid `Arc<Mutex<...>>`, avoid `spawn_blocking` pool churn,
/// and keep Tokio reactor threads completely non-blocking.
pub struct CollectorWorkerState {
    toggles: CollectorToggleConfig,
    disk_filter: DiskFilterConfig,
    network_filter: NetworkFilterConfig,
    cpu: CpuCollector,
    cpu_metadata: CpuMetadata,
    memory: MemoryCollector,
    disk: DiskCollector,
    network: NetworkCollector,
}

impl CollectorWorkerState {
    /// Initializes all collectors once from [`AgentConfig`] and caches static [`CpuMetadata`].
    pub fn new(config: &AgentConfig) -> Self {
        let cpu = CpuCollector::new();
        let cpu_metadata = cpu.metadata().clone();

        Self {
            toggles: config.collectors.clone(),
            disk_filter: config.disk.clone(),
            network_filter: config.network.clone(),
            cpu,
            cpu_metadata,
            memory: MemoryCollector::new(),
            disk: DiskCollector::new(),
            network: NetworkCollector::new(),
        }
    }

    /// Executes a single collector sample using retained collector state.
    pub fn sample(&mut self, kind: CollectorKind) -> CollectorPayload {
        match kind {
            CollectorKind::System => {
                if !self.toggles.system {
                    return CollectorPayload::System(Box::new(disabled_system_snapshot()));
                }
                let mut snap = collect_system();
                snap.metrics.cpu_model = self.cpu_metadata.model.clone();
                snap.metrics.logical_cpu_count = self.cpu_metadata.logical_cpu_count.clone();
                CollectorPayload::System(Box::new(snap))
            }
            CollectorKind::Cpu => CollectorPayload::Cpu(self.cpu.sample(self.toggles.cpu)),
            CollectorKind::Memory => {
                CollectorPayload::Memory(self.memory.sample(self.toggles.memory))
            }
            CollectorKind::DiskFs => CollectorPayload::DiskFs(
                self.disk
                    .sample_filesystems(self.toggles.disk, &self.disk_filter),
            ),
            CollectorKind::DiskIo => {
                CollectorPayload::DiskIo(self.disk.sample_devices(self.toggles.disk_io))
            }
            CollectorKind::Network => CollectorPayload::Network(
                self.network
                    .sample(self.toggles.network, &self.network_filter),
            ),
        }
    }
}

/// Holds the latest normalized state for every metric group between independent ticks.
///
/// Limitation: `TelemetryEnvelope.timestamp_utc` reflects when the envelope was emitted,
/// while each metric group reflects its most recent completed sample at its configured interval.
struct TelemetryState {
    hostname: MetricState<String>,
    platform: PlatformInfo,
    system: SystemMetrics,
    cpu: CpuMetrics,
    memory: MemoryMetrics,
    disks: DiskTelemetry,
    network: MetricState<Vec<NetworkMetrics>>,
    last_error_logged: [Option<String>; CollectorKind::COUNT],
}

impl TelemetryState {
    fn new(toggles: &CollectorToggleConfig) -> Self {
        fn state_for<T>(enabled: bool) -> MetricState<T> {
            if enabled {
                MetricState::NotSampled
            } else {
                MetricState::Disabled
            }
        }

        Self {
            hostname: state_for(toggles.system),
            platform: PlatformInfo {
                os: std::env::consts::OS.to_string(),
                os_version: state_for(toggles.system),
                architecture: std::env::consts::ARCH.to_string(),
                kernel_version: state_for(toggles.system),
            },
            system: SystemMetrics {
                hostname: state_for(toggles.system),
                os_name: state_for(toggles.system),
                os_version: state_for(toggles.system),
                kernel_version: state_for(toggles.system),
                architecture: std::env::consts::ARCH.to_string(),
                cpu_model: state_for(toggles.system),
                logical_cpu_count: state_for(toggles.system),
                uptime_seconds: state_for(toggles.system),
                boot_time_utc: state_for(toggles.system),
            },
            cpu: CpuMetrics {
                utilization_percent: state_for(toggles.cpu),
                per_core: state_for(toggles.cpu),
                logical_cpu_count: state_for(toggles.cpu),
                load_average: state_for(toggles.cpu),
            },
            memory: MemoryMetrics {
                total_bytes: state_for(toggles.memory),
                used_bytes: state_for(toggles.memory),
                available_bytes: state_for(toggles.memory),
                free_bytes: state_for(toggles.memory),
                utilization_percent: state_for(toggles.memory),
                swap: SwapMetrics {
                    total_bytes: state_for(toggles.memory),
                    used_bytes: state_for(toggles.memory),
                    free_bytes: state_for(toggles.memory),
                    utilization_percent: state_for(toggles.memory),
                },
            },
            disks: DiskTelemetry {
                filesystems: state_for(toggles.disk),
                devices: state_for(toggles.disk_io),
            },
            network: state_for(toggles.network),
            last_error_logged: Default::default(),
        }
    }

    fn apply(&mut self, payload: CollectorPayload) {
        let kind = payload.kind();
        let err_msg = match &payload {
            CollectorPayload::System(snap) => {
                let msg = extract_system_error(&snap.metrics);
                self.hostname = snap.metrics.hostname.clone();
                self.platform = snap.platform.clone();
                self.system = snap.metrics.clone();
                msg
            }
            CollectorPayload::Cpu(cpu) => {
                let msg = extract_cpu_error(cpu);
                self.cpu = cpu.clone();
                msg
            }
            CollectorPayload::Memory(mem) => {
                let msg = extract_memory_error(mem);
                self.memory = mem.clone();
                msg
            }
            CollectorPayload::DiskFs(fs) => {
                let msg = extract_filesystems_error(fs);
                self.disks.filesystems = fs.clone();
                msg
            }
            CollectorPayload::DiskIo(devs) => {
                let msg = extract_disk_io_error(devs);
                self.disks.devices = devs.clone();
                msg
            }
            CollectorPayload::Network(net) => {
                let msg = extract_network_error(net);
                self.network = net.clone();
                msg
            }
        };

        let idx = kind.index();
        match err_msg {
            Some(msg) => {
                if self.last_error_logged[idx].as_deref() != Some(msg.as_str()) {
                    warn!(collector = kind.label(), reason = %msg, "collector reported error");
                    self.last_error_logged[idx] = Some(msg);
                } else {
                    debug!(collector = kind.label(), reason = %msg, "collector error persists");
                }
            }
            None => {
                self.last_error_logged[idx] = None;
            }
        }
    }

    fn build_envelope(
        &self,
        agent_id: Uuid,
        node_id: &str,
        intervals: IntervalSummary,
    ) -> TelemetryEnvelope {
        TelemetryEnvelope::new(
            agent_id,
            node_id,
            self.hostname.clone(),
            self.platform.clone(),
            intervals,
            TelemetryMetrics {
                system: self.system.clone(),
                cpu: self.cpu.clone(),
                memory: self.memory.clone(),
                disks: self.disks.clone(),
                network: self.network.clone(),
            },
        )
    }
}

/// Runs the production monitoring scheduler until `cancel` is triggered or a fatal error occurs.
pub async fn run_agent<W: Write>(
    config: &AgentConfig,
    agent_id: Uuid,
    writer: W,
    cancel: CancellationToken,
) -> Result<(), SchedulerError> {
    let mut worker_state = CollectorWorkerState::new(config);
    run_scheduler_with_worker(config, agent_id, writer, cancel, move |kind| {
        worker_state.sample(kind)
    })
    .await
}

/// Runs the scheduler against an injected worker sampling closure.
///
/// Shutdown semantics:
/// - On cancellation, stops scheduling new requests, drops `req_tx` so the worker exits
///   after finishing any in-progress sample, drains all completed responses from `res_rx`,
///   emits a final envelope if any responses were drained, and joins the worker thread.
/// - Note: Rust cannot safely force-kill an OS thread blocked inside a platform API/FFI call;
///   `join()` waits for an in-progress sample to return.
pub async fn run_scheduler_with_worker<W, F>(
    config: &AgentConfig,
    agent_id: Uuid,
    writer: W,
    cancel: CancellationToken,
    sample_fn: F,
) -> Result<(), SchedulerError>
where
    W: Write,
    F: FnMut(CollectorKind) -> CollectorPayload + Send + 'static,
{
    run_scheduler_with_cancel_hook(config, agent_id, writer, cancel, sample_fn, || {}).await
}

/// Internal/testable entry point allowing tests to observe the exact moment the
/// scheduler enters the cancellation branch before releasing an in-flight worker.
#[doc(hidden)]
pub async fn run_scheduler_with_cancel_hook<W, F, H>(
    config: &AgentConfig,
    agent_id: Uuid,
    mut writer: W,
    cancel: CancellationToken,
    mut sample_fn: F,
    on_cancel: H,
) -> Result<(), SchedulerError>
where
    W: Write,
    F: FnMut(CollectorKind) -> CollectorPayload + Send + 'static,
    H: FnOnce() + Send,
{
    let (req_tx, req_rx) = mpsc::sync_channel::<CollectorKind>(WORKER_CHANNEL_CAPACITY);
    let (res_tx, mut res_rx) = tokio_mpsc::channel::<CollectorPayload>(WORKER_CHANNEL_CAPACITY);

    let worker_handle = thread::Builder::new()
        .name("icc-collector-worker".to_string())
        .spawn(move || {
            while let Ok(kind) = req_rx.recv() {
                let payload = sample_fn(kind);
                if res_tx.blocking_send(payload).is_err() {
                    break;
                }
            }
        })
        .map_err(SchedulerError::WorkerSpawn)?;

    let mut state = TelemetryState::new(&config.collectors);
    let mut in_flight = [false; CollectorKind::COUNT];
    let intervals_summary = IntervalSummary::from(&config.intervals);

    let mut sys_interval = make_interval(config.intervals.system_seconds);
    let mut cpu_interval = make_interval(config.intervals.cpu_seconds);
    let mut mem_interval = make_interval(config.intervals.memory_seconds);
    let mut disk_fs_interval = make_interval(config.intervals.disk_seconds);
    let mut disk_io_interval = make_interval(config.intervals.disk_io_seconds);
    let mut net_interval = make_interval(config.intervals.network_seconds);

    let any_enabled = config.collectors.system
        || config.collectors.cpu
        || config.collectors.memory
        || config.collectors.disk
        || config.collectors.disk_io
        || config.collectors.network;

    if !any_enabled {
        let envelope =
            state.build_envelope(agent_id, &config.agent.node_id, intervals_summary.clone());
        if let Err(err) = write_envelope(&mut writer, &envelope, config.output.pretty) {
            error!(error = %err, "failed to write initial disabled telemetry envelope");
            cancel.cancel();
            drop(req_tx);
            drop(res_rx);
            let _ = join_worker(worker_handle).await;
            return Err(SchedulerError::Output(err));
        }
    }

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!("shutdown signal received; stopping scheduler");
                on_cancel();
                break;
            }
            maybe_payload = res_rx.recv() => {
                let Some(payload) = maybe_payload else {
                    error!("collector worker channel closed unexpectedly");
                    drop(req_tx);
                    drop(res_rx);
                    return Err(match join_worker(worker_handle).await {
                        Ok(()) => SchedulerError::WorkerExitedUnexpectedly,
                        Err(err) => err,
                    });
                };

                in_flight[payload.kind().index()] = false;
                state.apply(payload);

                // Drain any concurrently completed samples before emitting one envelope.
                while let Ok(extra) = res_rx.try_recv() {
                    in_flight[extra.kind().index()] = false;
                    state.apply(extra);
                }

                let envelope = state.build_envelope(
                    agent_id,
                    &config.agent.node_id,
                    intervals_summary.clone(),
                );
                if let Err(err) = write_envelope(&mut writer, &envelope, config.output.pretty) {
                    error!(error = %err, "failed to write telemetry envelope; shutting down");
                    cancel.cancel();
                    drop(req_tx);
                    drop(res_rx);
                    let _ = join_worker(worker_handle).await;
                    return Err(SchedulerError::Output(err));
                }
            }
            _ = sys_interval.tick(), if config.collectors.system => {
                dispatch_sample(CollectorKind::System, &req_tx, &mut in_flight);
            }
            _ = cpu_interval.tick(), if config.collectors.cpu => {
                dispatch_sample(CollectorKind::Cpu, &req_tx, &mut in_flight);
            }
            _ = mem_interval.tick(), if config.collectors.memory => {
                dispatch_sample(CollectorKind::Memory, &req_tx, &mut in_flight);
            }
            _ = disk_fs_interval.tick(), if config.collectors.disk => {
                dispatch_sample(CollectorKind::DiskFs, &req_tx, &mut in_flight);
            }
            _ = disk_io_interval.tick(), if config.collectors.disk_io => {
                dispatch_sample(CollectorKind::DiskIo, &req_tx, &mut in_flight);
            }
            _ = net_interval.tick(), if config.collectors.network => {
                dispatch_sample(CollectorKind::Network, &req_tx, &mut in_flight);
            }
        }
    }

    // 1-3. Stop accepting new requests and close req_tx so worker finishes any
    // in-progress sample and exits `req_rx.recv()`, dropping `res_tx`.
    drop(req_tx);

    // 4-6. Drain all completed responses (bounded by WORKER_CHANNEL_CAPACITY + in-flight).
    let mut drained_any = false;
    while let Some(payload) = res_rx.recv().await {
        in_flight[payload.kind().index()] = false;
        state.apply(payload);
        drained_any = true;
    }

    // 7. Emit final telemetry envelope if any completed responses were drained.
    let mut output_err: Option<OutputError> = None;
    if drained_any {
        let envelope = state.build_envelope(agent_id, &config.agent.node_id, intervals_summary);
        if let Err(err) = write_envelope(&mut writer, &envelope, config.output.pretty) {
            error!(error = %err, "failed to write final telemetry envelope during shutdown");
            output_err = Some(err);
        }
    }

    // 8-9. Close response receiver and join the worker thread.
    drop(res_rx);
    join_worker(worker_handle).await?;

    if let Some(err) = output_err {
        return Err(SchedulerError::Output(err));
    }

    info!("collector worker stopped cleanly");
    Ok(())
}

async fn join_worker(worker_handle: thread::JoinHandle<()>) -> Result<(), SchedulerError> {
    match tokio::task::spawn_blocking(move || worker_handle.join()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(panic_payload)) => {
            let details = format_panic_payload(panic_payload);
            error!(panic = %details, "collector worker thread panicked");
            Err(SchedulerError::WorkerPanicked { details })
        }
        Err(join_err) => {
            error!(error = %join_err, "failed to await collector worker join task");
            Err(SchedulerError::WorkerPanicked {
                details: "join task cancelled or panicked".to_string(),
            })
        }
    }
}

fn format_panic_payload(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

fn make_interval(seconds: u64) -> time::Interval {
    let mut iv = time::interval(Duration::from_secs(seconds));
    iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
    iv
}

fn dispatch_sample(
    kind: CollectorKind,
    req_tx: &mpsc::SyncSender<CollectorKind>,
    in_flight: &mut [bool; CollectorKind::COUNT],
) {
    let idx = kind.index();
    if in_flight[idx] {
        debug!(
            collector = kind.label(),
            "skipping tick because previous sample is still in flight"
        );
        return;
    }

    match req_tx.try_send(kind) {
        Ok(()) => {
            in_flight[idx] = true;
        }
        Err(TrySendError::Full(_)) => {
            warn!(
                collector = kind.label(),
                "worker request queue full; skipping tick"
            );
        }
        Err(TrySendError::Disconnected(_)) => {
            debug!(
                collector = kind.label(),
                "worker channel disconnected during shutdown"
            );
        }
    }
}

fn extract_state_error<T>(state: &MetricState<T>) -> Option<String> {
    match state {
        MetricState::Error { message } => Some(message.clone()),
        MetricState::Unavailable { reason } => Some(reason.clone()),
        _ => None,
    }
}

fn extract_system_error(m: &SystemMetrics) -> Option<String> {
    extract_state_error(&m.hostname)
        .or_else(|| extract_state_error(&m.os_name))
        .or_else(|| extract_state_error(&m.os_version))
        .or_else(|| extract_state_error(&m.kernel_version))
        .or_else(|| extract_state_error(&m.cpu_model))
        .or_else(|| extract_state_error(&m.logical_cpu_count))
        .or_else(|| extract_state_error(&m.uptime_seconds))
        .or_else(|| extract_state_error(&m.boot_time_utc))
}

fn extract_cpu_error(m: &CpuMetrics) -> Option<String> {
    if let Some(err) = extract_state_error(&m.utilization_percent)
        .or_else(|| extract_state_error(&m.per_core))
        .or_else(|| extract_state_error(&m.logical_cpu_count))
    {
        return Some(err);
    }
    if let MetricState::Measured(cores) = &m.per_core {
        for core in cores {
            if let Some(err) = extract_state_error(&core.utilization_percent) {
                return Some(format!("{}: {err}", core.id));
            }
        }
    }
    None
}

fn extract_memory_error(m: &MemoryMetrics) -> Option<String> {
    extract_state_error(&m.total_bytes)
        .or_else(|| extract_state_error(&m.used_bytes))
        .or_else(|| extract_state_error(&m.available_bytes))
        .or_else(|| extract_state_error(&m.utilization_percent))
        .or_else(|| extract_state_error(&m.swap.total_bytes))
        .or_else(|| extract_state_error(&m.swap.used_bytes))
        .or_else(|| extract_state_error(&m.swap.free_bytes))
}

fn extract_filesystems_error(state: &MetricState<Vec<FilesystemMetrics>>) -> Option<String> {
    if let Some(err) = extract_state_error(state) {
        return Some(err);
    }
    if let MetricState::Measured(list) = state {
        for fs in list {
            if let Some(err) = extract_state_error(&fs.total_bytes)
                .or_else(|| extract_state_error(&fs.available_bytes))
                .or_else(|| extract_state_error(&fs.used_bytes))
                .or_else(|| extract_state_error(&fs.utilization_percent))
            {
                return Some(format!("{}: {err}", fs.mount_point));
            }
        }
    }
    None
}

fn extract_disk_io_error(state: &MetricState<Vec<DiskIoMetrics>>) -> Option<String> {
    if let Some(err) = extract_state_error(state) {
        return Some(err);
    }
    if let MetricState::Measured(devs) = state {
        for dev in devs {
            if let Some(err) = extract_state_error(&dev.read_bytes)
                .or_else(|| extract_state_error(&dev.written_bytes))
                .or_else(|| extract_state_error(&dev.read_operations))
                .or_else(|| extract_state_error(&dev.write_operations))
                .or_else(|| extract_state_error(&dev.read_bytes_per_sec))
                .or_else(|| extract_state_error(&dev.write_bytes_per_sec))
            {
                return Some(format!("{}: {err}", dev.id));
            }
        }
    }
    None
}

fn extract_network_error(state: &MetricState<Vec<NetworkMetrics>>) -> Option<String> {
    if let Some(err) = extract_state_error(state) {
        return Some(err);
    }
    if let MetricState::Measured(ifaces) = state {
        for iface in ifaces {
            if let Some(err) = extract_state_error(&iface.operational_state)
                .or_else(|| extract_state_error(&iface.received_bytes))
                .or_else(|| extract_state_error(&iface.transmitted_bytes))
                .or_else(|| extract_state_error(&iface.received_packets))
                .or_else(|| extract_state_error(&iface.transmitted_packets))
                .or_else(|| extract_state_error(&iface.rx_bytes_per_sec))
                .or_else(|| extract_state_error(&iface.tx_bytes_per_sec))
                .or_else(|| extract_state_error(&iface.rx_packets_per_sec))
                .or_else(|| extract_state_error(&iface.tx_packets_per_sec))
            {
                return Some(format!("{}: {err}", iface.name));
            }
        }
    }
    None
}

fn disabled_system_snapshot() -> SystemSnapshot {
    SystemSnapshot {
        platform: PlatformInfo {
            os: std::env::consts::OS.to_string(),
            os_version: MetricState::Disabled,
            architecture: std::env::consts::ARCH.to_string(),
            kernel_version: MetricState::Disabled,
        },
        metrics: SystemMetrics {
            hostname: MetricState::Disabled,
            os_name: MetricState::Disabled,
            os_version: MetricState::Disabled,
            kernel_version: MetricState::Disabled,
            architecture: std::env::consts::ARCH.to_string(),
            cpu_model: MetricState::Disabled,
            logical_cpu_count: MetricState::Disabled,
            uptime_seconds: MetricState::Disabled,
            boot_time_utc: MetricState::Disabled,
        },
    }
}
