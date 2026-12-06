use crate::config::settings::IntervalConfig;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Current telemetry envelope schema version.
pub const SCHEMA_VERSION: &str = "1.0";

/// Explicit representation of a metric's value or collection status.
///
/// Never encodes missing, unsupported, disabled, or failed metrics as zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum MetricState<T> {
    /// Successful measurement, including a legitimate zero.
    Measured(T),
    /// Metric is not supported on the current operating system or hardware.
    Unsupported,
    /// Collector or metric is disabled in configuration.
    Disabled,
    /// Collector is enabled, but a valid sample is not yet available (e.g., warmup or first delta).
    NotSampled,
    /// Collector encountered an explicit error while reading this metric.
    Error { message: String },
    /// Metric is temporarily unavailable due to transient OS or device state.
    Unavailable { reason: String },
}

impl<T> MetricState<T> {
    /// Returns `true` if this metric holds a measured value.
    pub fn is_measured(&self) -> bool {
        matches!(self, Self::Measured(_))
    }

    /// Returns a reference to the measured value if present.
    pub fn measured_value(&self) -> Option<&T> {
        match self {
            Self::Measured(v) => Some(v),
            _ => None,
        }
    }
}

/// Top-level versioned telemetry envelope emitted by the monitoring agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEnvelope {
    pub schema_version: String,
    pub message_id: Uuid,
    pub agent_id: Uuid,
    pub node_id: String,
    pub timestamp_utc: DateTime<Utc>,
    pub hostname: MetricState<String>,
    pub platform: PlatformInfo,
    pub agent_version: String,
    pub intervals: IntervalSummary,
    pub metrics: TelemetryMetrics,
}

impl TelemetryEnvelope {
    /// Constructs a new [`TelemetryEnvelope`] with a fresh `message_id`, current UTC timestamp,
    /// current `SCHEMA_VERSION`, and package `agent_version`.
    pub fn new(
        agent_id: Uuid,
        node_id: impl Into<String>,
        hostname: MetricState<String>,
        platform: PlatformInfo,
        intervals: IntervalSummary,
        metrics: TelemetryMetrics,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            message_id: Uuid::new_v4(),
            agent_id,
            node_id: node_id.into(),
            timestamp_utc: Utc::now(),
            hostname,
            platform,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            intervals,
            metrics,
        }
    }
}

/// Operating system and architecture metadata for the monitored host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub os: String,
    pub os_version: MetricState<String>,
    pub architecture: String,
    pub kernel_version: MetricState<String>,
}

/// Configured collection intervals included in each envelope for downstream context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntervalSummary {
    pub cpu_seconds: u64,
    pub memory_seconds: u64,
    pub network_seconds: u64,
    pub disk_seconds: u64,
    pub disk_io_seconds: u64,
    pub system_seconds: u64,
}

impl From<&IntervalConfig> for IntervalSummary {
    fn from(cfg: &IntervalConfig) -> Self {
        Self {
            cpu_seconds: cfg.cpu_seconds,
            memory_seconds: cfg.memory_seconds,
            network_seconds: cfg.network_seconds,
            disk_seconds: cfg.disk_seconds,
            disk_io_seconds: cfg.disk_io_seconds,
            system_seconds: cfg.system_seconds,
        }
    }
}

/// Core MVP metric groups.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryMetrics {
    pub system: SystemMetrics,
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub disks: DiskTelemetry,
    pub network: MetricState<Vec<NetworkMetrics>>,
}

/// Static and slowly changing host system metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub hostname: MetricState<String>,
    pub os_name: MetricState<String>,
    pub os_version: MetricState<String>,
    pub kernel_version: MetricState<String>,
    pub architecture: String,
    pub cpu_model: MetricState<String>,
    pub logical_cpu_count: MetricState<u32>,
    pub uptime_seconds: MetricState<u64>,
    pub boot_time_utc: MetricState<DateTime<Utc>>,
}

/// CPU utilization and load average metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuMetrics {
    pub utilization_percent: MetricState<f64>,
    pub per_core: MetricState<Vec<LogicalCpuMetrics>>,
    pub logical_cpu_count: MetricState<u32>,
    pub load_average: MetricState<LoadAverage>,
}

/// Utilization metrics for a single logical CPU.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogicalCpuMetrics {
    /// Deterministic logical CPU identifier (e.g., `"cpu0"`, `"cpu1"`).
    pub id: String,
    pub utilization_percent: MetricState<f64>,
}

/// Unix-style 1m / 5m / 15m load averages.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadAverage {
    pub one_minute: f64,
    pub five_minutes: f64,
    pub fifteen_minutes: f64,
}

/// Physical and swap memory metrics.
///
/// Platform semantics:
/// - Linux: `available_bytes` maps to `MemAvailable`, `free_bytes` maps to `MemFree`.
/// - Windows: `available_bytes` maps to available physical memory (`ullAvailPhys`);
///   `free_bytes` is `Unsupported` because Windows does not expose a distinct `MemFree`
///   separate from `Available`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryMetrics {
    pub total_bytes: MetricState<u64>,
    pub used_bytes: MetricState<u64>,
    pub available_bytes: MetricState<u64>,
    pub free_bytes: MetricState<u64>,
    pub utilization_percent: MetricState<f64>,
    pub swap: SwapMetrics,
}

/// Swap / pagefile memory metrics.
///
/// Platform semantics:
/// - Linux: `total_bytes`, `used_bytes`, and `free_bytes` map to kernel swap space.
/// - Windows: derived from Windows pagefile/commit limits (`CommitLimit - PhysicalTotal`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwapMetrics {
    pub total_bytes: MetricState<u64>,
    pub used_bytes: MetricState<u64>,
    pub free_bytes: MetricState<u64>,
    pub utilization_percent: MetricState<f64>,
}

/// Filesystem capacity and physical disk I/O telemetry, kept strictly separate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskTelemetry {
    pub filesystems: MetricState<Vec<FilesystemMetrics>>,
    pub devices: MetricState<Vec<DiskIoMetrics>>,
}

/// Capacity and usage metrics for a single mounted filesystem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilesystemMetrics {
    pub id: String,
    pub mount_point: String,
    pub device_name: MetricState<String>,
    pub filesystem: MetricState<String>,
    pub kind: MetricState<FilesystemKind>,
    pub is_removable: MetricState<bool>,
    pub total_bytes: MetricState<u64>,
    pub available_bytes: MetricState<u64>,
    pub used_bytes: MetricState<u64>,
    pub utilization_percent: MetricState<f64>,
}

/// Underlying storage media kind where reported by the OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemKind {
    Hdd,
    Ssd,
    Unknown,
}

/// Cumulative I/O counters and derived throughput for a physical block device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskIoMetrics {
    pub id: String,
    pub read_bytes: MetricState<u64>,
    pub written_bytes: MetricState<u64>,
    pub read_operations: MetricState<u64>,
    pub write_operations: MetricState<u64>,
    pub read_bytes_per_sec: MetricState<f64>,
    pub write_bytes_per_sec: MetricState<f64>,
}

/// Cumulative counters and derived throughput for a single network interface.
///
/// Note: Interfaces may represent overlapping traffic (e.g., physical NIC + bridge + VPN tunnel);
/// consumers must not sum interface counters as a global unique traffic total.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkMetrics {
    pub id: String,
    pub name: String,
    pub classification: MetricState<InterfaceKind>,
    pub operational_state: MetricState<InterfaceState>,
    pub received_bytes: MetricState<u64>,
    pub transmitted_bytes: MetricState<u64>,
    pub received_packets: MetricState<u64>,
    pub transmitted_packets: MetricState<u64>,
    pub rx_bytes_per_sec: MetricState<f64>,
    pub tx_bytes_per_sec: MetricState<f64>,
    pub rx_packets_per_sec: MetricState<f64>,
    pub tx_packets_per_sec: MetricState<f64>,
}

/// Conservative OS-evidenced classification of a network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Physical,
    Loopback,
    Tunnel,
    Virtual,
    Unknown,
}

/// Operational link state of a network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceState {
    Up,
    Down,
    Unknown,
}
