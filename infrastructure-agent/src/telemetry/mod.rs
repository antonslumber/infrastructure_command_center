pub mod schema;

pub use schema::{
    CpuMetrics, DiskMetrics, InterfaceState, IntervalSummary, LoadAverage, LogicalCpuMetrics,
    MemoryMetrics, MetricState, NetworkMetrics, PlatformInfo, SwapMetrics, SystemMetrics,
    TelemetryEnvelope, TelemetryMetrics, SCHEMA_VERSION,
};
