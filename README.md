# Infrastructure Command Center (ICC)

Infrastructure Command Center (ICC) is a cross-platform, Rust-first infrastructure monitoring and management platform under active development.

This repository currently implements **Phase 1: the standalone `infrastructure-agent`** (`infrastructure-agent/`).

---

## A. Project Overview

### What ICC Is

ICC is designed to monitor and manage heterogeneous hosts—such as Windows workstations, Linux servers (including Ubuntu), Contabo VPS nodes, and additional infrastructure—from a lightweight, provider-independent agent.

### Current Phase 1 Capabilities (Implemented)

The `infrastructure-agent` binary currently operates as a **standalone local monitoring process**:

- Loads and validates TOML configuration with environment variable overrides
- Persists a stable per-agent UUIDv4 (`agent_id`) in the configured state directory
- Runs six independent collector schedules on a Tokio runtime backed by a single dedicated OS collector worker thread
- Collects System, CPU, Memory/Swap, Disk Filesystem, Disk I/O, and Network Interface telemetry
- Normalizes all metrics into a versioned `TelemetryEnvelope` using explicit `MetricState` variants
- Emits JSON telemetry envelopes to `stdout` (compact NDJSON by default) and structured logs to `stderr`
- Supports graceful shutdown on `Ctrl+C` / `SIGINT` / `SIGTERM` (Unix) with in-flight response draining

### Long-Term Vision (Planned, Not Implemented)

Future phases will expand ICC into a full control-plane architecture:

- Central Rust backend / ingestion API
- Node registry and PostgreSQL telemetry storage
- Browser-based monitoring dashboard
- Private browser and management access exclusively over **Tailscale** (no public exposure of the management interface)
- AI-powered analysis and operational recommendations
- Carefully scoped, authenticated remote management and additional collectors (e.g., GPU)

> **Important:** None of the backend, database, HTTP transport, Tailscale, dashboard, AI, or remote-management features exist in Phase 1. `infrastructure-agent` has no network transport and exposes no listening ports or APIs.

---

## B. Architecture

In Phase 1, `infrastructure-agent` is a single self-contained process:

1. **Configuration & Validation** ([`config/`](infrastructure-agent/src/config/mod.rs)): Parses TOML into `AgentConfig`, applies `ICC_*` environment overrides, and validates `node_id`, `state_dir`, intervals (`1..=86400` seconds), and `logging.level`.
2. **Persistent Agent Identity** ([`config/mod.rs`](infrastructure-agent/src/config/mod.rs)): Resolves or atomically creates `<state_dir>/agent_id` containing a UUIDv4 using a temporary file and `hard_link` so concurrent startups converge safely without overwriting an existing ID.
3. **Collector Modules** ([`collectors/`](infrastructure-agent/src/collectors/mod.rs)): Stateless (`system`) and stateful (`CpuCollector`, `MemoryCollector`, `DiskCollector`, `NetworkCollector`) modules that query OS APIs and normalize results into `MetricState`.
4. **Telemetry Schema** ([`telemetry/schema.rs`](infrastructure-agent/src/telemetry/schema.rs)): Defines `TelemetryEnvelope` (`schema_version = "1.0"`), `PlatformInfo`, `IntervalSummary`, `TelemetryMetrics`, and `MetricState<T>`.
5. **Scheduler & Dedicated Collector Worker** ([`scheduler/mod.rs`](infrastructure-agent/src/scheduler/mod.rs)):
   - Runs independent `tokio::time::Interval` timers (with `MissedTickBehavior::Skip`) on the Tokio runtime.
   - Dispatches `CollectorKind` requests over a bounded `std::sync::mpsc::sync_channel` (capacity `8`) to a single dedicated OS thread (`icc-collector-worker`) that owns all stateful collectors.
   - Prevents overlapping samples per collector via an `in_flight` flag and coalesces missed ticks while a collector is busy.
   - Receives completed `CollectorPayload` values over a bounded `tokio::sync::mpsc::channel` (capacity `8`), updates retained `TelemetryState`, drains any concurrently ready responses (`try_recv`), and assembles a `TelemetryEnvelope`.
6. **Local JSON Output** ([`output/mod.rs`](infrastructure-agent/src/output/mod.rs)): Serializes each `TelemetryEnvelope` as compact or pretty JSON followed by `\n` and flushes `stdout`. Diagnostics go exclusively to `stderr`.

```mermaid
flowchart LR
    CFG["TOML Config + ICC_* Env"] --> MAIN["main.rs (Tokio Runtime)"]
    ID["state_dir/agent_id"] --> MAIN
    SIG["Ctrl+C / SIGINT / SIGTERM"] --> MAIN

    MAIN --> SCHED["Scheduler Loop (Independent Intervals)"]
    SCHED -- "Bounded req_tx (cap 8)" --> WORKER["icc-collector-worker OS Thread"]
    WORKER -- "Bounded res_tx (cap 8)" --> SCHED

    subgraph Collectors["Stateful & System Collectors"]
        SYS["system"]
        CPU["CpuCollector"]
        MEM["MemoryCollector"]
        DISK["DiskCollector (FS + I/O)"]
        NET["NetworkCollector"]
    end

    WORKER --- Collectors
    SCHED --> STATE["TelemetryState + Envelope Builder"]
    STATE --> OUT["output::write_envelope"]
    OUT --> STDOUT["stdout (NDJSON)"]
    MAIN -. "tracing_subscriber" .-> STDERR["stderr (Logs)"]
```

---

## C. Supported Platforms

### Compiled and Tested

The following platforms are verified in this repository with `cargo fmt`, `cargo clippy`, and the automated `cargo test --offline --all-targets` suite:

- **Windows 11** (`x86_64-pc-windows-msvc`) — automated unit, integration, and in-suite live smoke tests pass
- **Linux (WSL2 Ubuntu 24.04)** (`x86_64-unknown-linux-gnu`) — automated unit, integration, and in-suite live smoke tests pass

### Live Smoke Testing

`tests/collector_tests.rs` includes in-suite live host smoke tests (`collects_live_system_information_on_current_platform`, `cpu_live_smoke_test_after_warmup`, `memory_live_smoke_test`, `disk_live_smoke_test`, `network_live_smoke_test`) that run as part of `cargo test --offline --all-targets` on both Windows 11 and WSL2 Ubuntu 24.04. Standalone live binary runs (`cargo run`) are separate from the automated test suite.

### Platform-Specific Behavior & Known Limitations

- **Linux:**
  - System uptime is read from `/proc/uptime`; read/parse failures report `MetricState::Error` rather than `0`.
  - Load average (1m / 5m / 15m) is collected and reported as `MetricState::Measured`.
  - Memory `free_bytes` maps to `MemFree` from `/proc/meminfo`; swap metrics map to kernel swap (`SwapTotal`, `SwapFree`).
  - Disk I/O reads whole block devices from `/proc/diskstats` (`sd*`, `vd*`, `xvd*`, `hd*`, `nvme*n*`, `mmcblk*`, and Device Mapper `dm-*` devices), excluding partitions, `loop*`, `ram*`, and `zram*` devices.
  - Network interfaces are enumerated via `/sys/class/net`.
- **Windows:**
  - System uptime is queried via `GetTickCount64`.
  - CPU load average is `MetricState::Unsupported` (Windows does not expose Unix-style 1m/5m/15m load averages).
  - Memory `free_bytes` is `MetricState::Unsupported` (`MEMORYSTATUSEX` does not expose a distinct `MemFree` separate from `ullAvailPhys`).
  - Swap metrics report Windows pagefile usage via `K32EnumPageFilesW` + `GetSystemInfo().dwPageSize` rather than commit-charge approximations.
  - Disk I/O queries `GUID_DEVINTERFACE_DISK` devices via SetupAPI + `IOCTL_DISK_PERFORMANCE` and `IOCTL_STORAGE_GET_DEVICE_NUMBER`, mapping access or device-state errors conservatively to `MetricState::Unavailable`, `MetricState::Unsupported`, or `MetricState::Error`.
  - Network interfaces are enumerated via `GetIfTable2` (`MIB_IF_ROW2`).
- **Other Unix / non-Linux, non-Windows targets:**
  - Not verified or tested. Disk I/O and Network collectors return `MetricState::Unsupported` on targets outside Linux and Windows.

---

## D. Current Collectors

| Collector | Source File | Config Toggle | Default Interval |
|---|---|---|---|
| System | [`system.rs`](infrastructure-agent/src/collectors/system.rs) | `collectors.system` | `300s` |
| CPU | [`cpu.rs`](infrastructure-agent/src/collectors/cpu.rs) | `collectors.cpu` | `15s` |
| Memory & Swap | [`memory.rs`](infrastructure-agent/src/collectors/memory.rs) | `collectors.memory` | `60s` |
| Disk Filesystem | [`disk.rs`](infrastructure-agent/src/collectors/disk.rs) | `collectors.disk` | `60s` |
| Disk I/O | [`disk.rs`](infrastructure-agent/src/collectors/disk.rs) | `collectors.disk_io` | `15s` |
| Network Interfaces | [`network.rs`](infrastructure-agent/src/collectors/network.rs) | `collectors.network` | `15s` |

### 1. System
- **Collected:** `hostname`, `os_name`, `os_version`, `kernel_version`, `architecture` (`std::env::consts::ARCH`), `cpu_model`, `logical_cpu_count`, `uptime_seconds`, and `boot_time_utc`.
- **Sampling:** Queried on the `system_seconds` interval via `collect_system()`. `cpu_model` and `logical_cpu_count` are populated from `CpuMetadata` cached once when `CpuCollector` initializes.
- **Semantics & Limitations:** `hostname` is OS-reported and is **never** used as `node_id`. On Linux, `/proc/uptime` parse/read failures return `MetricState::Error`. `boot_time_utc` is `MetricState::Unavailable` if `0` or out of `DateTime<Utc>` range.

### 2. CPU
- **Collected:** Aggregate `utilization_percent`, per-logical-CPU `per_core` (`cpu0`, `cpu1`, ...), `logical_cpu_count`, and `load_average` (1m, 5m, 15m).
- **Sampling:** Uses a persistent `sysinfo::System` instance (`CpuCollector`). Enforces `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL`.
- **First-Sample & Platform Semantics:** On the first sample (or if invoked faster than `MINIMUM_CPU_UPDATE_INTERVAL`), `utilization_percent` and `per_core` return `MetricState::NotSampled` instead of an inaccurate startup `0.0`. `load_average` is `MetricState::Unsupported` on Windows (`#[cfg(not(unix))]`).

### 3. Memory and Swap
- **Collected:** Physical RAM (`total_bytes`, `used_bytes`, `available_bytes`, `free_bytes`, `utilization_percent`) and `swap` (`total_bytes`, `used_bytes`, `free_bytes`, `utilization_percent`).
- **Sampling:** Uses a dedicated `sysinfo::System` instance (`MemoryCollector`) plus platform-specific queries for `free_bytes` and Windows pagefiles.
- **Measurement Semantics (`available_bytes` vs `free_bytes`):**
  - On both Linux and Windows, `used_bytes = total_bytes - available_bytes` (non-available physical memory; reclaimable cache/standby memory is excluded from `used_bytes` and reflected in `available_bytes`).
  - On Linux, `free_bytes` maps to `MemFree` (strictly unallocated pages), whereas `available_bytes` maps to `MemAvailable`.
  - On Windows, `available_bytes` maps to `ullAvailPhys`, while `free_bytes` is `MetricState::Unsupported`.
  - Swap utilization is `MetricState::Unavailable` when total swap/pagefile is `0`.

### 4. Disk Filesystem
- **Collected:** Mounted filesystems (`id`, `mount_point`, `device_name`, `filesystem`, `kind` (`hdd` / `ssd` / `unknown`), `is_removable`, `total_bytes`, `available_bytes`, `used_bytes`, `utilization_percent`).
- **Sampling:** Refreshes `sysinfo::Disks` with `without_io_usage()` and removes unmounted volumes on each refresh.
- **Filtering:** Controlled by `[disk]` (`exclude_filesystems`, `exclude_mount_prefixes`, `exclude_removable`).

### 5. Disk I/O
- **Collected:** Per-physical-block-device cumulative counters (`read_bytes`, `written_bytes`, `read_operations`, `write_operations`) and derived throughput (`read_bytes_per_sec`, `write_bytes_per_sec`).
- **Sampling & First-Sample Semantics:** Kept strictly separate from filesystem capacity. Throughput rates are computed as `delta_bytes / actual_elapsed_seconds` using monotonic `Instant` timestamps and device identity keys (`major:minor` on Linux, SetupAPI `DevicePath` on Windows).
- **Limitations & Aggregation:** On the first sample, when a device identity (`instance_key`) changes, or when elapsed time is zero or non-finite, throughput fields return `MetricState::NotSampled`. When a cumulative counter decreases (counter reset), throughput returns `MetricState::Unavailable`. On Linux, `/proc/diskstats` collection includes Device Mapper (`dm-*`) entries alongside physical backing devices; because their I/O may overlap, consumers must **not** blindly sum all device counters into a global total.

### 6. Network Interfaces
- **Collected:** Per-interface `id`, `name`, `classification` (`physical`, `loopback`, `tunnel`, `virtual`, `unknown`), `operational_state` (`up`, `down`, `unknown`), cumulative counters (`received_bytes`, `transmitted_bytes`, `received_packets`, `transmitted_packets`), and derived rates (`rx_bytes_per_sec`, `tx_bytes_per_sec`, `rx_packets_per_sec`, `tx_packets_per_sec`).
- **Sampling & Semantics:** Dynamically discovers interfaces on each poll; tracks per-interface monotonic `Instant` baselines keyed by stable OS identity (`ifindex` on Linux, `InterfaceGuid`/`InterfaceLuid` on Windows).
- **Limitations:** First sample, unstable interface identity, identity change, or zero/non-finite elapsed time yields `MetricState::NotSampled` for rate fields. A decreasing/reset cumulative counter yields `MetricState::Unavailable`. Interfaces may observe overlapping traffic (e.g., physical NIC + bridge + VPN tunnel), so consumers must **not** sum interface counters as a global total. Filtered via `network.exclude_interfaces` (case-insensitive exact interface name match).

---

## E. Telemetry Schema

Every emitted JSON object is a `TelemetryEnvelope` ([`schema.rs`](infrastructure-agent/src/telemetry/schema.rs)):

- `schema_version`: Currently `"1.0"` (`SCHEMA_VERSION`)
- `message_id`: Fresh UUIDv4 generated per emitted envelope
- `agent_id`: Persistent UUIDv4 loaded from `<state_dir>/agent_id`
- `node_id`: Configured host identifier (`agent.node_id` / `ICC_NODE_ID`)
- `timestamp_utc`: RFC 3339 UTC timestamp (`DateTime<Utc>`)
- `hostname`: `MetricState<String>`
- `platform`: `{ os, os_version, architecture, kernel_version }`
- `agent_version`: Cargo package version (`"0.1.0"`)
- `intervals`: `IntervalSummary` mirroring configured intervals
- `metrics`: `TelemetryMetrics` containing `system`, `cpu`, `memory`, `disks` (`filesystems`, `devices`), and `network`

### `MetricState<T>` Variants

`MetricState<T>` is tagged with `{"state": "...", "value": ...}` (or `{"state": "..."}` / variant-specific fields) so missing, disabled, or failed metrics are never silently encoded as `0`:

| Variant | Serialized `state` | Meaning |
|---|---|---|
| `Measured(T)` | `"measured"` (`value: T`) | Valid measurement, including a legitimate `0` |
| `Unsupported` | `"unsupported"` | Not supported on the current OS or hardware |
| `Disabled` | `"disabled"` | Collector or metric is disabled in configuration |
| `NotSampled` | `"not_sampled"` | Enabled, but no valid sample yet (e.g., warmup or first delta) |
| `Error { message }` | `"error"` (`value: { message }`) | Explicit collection or parse failure (sanitized, bounded to 256 chars) |
| `Unavailable { reason }` | `"unavailable"` (`value: { reason }`) | Temporarily unavailable due to OS or device state |

### Illustrative NDJSON Example (Truncated for Readability)

Each envelope is emitted on a single line in compact mode (`output.pretty = false`):

```json
{"schema_version":"1.0","message_id":"...","agent_id":"...","node_id":"node_001","timestamp_utc":"2026-12-07T00:00:00Z","hostname":{"state":"measured","value":"host01"},"platform":{"os":"linux","os_version":{"state":"measured","value":"24.04"},"architecture":"x86_64","kernel_version":{"state":"measured","value":"6.8.0"}},"agent_version":"0.1.0","intervals":{"cpu_seconds":15,"memory_seconds":60,"network_seconds":15,"disk_seconds":60,"disk_io_seconds":15,"system_seconds":300},"metrics":{"system":{...},"cpu":{"utilization_percent":{"state":"not_sampled"},"per_core":{"state":"not_sampled"},"logical_cpu_count":{"state":"measured","value":8},"load_average":{"state":"measured","value":{"one_minute":0.42,"five_minutes":0.38,"fifteen_minutes":0.31}}},"memory":{...},"disks":{"filesystems":{"state":"measured","value":[...]},"devices":{"state":"measured","value":[...]}},"network":{"state":"measured","value":[...]}}}
```

---

## F. Installation and Usage

### Prerequisites

- Rust toolchain and Cargo (`Cargo.toml` declares `rust-version = "1.75"`; exact `1.75` toolchain compatibility has not been separately tested)
- On Windows: MSVC build tools (`x86_64-pc-windows-msvc`)
- On Linux: standard C toolchain (`gcc` / `libc`)

### Building

```bash
cd infrastructure-agent
cargo build
```

Release build:

```bash
cd infrastructure-agent
cargo build --release
```

### Configuration Selection & Running

`infrastructure-agent` resolves its TOML config path in this precedence order:
1. `--config <path>` or `--config=<path>` CLI flag
2. `ICC_CONFIG_PATH` environment variable (if non-empty)
3. Default relative path: `config/agent.toml`

Prepare a local config (copying the example) and run:

```bash
cd infrastructure-agent
cp config/agent.example.toml config/agent.toml
# Edit config/agent.toml to set a unique agent.node_id, or pass ICC_NODE_ID
cargo run -- --config config/agent.toml
```

Using the release binary directly:

```bash
./target/release/infrastructure-agent --config config/agent.toml
```

### State Directory & Persistent Identity

- On startup, `resolve_or_create_agent_id` ensures `agent.state_dir` exists (mode `0o700` on Unix).
- If `<state_dir>/agent_id` does not exist, a UUIDv4 is generated, written to a private temp file (`0o600` on Unix), synced, and atomically linked via `hard_link`.
- If `<state_dir>/agent_id` exists and is corrupted/unparseable, startup fails explicitly (`ConfigError::InvalidPersistedAgentId`) rather than silently regenerating a new identity.

### Shutdown Behavior

- **Windows:** Handles `Ctrl+C` (`tokio::signal::ctrl_c`).
- **Unix (Linux):** Handles `Ctrl+C`, `SIGINT`, and `SIGTERM`.
- On signal, the scheduler stops accepting new sampling ticks, closes the worker request channel, drains completed responses from the worker, writes a final envelope if any responses were drained, and joins the worker thread cleanly.

---

## G. Configuration Reference

Source of truth: [`agent.example.toml`](infrastructure-agent/config/agent.example.toml), [`settings.rs`](infrastructure-agent/src/config/settings.rs), and [`validation.rs`](infrastructure-agent/src/config/validation.rs).

### Environment Overrides

Defined in [`main.rs`](infrastructure-agent/src/main.rs), [`config/mod.rs`](infrastructure-agent/src/config/mod.rs), and [`infrastructure-agent/.env.example`](infrastructure-agent/.env.example):

| Variable | Overrides | Notes |
|---|---|---|
| `ICC_CONFIG_PATH` | Default config path (`config/agent.toml`) | Ignored if `--config` / `--config=` is provided |
| `ICC_NODE_ID` | `agent.node_id` | Trimmed; ignored if blank |
| `ICC_STATE_DIR` | `agent.state_dir` | Trimmed; ignored if blank |
| `ICC_LOG_LEVEL` | `logging.level` | Trimmed; ignored if blank |

### TOML Sections and Defaults

| Section / Key | Default | Validation / Notes |
|---|---|---|
| `agent.node_id` | `""` (example: `"node_001"`) | Required (`1..=128` chars; ASCII alphanumeric, `-`, `_`, `.`) |
| `agent.state_dir` | `"./data"` | Must not be empty |
| `intervals.cpu_seconds` | `15` | `1..=86400` |
| `intervals.memory_seconds` | `60` | `1..=86400` |
| `intervals.network_seconds` | `15` | `1..=86400` |
| `intervals.disk_seconds` | `60` | `1..=86400` |
| `intervals.disk_io_seconds` | `15` | `1..=86400` |
| `intervals.system_seconds` | `300` | `1..=86400` |
| `collectors.system` | `true` | Boolean |
| `collectors.cpu` | `true` | Boolean |
| `collectors.memory` | `true` | Boolean |
| `collectors.disk` | `true` | Boolean |
| `collectors.disk_io` | `true` | Boolean |
| `collectors.network` | `true` | Boolean |
| `disk.exclude_filesystems` | `tmpfs`, `devtmpfs`, `proc`, `sysfs`, `devpts`, `cgroup`, `cgroup2`, `overlay`, `squashfs`, `debugfs`, `tracefs`, `securityfs`, `pstore`, `fusectl`, `configfs`, `ramfs`, `hugetlbfs`, `mqueue`, `autofs`, `binfmt_misc`, `efivarfs`, `rpc_pipefs`, `nfs`, `nfs4`, `cifs`, `smb3`, `9p` | Case-insensitive match |
| `disk.exclude_mount_prefixes` | `["/proc", "/sys", "/dev", "/run", "/snap"]` | Segment-aware mount prefix match |
| `disk.exclude_removable` | `false` | Boolean |
| `network.exclude_interfaces` | `[]` | Case-insensitive exact interface name match |
| `output.pretty` | `false` | `false` = compact NDJSON (one envelope per line); `true` = pretty-printed multi-line JSON (not strict NDJSON) |
| `logging.level` | `"info"` | One of `trace`, `debug`, `info`, `warn`, `error` |
| `logging.json` | `false` | `false` = text logs; `true` = JSON logs (always to `stderr`) |

---

## H. Output Behavior

- **`stdout` Output:** Each emitted `TelemetryEnvelope` is serialized via `write_envelope()` followed by `\n` and flushed immediately.
- **`stderr` Diagnostics:** `tracing_subscriber` writes all logs exclusively to `stderr` so `stdout` remains clean JSON telemetry.
- **Compact vs Pretty Mode:** Controlled by `output.pretty`. When `output.pretty = false` (default), each envelope is written as a single compact JSON line (strict NDJSON). When `output.pretty = true`, `serde_json::to_writer_pretty` writes multi-line human-readable JSON followed by `\n`; this mode is not strict NDJSON.
- **All-Disabled Edge Case:** If all six collectors are `false`, the scheduler emits an initial `TelemetryEnvelope` with `MetricState::Disabled` fields and then waits for shutdown.
- **Coalescing Behavior:** Each collector has an `in_flight` guard and `MissedTickBehavior::Skip`; if a sample is still running or the bounded request queue (capacity `8`) is full, the tick is skipped rather than queued indefinitely. When multiple responses arrive concurrently, the scheduler drains `res_rx.try_recv()` before emitting a single updated envelope.
- **Output Failure & Shutdown Drain:** Any `write_envelope` error cancels the scheduler, closes channels, joins the worker thread, and returns `SchedulerError::Output`. On normal cancellation, `req_tx` is dropped so the worker finishes any in-progress sample and exits, all queued responses in `res_rx` are drained into `TelemetryState`, and a final envelope is written if any responses were drained. If the worker exits unexpectedly or panics, the scheduler detects `res_rx` closure and propagates `SchedulerError::WorkerExitedUnexpectedly` or `SchedulerError::WorkerPanicked`.

---

## I. Security and Operational Considerations

- **Least Privilege:** Run `infrastructure-agent` under a dedicated unprivileged service account with read access to `/proc` and `/sys` (Linux) or standard performance/device-interface query permissions (Windows).
- **State Directory Permissions:** On Unix, `state_dir` is created with `0o700` and `agent_id` with `0o600`. On Windows, operators should restrict NTFS ACLs on `state_dir` to the service account and administrators.
- **Persistent Identity Integrity:** Never share `<state_dir>/agent_id` across cloned VM images; each host must have its own `node_id` and `agent_id`.
- **No Network Exposure in Phase 1:** No HTTP server, management API, listening socket, or remote command execution exists in Phase 1.
- **Data Collection Boundaries:** Collectors do not read file contents, process command lines, environment variables, or credentials; `sanitize_error_message` strips control characters and bounds error strings to 256 characters, and callers pass controlled descriptions rather than raw OS paths or secrets.
- **Tailscale Integration:** Private access through Tailscale is a planned Phase 2+ control-plane/dashboard requirement and is not implemented in Phase 1.

---

## J. Development and Testing

Run all commands inside `infrastructure-agent/`:

```bash
cargo fmt --all -- --check
cargo clippy --offline --all-targets --all-features -- -D warnings
cargo test --offline --all-targets
```

### Cross-Platform Test Matrix

The test suite (`63` tests across `collector_tests.rs`, `config_tests.rs`, `scheduler_tests.rs`, and `telemetry_tests.rs`) is verified on:
- **Windows 11 (`x86_64-pc-windows-msvc`):** `cargo fmt`, `cargo clippy`, `cargo test --offline --all-targets`
- **WSL2 Ubuntu 24.04 (`x86_64-unknown-linux-gnu`):** `cargo fmt`, `cargo clippy`, `cargo test --offline --all-targets`

For WSL2 verification from Windows:

```powershell
wsl.exe -d Ubuntu-24.04 -e bash -c "cd /mnt/c/Users/user/Documents/Infrastructure_Command_Center/infrastructure-agent && cargo fmt --all -- --check && cargo clippy --offline --all-targets --all-features -- -D warnings && cargo test --offline --all-targets"
```

---

## K. Current Limitations and Roadmap

### Phase 1 Limitations
- Output is local `stdout` JSON only (no HTTP/TLS transport, no retry/offline disk buffer, no authentication).
- No central backend, database storage, or web UI.
- Only Windows and Linux are implemented and tested for platform-specific collectors (`DiskIo`, `Network`).
- Single collector worker thread serializes collector samples sequentially across ticks.

### Planned Roadmap (Future Phases)
1. Authenticated telemetry transport (TLS/mTLS or token-based agent auth) and bounded offline buffering
2. Central Rust ingestion API and control plane
3. Node registry and PostgreSQL telemetry storage
4. Browser-based monitoring dashboard
5. Tailscale-only browser and management access (no public management exposure)
6. AI-powered anomaly analysis and operational recommendations
7. Carefully scoped, audited remote management actions
8. Additional collectors, including GPU monitoring
