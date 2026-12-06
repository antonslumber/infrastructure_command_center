use crate::collectors::sanitize_error_message;
use crate::telemetry::{MetricState, PlatformInfo, SystemMetrics};
use chrono::DateTime;
use std::fs;
use std::path::Path;
use sysinfo::System;

/// Combined snapshot produced by the system information collector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemSnapshot {
    pub platform: PlatformInfo,
    pub metrics: SystemMetrics,
}

/// Raw OS-reported system metadata prior to normalization into [`MetricState`].
///
/// Separated from [`collect_system`] so missing/unavailable field handling can
/// be tested deterministically without mocking OS APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSystemInfo {
    pub hostname: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub kernel_version: Option<String>,
    pub architecture: String,
    pub uptime_seconds: MetricState<u64>,
    pub boot_time_epoch_seconds: Option<u64>,
}

/// Collects host system metadata using `sysinfo` static OS queries and
/// platform-specific uptime APIs.
///
/// Field semantics and platform limitations:
/// - `hostname`: Hostname reported by the OS (`gethostname` / `GetComputerNameExW`).
///   Never used as `node_id`.
/// - `os_name`: Distribution/OS name (e.g., `"Ubuntu"`, `"Windows"`).
/// - `os_version`: OS release/build string (e.g., `"24.04"` on Ubuntu, `"11 (26100)"` on Windows).
/// - `kernel_version`: Kernel version string (e.g., `"6.8.0-..."` on Linux, Windows build on Windows).
/// - `architecture`: Compile-time target CPU architecture (`std::env::consts::ARCH`).
/// - `uptime_seconds`:
///   - Linux: Parsed directly from `/proc/uptime` (first field, truncated to whole seconds).
///     Read or parse failures return `MetricState::Error`, never `Measured(0)`.
///   - Windows: Queried via `GetTickCount64` (`milliseconds / 1000`). Legitimate near-boot
///     values (`< 1s`) return `Measured(0)`.
///   - Other platforms: Falls back to `sysinfo::System::uptime()`, which returns `0` both
///     near boot and if the underlying OS query fails.
/// - `boot_time_utc`: Derived from `sysinfo::System::boot_time()` (seconds since Unix epoch).
///   Marked `Unavailable` if `0` or out of `DateTime<Utc>` range.
/// - `cpu_model` / `logical_cpu_count`: Left as `MetricState::NotSampled` here so CPU
///   collection is not duplicated outside the dedicated CPU collector.
pub fn collect_system() -> SystemSnapshot {
    let raw_boot = System::boot_time();

    let raw = RawSystemInfo {
        hostname: System::host_name(),
        os_name: System::name(),
        os_version: System::os_version(),
        kernel_version: System::kernel_version(),
        architecture: std::env::consts::ARCH.to_string(),
        uptime_seconds: query_platform_uptime(),
        boot_time_epoch_seconds: if raw_boot > 0 { Some(raw_boot) } else { None },
    };

    build_system_snapshot(raw)
}

/// Normalizes [`RawSystemInfo`] into a [`SystemSnapshot`] with explicit [`MetricState`] values.
pub fn build_system_snapshot(raw: RawSystemInfo) -> SystemSnapshot {
    let hostname = normalize_optional_string(raw.hostname, "OS did not report hostname");
    let os_name = normalize_optional_string(raw.os_name, "OS did not report OS name");
    let os_version = normalize_optional_string(raw.os_version, "OS did not report OS version");
    let kernel_version =
        normalize_optional_string(raw.kernel_version, "OS did not report kernel version");

    let boot_time_utc = match raw.boot_time_epoch_seconds {
        Some(epoch) => match i64::try_from(epoch)
            .ok()
            .and_then(|secs| DateTime::from_timestamp(secs, 0))
        {
            Some(dt) => MetricState::Measured(dt),
            None => MetricState::Unavailable {
                reason: sanitize_error_message("boot timestamp out of UTC range"),
            },
        },
        None => MetricState::Unavailable {
            reason: sanitize_error_message("OS did not report boot time"),
        },
    };

    let platform = PlatformInfo {
        os: std::env::consts::OS.to_string(),
        os_version: os_version.clone(),
        architecture: raw.architecture.clone(),
        kernel_version: kernel_version.clone(),
    };

    let metrics = SystemMetrics {
        hostname,
        os_name,
        os_version,
        kernel_version,
        architecture: raw.architecture,
        cpu_model: MetricState::NotSampled,
        logical_cpu_count: MetricState::NotSampled,
        uptime_seconds: raw.uptime_seconds,
        boot_time_utc,
    };

    SystemSnapshot { platform, metrics }
}

/// Parses the first numeric field of Linux `/proc/uptime` into whole seconds.
///
/// Exposed for cross-platform unit testing of `/proc/uptime` parsing semantics.
pub fn parse_proc_uptime(contents: &str) -> Result<u64, &'static str> {
    let first_field = contents
        .split_whitespace()
        .next()
        .ok_or("uptime source is empty")?;

    let secs: f64 = first_field
        .parse()
        .map_err(|_| "failed to parse system uptime value")?;

    // In IEEE-754 f64, `u64::MAX as f64` rounds up to 2^64 (18446744073709551616.0).
    // Rejecting `>= 2^64` ensures values at or above 2^64 never saturate to u64::MAX.
    const U64_UPPER_BOUND_F64: f64 = 18_446_744_073_709_551_616.0;
    if !secs.is_finite() || secs < 0.0 || secs >= U64_UPPER_BOUND_F64 {
        return Err("system uptime value is out of range");
    }

    Ok(secs as u64)
}

/// Reads and parses a `/proc/uptime`-formatted file into [`MetricState<u64>`].
///
/// Read and parse failures always return `MetricState::Error` with a short,
/// controlled description, never `MetricState::Measured(0)`.
pub fn read_proc_uptime_from(path: &Path) -> MetricState<u64> {
    let contents = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => {
            return MetricState::Error {
                message: sanitize_error_message("failed to read system uptime"),
            };
        }
    };

    match parse_proc_uptime(&contents) {
        Ok(secs) => MetricState::Measured(secs),
        Err(msg) => MetricState::Error {
            message: sanitize_error_message(msg),
        },
    }
}

#[cfg(target_os = "linux")]
fn query_platform_uptime() -> MetricState<u64> {
    read_proc_uptime_from(Path::new("/proc/uptime"))
}

#[cfg(target_os = "windows")]
fn query_platform_uptime() -> MetricState<u64> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount64() -> u64;
    }

    // SAFETY: `GetTickCount64` takes no parameters, cannot fail, and returns
    // milliseconds elapsed since system startup.
    let millis = unsafe { GetTickCount64() };
    MetricState::Measured(millis / 1000)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn query_platform_uptime() -> MetricState<u64> {
    // Limitation: `sysinfo::System::uptime()` returns `0` both near boot and on query failure.
    MetricState::Measured(System::uptime())
}

fn normalize_optional_string(value: Option<String>, missing_reason: &str) -> MetricState<String> {
    match value {
        Some(s) if !s.trim().is_empty() => MetricState::Measured(s.trim().to_string()),
        _ => MetricState::Unavailable {
            reason: sanitize_error_message(missing_reason),
        },
    }
}
