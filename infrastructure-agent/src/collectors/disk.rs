use crate::collectors::sanitize_error_message;
use crate::config::settings::DiskFilterConfig;
use crate::telemetry::{
    DiskIoMetrics, DiskTelemetry, FilesystemKind, FilesystemMetrics, MetricState,
};
use std::collections::{HashMap, HashSet};
use std::time::Instant;
use sysinfo::{DiskKind, DiskRefreshKind, Disks};

/// Raw filesystem snapshot prior to filtering and normalization into [`FilesystemMetrics`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFilesystemSample {
    pub mount_point: String,
    pub device_name: Option<String>,
    pub filesystem: Option<String>,
    pub kind: Option<FilesystemKind>,
    pub is_removable: bool,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Raw cumulative physical disk I/O counters prior to delta computation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawDiskIoSample {
    pub id: String,
    /// Stable OS instance identity (e.g., SetupAPI `DevicePath` on Windows,
    /// `"major:minor"` on Linux `/proc/diskstats`) to detect device replacement.
    pub instance_key: String,
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub read_operations: u64,
    pub write_operations: u64,
}

#[derive(Debug, Clone)]
pub struct IoCounterBaseline {
    pub instance_key: String,
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub sampled_at: Instant,
}

/// Stateful disk collector managing mounted filesystem capacity and physical
/// disk I/O counters independently of CPU and Memory collectors.
pub struct DiskCollector {
    disks: Disks,
    prev_io: HashMap<String, IoCounterBaseline>,
}

impl Default for DiskCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl DiskCollector {
    /// Initializes a dedicated `sysinfo::Disks` handle without per-mount I/O overhead.
    pub fn new() -> Self {
        let disks = Disks::new_with_refreshed_list_specifics(
            DiskRefreshKind::everything().without_io_usage(),
        );
        Self {
            disks,
            prev_io: HashMap::new(),
        }
    }

    /// Refreshes and returns both filesystem capacity and physical device I/O telemetry.
    pub fn sample(
        &mut self,
        filesystems_enabled: bool,
        devices_enabled: bool,
        filter: &DiskFilterConfig,
    ) -> DiskTelemetry {
        DiskTelemetry {
            filesystems: self.sample_filesystems(filesystems_enabled, filter),
            devices: self.sample_devices(devices_enabled),
        }
    }

    /// Samples mounted filesystems, applying configured exclusions and handling
    /// hot-plugged/unplugged volumes.
    pub fn sample_filesystems(
        &mut self,
        enabled: bool,
        filter: &DiskFilterConfig,
    ) -> MetricState<Vec<FilesystemMetrics>> {
        if !enabled {
            return MetricState::Disabled;
        }

        // `true` removes volumes that were unmounted/unplugged since the previous refresh.
        self.disks
            .refresh_specifics(true, DiskRefreshKind::everything().without_io_usage());

        let mut results: Vec<FilesystemMetrics> = self
            .disks
            .list()
            .iter()
            .map(|disk| RawFilesystemSample {
                mount_point: disk.mount_point().to_string_lossy().into_owned(),
                device_name: non_empty_os_str(disk.name()),
                filesystem: non_empty_os_str(disk.file_system()),
                kind: map_disk_kind(disk.kind()),
                is_removable: disk.is_removable(),
                total_bytes: disk.total_space(),
                available_bytes: disk.available_space(),
            })
            .filter(|raw| should_include_filesystem(raw, filter))
            .map(build_filesystem_metrics)
            .collect();

        results.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        MetricState::Measured(results)
    }

    /// Samples cumulative physical block device I/O counters and derives interval throughput
    /// using actual elapsed wall-clock time (`delta_bytes / actual_elapsed_seconds`).
    pub fn sample_devices(&mut self, enabled: bool) -> MetricState<Vec<DiskIoMetrics>> {
        if !enabled {
            return MetricState::Disabled;
        }

        match query_physical_disk_io() {
            Ok(samples) => {
                let metrics = compute_io_deltas(&mut self.prev_io, samples, Instant::now());
                MetricState::Measured(metrics)
            }
            Err(PlatformDiskIoError::Unsupported) => MetricState::Unsupported,
            Err(PlatformDiskIoError::Unavailable(reason)) => MetricState::Unavailable {
                reason: sanitize_error_message(reason),
            },
            Err(PlatformDiskIoError::Error(msg)) => MetricState::Error {
                message: sanitize_error_message(msg),
            },
        }
    }
}

/// Returns `true` if a filesystem passes [`DiskFilterConfig`] exclusions.
pub fn should_include_filesystem(raw: &RawFilesystemSample, filter: &DiskFilterConfig) -> bool {
    if filter.exclude_removable && raw.is_removable {
        return false;
    }

    if let Some(ref fs_name) = raw.filesystem {
        let fs_lower = fs_name.to_ascii_lowercase();
        if filter
            .exclude_filesystems
            .iter()
            .any(|ex| ex.trim().eq_ignore_ascii_case(&fs_lower))
        {
            return false;
        }
    }

    for prefix in &filter.exclude_mount_prefixes {
        let trimmed = prefix.trim();
        if !trimmed.is_empty() && mount_has_prefix(&raw.mount_point, trimmed) {
            return false;
        }
    }

    true
}

fn mount_has_prefix(mount: &str, prefix: &str) -> bool {
    if mount == prefix {
        return true;
    }
    let normalized_prefix = prefix.trim_end_matches(['/', '\\']);
    if normalized_prefix.is_empty() {
        return false;
    }
    if mount == normalized_prefix {
        return true;
    }
    mount
        .strip_prefix(normalized_prefix)
        .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'))
}

/// Normalizes a [`RawFilesystemSample`] into [`FilesystemMetrics`].
///
/// Unready/zero-capacity volumes report `Unavailable` rather than `0%` full,
/// unknown storage media kind reports `Unavailable` rather than guessing HDD/SSD,
/// and `available_bytes > total_bytes` reports `Error` without invalidating other filesystems.
pub fn build_filesystem_metrics(raw: RawFilesystemSample) -> FilesystemMetrics {
    let device_name = match raw.device_name {
        Some(name) => MetricState::Measured(name),
        None => MetricState::Unavailable {
            reason: sanitize_error_message("OS did not report device name"),
        },
    };

    let filesystem = match raw.filesystem {
        Some(fs) => MetricState::Measured(fs),
        None => MetricState::Unavailable {
            reason: sanitize_error_message("OS did not report filesystem type"),
        },
    };

    let kind = match raw.kind {
        Some(k) => MetricState::Measured(k),
        None => MetricState::Unavailable {
            reason: sanitize_error_message("OS did not report storage media kind"),
        },
    };

    let (total_bytes, available_bytes, used_bytes, utilization_percent) = if raw.total_bytes == 0 {
        (
            MetricState::Unavailable {
                reason: sanitize_error_message("filesystem reported zero total capacity"),
            },
            MetricState::Unavailable {
                reason: sanitize_error_message("filesystem capacity unavailable"),
            },
            MetricState::Unavailable {
                reason: sanitize_error_message("filesystem capacity unavailable"),
            },
            MetricState::Unavailable {
                reason: sanitize_error_message("total capacity is zero"),
            },
        )
    } else if raw.available_bytes > raw.total_bytes {
        (
            MetricState::Measured(raw.total_bytes),
            MetricState::Measured(raw.available_bytes),
            MetricState::Error {
                message: sanitize_error_message("available bytes exceed total capacity"),
            },
            MetricState::Error {
                message: sanitize_error_message("filesystem utilization out of 0..=100 range"),
            },
        )
    } else {
        let used = raw.total_bytes - raw.available_bytes;
        let pct = (used as f64) / (raw.total_bytes as f64) * 100.0;
        let pct_state = if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
            MetricState::Error {
                message: sanitize_error_message("filesystem utilization out of 0..=100 range"),
            }
        } else {
            MetricState::Measured(if pct == 0.0 { 0.0 } else { pct })
        };

        (
            MetricState::Measured(raw.total_bytes),
            MetricState::Measured(raw.available_bytes),
            MetricState::Measured(used),
            pct_state,
        )
    };

    FilesystemMetrics {
        id: raw.mount_point.clone(),
        mount_point: raw.mount_point,
        device_name,
        filesystem,
        kind,
        is_removable: MetricState::Measured(raw.is_removable),
        total_bytes,
        available_bytes,
        used_bytes,
        utilization_percent,
    }
}

/// Computes cumulative delta throughput (`delta_bytes / actual_elapsed_seconds`)
/// for each physical device, handling first-sample `NotSampled`, counter resets,
/// device removal, and device identity changes (`instance_key` mismatch).
pub fn compute_io_deltas(
    baselines: &mut HashMap<String, IoCounterBaseline>,
    samples: Vec<RawDiskIoSample>,
    now: Instant,
) -> Vec<DiskIoMetrics> {
    let active_ids: HashSet<String> = samples.iter().map(|s| s.id.clone()).collect();
    baselines.retain(|id, _| active_ids.contains(id));

    let mut metrics = Vec::with_capacity(samples.len());
    for sample in samples {
        let (rx_rate, tx_rate) = match baselines.get(&sample.id) {
            None => (MetricState::NotSampled, MetricState::NotSampled),
            Some(prev) if prev.instance_key != sample.instance_key => {
                // Device slot/name was reassigned to a different physical device instance.
                (MetricState::NotSampled, MetricState::NotSampled)
            }
            Some(prev) => {
                let elapsed = now.saturating_duration_since(prev.sampled_at).as_secs_f64();
                if !elapsed.is_finite() || elapsed <= 0.0 {
                    (MetricState::NotSampled, MetricState::NotSampled)
                } else {
                    let read_rate =
                        compute_single_rate(sample.read_bytes, prev.read_bytes, elapsed);
                    let write_rate =
                        compute_single_rate(sample.written_bytes, prev.written_bytes, elapsed);
                    (read_rate, write_rate)
                }
            }
        };

        baselines.insert(
            sample.id.clone(),
            IoCounterBaseline {
                instance_key: sample.instance_key,
                read_bytes: sample.read_bytes,
                written_bytes: sample.written_bytes,
                sampled_at: now,
            },
        );

        metrics.push(DiskIoMetrics {
            id: sample.id,
            read_bytes: MetricState::Measured(sample.read_bytes),
            written_bytes: MetricState::Measured(sample.written_bytes),
            read_operations: MetricState::Measured(sample.read_operations),
            write_operations: MetricState::Measured(sample.write_operations),
            read_bytes_per_sec: rx_rate,
            write_bytes_per_sec: tx_rate,
        });
    }

    metrics.sort_by(|a, b| a.id.cmp(&b.id));
    metrics
}

fn compute_single_rate(curr: u64, prev: u64, elapsed_secs: f64) -> MetricState<f64> {
    if curr < prev {
        return MetricState::Unavailable {
            reason: sanitize_error_message("disk I/O counter reset detected"),
        };
    }
    let delta = curr - prev;
    let rate = (delta as f64) / elapsed_secs;
    if !rate.is_finite() || rate < 0.0 {
        return MetricState::Error {
            message: sanitize_error_message("invalid disk I/O throughput reading"),
        };
    }
    MetricState::Measured(if rate == 0.0 { 0.0 } else { rate })
}

/// Parses Linux `/proc/diskstats` into whole-disk [`RawDiskIoSample`] entries.
///
/// Per Linux kernel `Documentation/admin-guide/iostats.rst`, sector counters in
/// `/proc/diskstats` are always reported in 512-byte sectors regardless of physical
/// sector size. Partitions (e.g., `sda1`, `nvme0n1p1`) and virtual `loop`/`ram`/`zram`
/// devices are excluded; `dm-*` logical devices are retained (note that `dm-*` shares
/// I/O with its backing physical device, so device entries must not be summed blindly).
pub fn parse_proc_diskstats(contents: &str) -> Vec<RawDiskIoSample> {
    const SECTOR_BYTES: u64 = 512;
    let mut devices = Vec::new();

    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 14 {
            continue;
        }
        let major = fields[0];
        let minor = fields[1];
        let name = fields[2];
        if !is_whole_block_device(name) {
            continue;
        }

        let (Ok(reads_completed), Ok(sectors_read), Ok(writes_completed), Ok(sectors_written)) = (
            fields[3].parse::<u64>(),
            fields[5].parse::<u64>(),
            fields[7].parse::<u64>(),
            fields[9].parse::<u64>(),
        ) else {
            continue;
        };

        devices.push(RawDiskIoSample {
            id: name.to_string(),
            instance_key: format!("{major}:{minor}"),
            read_bytes: sectors_read.saturating_mul(SECTOR_BYTES),
            written_bytes: sectors_written.saturating_mul(SECTOR_BYTES),
            read_operations: reads_completed,
            write_operations: writes_completed,
        });
    }

    devices.sort_by(|a, b| a.id.cmp(&b.id));
    devices
}

fn is_whole_block_device(name: &str) -> bool {
    if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("zram") {
        return false;
    }
    if let Some(rest) = name
        .strip_prefix("sd")
        .or_else(|| name.strip_prefix("vd"))
        .or_else(|| name.strip_prefix("xvd"))
        .or_else(|| name.strip_prefix("hd"))
    {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphabetic());
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        // Whole NVMe namespace: nvme<ctrl>n<ns> (no `p<part>` suffix).
        if let Some((ctrl, ns)) = rest.split_once('n') {
            return !ctrl.is_empty()
                && ctrl.chars().all(|c| c.is_ascii_digit())
                && !ns.is_empty()
                && ns.chars().all(|c| c.is_ascii_digit());
        }
        return false;
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    if let Some(rest) = name.strip_prefix("dm-") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    false
}

// Variants are constructed conditionally per target OS.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformDiskIoError {
    Unsupported,
    Unavailable(&'static str),
    Error(&'static str),
}

/// Conservative mapping from Win32 error codes (`CreateFileW` / `DeviceIoControl`)
/// to [`PlatformDiskIoError`].
///
/// - `ERROR_ACCESS_DENIED` (5) -> `Unavailable`
/// - `ERROR_INVALID_FUNCTION` (1), `ERROR_NOT_SUPPORTED` (50) -> `Unsupported`
/// - `ERROR_FILE_NOT_FOUND` (2), `ERROR_PATH_NOT_FOUND` (3),
///   `ERROR_DEVICE_NOT_CONNECTED` (1167) -> `Unavailable` (disconnected/removed)
/// - `ERROR_NOT_READY` (21) -> `Unavailable` (device not ready)
/// - `ERROR_GEN_FAILURE` (31), `ERROR_IO_DEVICE` (1117) -> `Unavailable` (transient I/O failure)
/// - Any other code -> `Error` (never guesses `Unsupported` from ambiguous codes)
pub fn classify_windows_disk_error(win32_err: u32) -> PlatformDiskIoError {
    const ERROR_INVALID_FUNCTION: u32 = 1;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_PATH_NOT_FOUND: u32 = 3;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_NOT_READY: u32 = 21;
    const ERROR_GEN_FAILURE: u32 = 31;
    const ERROR_NOT_SUPPORTED: u32 = 50;
    const ERROR_IO_DEVICE: u32 = 1117;
    const ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;

    match win32_err {
        ERROR_ACCESS_DENIED => {
            PlatformDiskIoError::Unavailable("physical disk I/O requires elevated privileges")
        }
        ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => PlatformDiskIoError::Unsupported,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_DEVICE_NOT_CONNECTED => {
            PlatformDiskIoError::Unavailable("physical disk device is disconnected or unavailable")
        }
        ERROR_NOT_READY => PlatformDiskIoError::Unavailable("physical disk device is not ready"),
        ERROR_GEN_FAILURE | ERROR_IO_DEVICE => {
            PlatformDiskIoError::Unavailable("transient physical disk I/O query failure")
        }
        _ => PlatformDiskIoError::Error("unexpected Windows physical disk I/O error"),
    }
}

#[cfg(target_os = "linux")]
fn query_physical_disk_io() -> Result<Vec<RawDiskIoSample>, PlatformDiskIoError> {
    let contents = std::fs::read_to_string("/proc/diskstats")
        .map_err(|_| PlatformDiskIoError::Error("failed to read /proc/diskstats"))?;
    Ok(parse_proc_diskstats(&contents))
}

#[cfg(target_os = "windows")]
fn query_physical_disk_io() -> Result<Vec<RawDiskIoSample>, PlatformDiskIoError> {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    const DIGCF_PRESENT: u32 = 0x0000_0002;
    const DIGCF_DEVICEINTERFACE: u32 = 0x0000_0010;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const IOCTL_DISK_PERFORMANCE: u32 = 0x0007_0020;
    const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_NO_MORE_ITEMS: u32 = 259;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    // GUID_DEVINTERFACE_DISK: {53f56307-b6bf-11d0-94f2-00a0c91efb8b}
    const GUID_DEVINTERFACE_DISK: Guid = Guid {
        data1: 0x53f5_6307,
        data2: 0xb6bf,
        data3: 0x11d0,
        data4: [0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b],
    };

    #[repr(C)]
    struct SpDeviceInterfaceData {
        cb_size: u32,
        interface_class_guid: Guid,
        flags: u32,
        reserved: usize,
    }

    #[repr(C)]
    struct StorageDeviceNumber {
        device_type: u32,
        device_number: u32,
        partition_number: u32,
    }

    #[repr(C)]
    struct DiskPerformance {
        bytes_read: i64,
        bytes_written: i64,
        read_time: i64,
        write_time: i64,
        idle_time: i64,
        read_count: u32,
        write_count: u32,
        queue_depth: u32,
        split_count: u32,
        query_time: i64,
        storage_device_number: u32,
        storage_manager_name: [u16; 8],
    }

    #[link(name = "setupapi")]
    extern "system" {
        fn SetupDiGetClassDevsW(
            class_guid: *const Guid,
            enumerator: *const u16,
            hwnd_parent: isize,
            flags: u32,
        ) -> isize;
        fn SetupDiEnumDeviceInterfaces(
            device_info_set: isize,
            device_info_data: *const c_void,
            interface_class_guid: *const Guid,
            member_index: u32,
            device_interface_data: *mut SpDeviceInterfaceData,
        ) -> i32;
        fn SetupDiGetDeviceInterfaceDetailW(
            device_info_set: isize,
            device_interface_data: *const SpDeviceInterfaceData,
            device_interface_detail_data: *mut c_void,
            device_interface_detail_data_size: u32,
            required_size: *mut u32,
            device_info_data: *mut c_void,
        ) -> i32;
        fn SetupDiDestroyDeviceInfoList(device_info_set: isize) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
        fn DeviceIoControl(
            h_device: isize,
            dw_io_control_code: u32,
            lp_in_buffer: *const c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
        fn GetLastError() -> u32;
    }

    // SAFETY: `SetupDiGetClassDevsW` returns a device info set handle or `INVALID_HANDLE_VALUE`.
    let dev_info = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_DISK,
            std::ptr::null(),
            0,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if dev_info == INVALID_HANDLE_VALUE {
        return Err(PlatformDiskIoError::Error(
            "failed to enumerate Windows disk devices",
        ));
    }

    let mut samples = Vec::new();
    let mut last_failure: Option<PlatformDiskIoError> = None;
    let mut index: u32 = 0;

    loop {
        // SAFETY: `SpDeviceInterfaceData` is POD; `cb_size` is set to struct size as required.
        let mut iface_data: SpDeviceInterfaceData = unsafe { zeroed() };
        iface_data.cb_size = size_of::<SpDeviceInterfaceData>() as u32;

        // SAFETY: `dev_info` is a valid device info set; `iface_data` is initialized.
        let enum_ok = unsafe {
            SetupDiEnumDeviceInterfaces(
                dev_info,
                std::ptr::null(),
                &GUID_DEVINTERFACE_DISK,
                index,
                &mut iface_data,
            )
        };
        if enum_ok == 0 {
            // SAFETY: `GetLastError` reads thread-local error.
            let err = unsafe { GetLastError() };
            if err != ERROR_NO_MORE_ITEMS {
                // SAFETY: `dev_info` was returned by `SetupDiGetClassDevsW`.
                unsafe { SetupDiDestroyDeviceInfoList(dev_info) };
                return Err(PlatformDiskIoError::Error(
                    "failed while enumerating Windows disk interfaces",
                ));
            }
            break;
        }
        index = index.saturating_add(1);

        let mut required_size: u32 = 0;
        // SAFETY: First call queries `required_size` with a null detail buffer.
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface_data,
                std::ptr::null_mut(),
                0,
                &mut required_size,
                std::ptr::null_mut(),
            );
        }
        if required_size <= 4 {
            continue;
        }

        // `SP_DEVICE_INTERFACE_DETAIL_DATA_W` starts with `cbSize: DWORD` (4 bytes at offset 0)
        // followed by `DevicePath: [WCHAR; ...]` at offset 4 (null-terminated UTF-16).
        // On 64-bit Windows `cbSize` must be 8; on 32-bit Windows `cbSize` is 6.
        // Allocate `Vec<u64>` so the buffer is 8-byte aligned for Win32 struct requirements.
        let word_count = (required_size as usize).div_ceil(size_of::<u64>());
        let mut aligned_buf = vec![0u64; word_count];
        let detail_bytes = unsafe {
            // SAFETY: `aligned_buf` is valid for `word_count * 8 >= required_size` bytes.
            std::slice::from_raw_parts_mut(
                aligned_buf.as_mut_ptr().cast::<u8>(),
                required_size as usize,
            )
        };
        let cb_size: u32 = if size_of::<usize>() == 8 { 8 } else { 6 };
        detail_bytes[..4].copy_from_slice(&cb_size.to_ne_bytes());

        // SAFETY: `aligned_buf` is 8-byte aligned, has `>= required_size` bytes, and `cbSize` is set.
        let detail_ok = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface_data,
                aligned_buf.as_mut_ptr().cast::<c_void>(),
                required_size,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if detail_ok == 0 {
            continue;
        }

        let path_bytes = &detail_bytes[4..];
        let mut wide: Vec<u16> = path_bytes
            .chunks_exact(2)
            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
            .collect();
        let path_len = wide.iter().position(|&w| w == 0).unwrap_or(wide.len());
        wide.truncate(path_len);
        let device_path = String::from_utf16_lossy(&wide);
        wide.push(0);

        // SAFETY: `wide` is null-terminated UTF-16 from `SetupDiGetDeviceInterfaceDetailW`.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: `GetLastError` reads thread-local Win32 error code.
            let open_err = unsafe { GetLastError() };
            last_failure = Some(classify_windows_disk_error(open_err));
            continue;
        }

        // SAFETY: `StorageDeviceNumber` and `DiskPerformance` are POD structs.
        let mut dev_num: StorageDeviceNumber = unsafe { zeroed() };
        let mut bytes_ret: u32 = 0;
        // SAFETY: `handle` is valid; `dev_num` is properly sized.
        let num_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                std::ptr::null(),
                0,
                (&mut dev_num as *mut StorageDeviceNumber).cast::<c_void>(),
                size_of::<StorageDeviceNumber>() as u32,
                &mut bytes_ret,
                std::ptr::null_mut(),
            )
        };

        // SAFETY: `DiskPerformance` is POD and zeroed.
        let mut perf: DiskPerformance = unsafe { zeroed() };
        // SAFETY: `handle` is valid; `perf` is properly sized.
        let perf_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_PERFORMANCE,
                std::ptr::null(),
                0,
                (&mut perf as *mut DiskPerformance).cast::<c_void>(),
                size_of::<DiskPerformance>() as u32,
                &mut bytes_ret,
                std::ptr::null_mut(),
            )
        };
        let perf_err = if perf_ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error code.
            unsafe { GetLastError() }
        } else {
            0
        };
        // SAFETY: `handle` was opened by `CreateFileW`.
        unsafe { CloseHandle(handle) };

        if perf_ok != 0 {
            let disk_id = if num_ok != 0 {
                format!("PhysicalDrive{}", dev_num.device_number)
            } else {
                device_path.clone()
            };
            if let (Ok(rb), Ok(wb)) = (
                u64::try_from(perf.bytes_read),
                u64::try_from(perf.bytes_written),
            ) {
                samples.push(RawDiskIoSample {
                    id: disk_id,
                    instance_key: device_path,
                    read_bytes: rb,
                    written_bytes: wb,
                    read_operations: u64::from(perf.read_count),
                    write_operations: u64::from(perf.write_count),
                });
            }
        } else {
            last_failure = Some(classify_windows_disk_error(perf_err));
        }
    }

    // SAFETY: `dev_info` was returned by `SetupDiGetClassDevsW`.
    unsafe { SetupDiDestroyDeviceInfoList(dev_info) };

    if !samples.is_empty() {
        Ok(samples)
    } else if let Some(failure) = last_failure {
        Err(failure)
    } else {
        Err(PlatformDiskIoError::Unsupported)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn query_physical_disk_io() -> Result<Vec<RawDiskIoSample>, PlatformDiskIoError> {
    Err(PlatformDiskIoError::Unsupported)
}

fn non_empty_os_str(os: &std::ffi::OsStr) -> Option<String> {
    let s = os.to_string_lossy();
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn map_disk_kind(kind: DiskKind) -> Option<FilesystemKind> {
    match kind {
        DiskKind::HDD => Some(FilesystemKind::Hdd),
        DiskKind::SSD => Some(FilesystemKind::Ssd),
        DiskKind::Unknown(_) => None,
    }
}
