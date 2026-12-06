use crate::collectors::sanitize_error_message;
use crate::telemetry::{MemoryMetrics, MetricState, SwapMetrics};
use sysinfo::{MemoryRefreshKind, RefreshKind, System};

/// Raw RAM and Swap values prior to normalization into [`MemoryMetrics`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMemorySample {
    pub enabled: bool,
    pub sampled: bool,
    pub total_bytes: MetricState<u64>,
    pub used_bytes: MetricState<u64>,
    pub available_bytes: MetricState<u64>,
    pub free_bytes: MetricState<u64>,
    pub swap_total_bytes: MetricState<u64>,
    pub swap_used_bytes: MetricState<u64>,
    pub swap_free_bytes: MetricState<u64>,
}

/// Stateful memory collector that reuses a single `sysinfo::System` instance
/// across sampling intervals, independent of CPU sampling.
pub struct MemoryCollector {
    system: System,
}

impl Default for MemoryCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryCollector {
    /// Initializes a dedicated `sysinfo::System` configured only for RAM refreshes.
    ///
    /// On Windows, pagefile usage is queried directly via `K32EnumPageFilesW` rather than
    /// `sysinfo`'s `K32GetPerformanceInfo` commit-charge approximation (`CommitTotal - PhysicalTotal`).
    pub fn new() -> Self {
        #[cfg(target_os = "windows")]
        let mem_kind = MemoryRefreshKind::nothing().with_ram();
        #[cfg(not(target_os = "windows"))]
        let mem_kind = MemoryRefreshKind::everything();

        let system = System::new_with_specifics(RefreshKind::nothing().with_memory(mem_kind));
        Self { system }
    }

    /// Refreshes and returns current physical RAM and Swap/Pagefile metrics.
    ///
    /// Platform semantics:
    /// - **RAM (Linux & Windows):** `used_bytes = total_bytes - available_bytes` on both
    ///   platforms (`MemTotal - MemAvailable` on Linux `/proc/meminfo`, `ullTotalPhys - ullAvailPhys`
    ///   on Windows `GlobalMemoryStatusEx`). This represents **non-available physical memory**
    ///   (reclaimable page cache / standby memory is excluded from `used_bytes`, and
    ///   `available_bytes` is reported separately).
    /// - **`free_bytes`:** Maps to `MemFree` on Linux; `MetricState::Unsupported` on Windows
    ///   because `MEMORYSTATUSEX` does not expose a distinct `MemFree` separate from `ullAvailPhys`.
    /// - **Swap (Linux) vs Pagefile (Windows):** Semantics differ across platforms. Linux reports
    ///   kernel swap space (`SwapTotal`, `SwapTotal - SwapFree`, `SwapFree` from `/proc/meminfo`),
    ///   whereas Windows reports actual pagefile `TotalSize` and `TotalInUse` queried via
    ///   `K32EnumPageFilesW` multiplied by `GetSystemInfo().dwPageSize`.
    pub fn sample(&mut self, enabled: bool) -> MemoryMetrics {
        if !enabled {
            return build_memory_metrics(RawMemorySample {
                enabled: false,
                sampled: false,
                total_bytes: MetricState::Disabled,
                used_bytes: MetricState::Disabled,
                available_bytes: MetricState::Disabled,
                free_bytes: MetricState::Disabled,
                swap_total_bytes: MetricState::Disabled,
                swap_used_bytes: MetricState::Disabled,
                swap_free_bytes: MetricState::Disabled,
            });
        }

        self.system.refresh_memory();

        let total = self.system.total_memory();
        let used = self.system.used_memory();
        let available = self.system.available_memory();
        let free = query_free_memory(&self.system);
        let (swap_total, swap_used, swap_free) = query_swap_metrics(&self.system);

        build_memory_metrics(RawMemorySample {
            enabled: true,
            sampled: true,
            total_bytes: MetricState::Measured(total),
            used_bytes: MetricState::Measured(used),
            available_bytes: MetricState::Measured(available),
            free_bytes: free,
            swap_total_bytes: swap_total,
            swap_used_bytes: swap_used,
            swap_free_bytes: swap_free,
        })
    }
}

/// Normalizes a [`RawMemorySample`] into [`MemoryMetrics`] with independent
/// per-field [`MetricState`] values and safe utilization calculations.
pub fn build_memory_metrics(raw: RawMemorySample) -> MemoryMetrics {
    if !raw.enabled {
        return MemoryMetrics {
            total_bytes: MetricState::Disabled,
            used_bytes: MetricState::Disabled,
            available_bytes: MetricState::Disabled,
            free_bytes: MetricState::Disabled,
            utilization_percent: MetricState::Disabled,
            swap: SwapMetrics {
                total_bytes: MetricState::Disabled,
                used_bytes: MetricState::Disabled,
                free_bytes: MetricState::Disabled,
                utilization_percent: MetricState::Disabled,
            },
        };
    }

    if !raw.sampled {
        return MemoryMetrics {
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
        };
    }

    let utilization_percent = compute_utilization_percent(
        &raw.used_bytes,
        &raw.total_bytes,
        "total memory is zero",
        "memory utilization reading out of 0..=100 range",
    );

    let swap_utilization_percent = compute_utilization_percent(
        &raw.swap_used_bytes,
        &raw.swap_total_bytes,
        "no swap configured",
        "swap utilization reading out of 0..=100 range",
    );

    MemoryMetrics {
        total_bytes: raw.total_bytes,
        used_bytes: raw.used_bytes,
        available_bytes: raw.available_bytes,
        free_bytes: raw.free_bytes,
        utilization_percent,
        swap: SwapMetrics {
            total_bytes: raw.swap_total_bytes,
            used_bytes: raw.swap_used_bytes,
            free_bytes: raw.swap_free_bytes,
            utilization_percent: swap_utilization_percent,
        },
    }
}

/// Computes `used / total * 100.0` safely without propagating unrelated field errors
/// across the whole `MemoryMetrics` struct.
pub fn compute_utilization_percent(
    used: &MetricState<u64>,
    total: &MetricState<u64>,
    zero_total_reason: &str,
    out_of_range_msg: &str,
) -> MetricState<f64> {
    let (used_val, total_val) = match (used, total) {
        (MetricState::Measured(u), MetricState::Measured(t)) => (*u, *t),
        (MetricState::Disabled, _) | (_, MetricState::Disabled) => return MetricState::Disabled,
        (MetricState::NotSampled, _) | (_, MetricState::NotSampled) => {
            return MetricState::NotSampled
        }
        (MetricState::Unsupported, _) | (_, MetricState::Unsupported) => {
            return MetricState::Unsupported
        }
        (MetricState::Error { message }, _) | (_, MetricState::Error { message }) => {
            return MetricState::Error {
                message: message.clone(),
            }
        }
        (MetricState::Unavailable { reason }, _) | (_, MetricState::Unavailable { reason }) => {
            return MetricState::Unavailable {
                reason: reason.clone(),
            }
        }
    };

    if total_val == 0 {
        return MetricState::Unavailable {
            reason: sanitize_error_message(zero_total_reason),
        };
    }

    let pct = (used_val as f64) / (total_val as f64) * 100.0;
    if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
        return MetricState::Error {
            message: sanitize_error_message(out_of_range_msg),
        };
    }

    let clean = if pct == 0.0 { 0.0 } else { pct };
    MetricState::Measured(clean)
}

#[cfg(target_os = "windows")]
fn query_free_memory(_system: &System) -> MetricState<u64> {
    // Windows `MEMORYSTATUSEX` does not expose a distinct `MemFree` separate from `ullAvailPhys`.
    MetricState::Unsupported
}

#[cfg(not(target_os = "windows"))]
fn query_free_memory(system: &System) -> MetricState<u64> {
    MetricState::Measured(system.free_memory())
}

#[cfg(not(target_os = "windows"))]
fn query_swap_metrics(system: &System) -> (MetricState<u64>, MetricState<u64>, MetricState<u64>) {
    (
        MetricState::Measured(system.total_swap()),
        MetricState::Measured(system.used_swap()),
        MetricState::Measured(system.free_swap()),
    )
}

#[cfg(target_os = "windows")]
fn query_swap_metrics(_system: &System) -> (MetricState<u64>, MetricState<u64>, MetricState<u64>) {
    match query_windows_pagefiles() {
        Ok((total_bytes, used_bytes, free_bytes)) => (
            MetricState::Measured(total_bytes),
            MetricState::Measured(used_bytes),
            MetricState::Measured(free_bytes),
        ),
        Err(msg) => {
            let err = MetricState::Error {
                message: sanitize_error_message(msg),
            };
            (err.clone(), err.clone(), err)
        }
    }
}

#[cfg(target_os = "windows")]
fn query_windows_pagefiles() -> Result<(u64, u64, u64), &'static str> {
    use std::ffi::c_void;
    use std::mem::MaybeUninit;

    #[repr(C)]
    struct SystemInfo {
        w_processor_architecture: u16,
        w_reserved: u16,
        dw_page_size: u32,
        lp_minimum_application_address: *mut c_void,
        lp_maximum_application_address: *mut c_void,
        dw_active_processor_mask: usize,
        dw_number_of_processors: u32,
        dw_processor_type: u32,
        dw_allocation_granularity: u32,
        w_processor_level: u16,
        w_processor_revision: u16,
    }

    #[repr(C)]
    struct EnumPageFileInformation {
        cb: u32,
        reserved: u32,
        total_size: usize,
        total_in_use: usize,
        peak_usage: usize,
    }

    #[repr(C)]
    struct PageFileTotals {
        total_pages: u64,
        in_use_pages: u64,
    }

    type EnumPageFileCallbackW = unsafe extern "system" fn(
        p_context: *mut c_void,
        p_page_file_info: *mut EnumPageFileInformation,
        lp_filename: *const u16,
    ) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemInfo(lp_system_info: *mut SystemInfo);
        fn K32EnumPageFilesW(
            p_call_back_routine: EnumPageFileCallbackW,
            p_context: *mut c_void,
        ) -> i32;
    }

    unsafe extern "system" fn collect_pagefile(
        p_context: *mut c_void,
        p_page_file_info: *mut EnumPageFileInformation,
        _lp_filename: *const u16,
    ) -> i32 {
        if p_context.is_null() || p_page_file_info.is_null() {
            return 0;
        }
        // SAFETY: `p_context` points to our `PageFileTotals` on the stack and
        // `p_page_file_info` is provided by `K32EnumPageFilesW` for the duration of the callback.
        let totals = unsafe { &mut *(p_context as *mut PageFileTotals) };
        let info = unsafe { &*p_page_file_info };
        totals.total_pages = totals.total_pages.saturating_add(info.total_size as u64);
        totals.in_use_pages = totals.in_use_pages.saturating_add(info.total_in_use as u64);
        1
    }

    let mut sys_info = MaybeUninit::<SystemInfo>::zeroed();
    // SAFETY: `GetSystemInfo` initializes the `SYSTEM_INFO` struct in-place.
    let page_size = unsafe {
        GetSystemInfo(sys_info.as_mut_ptr());
        u64::from(sys_info.assume_init().dw_page_size)
    };
    if page_size == 0 {
        return Err("Windows reported zero page size");
    }

    let mut totals = PageFileTotals {
        total_pages: 0,
        in_use_pages: 0,
    };

    // SAFETY: `totals` lives on the stack for the entire synchronous `K32EnumPageFilesW` call.
    let ok = unsafe {
        K32EnumPageFilesW(
            collect_pagefile,
            (&mut totals as *mut PageFileTotals).cast::<c_void>(),
        )
    };
    if ok == 0 {
        return Err("failed to enumerate Windows pagefiles");
    }

    let total_bytes = totals.total_pages.saturating_mul(page_size);
    let used_bytes = totals.in_use_pages.saturating_mul(page_size);
    let free_bytes = total_bytes.saturating_sub(used_bytes);
    Ok((total_bytes, used_bytes, free_bytes))
}
