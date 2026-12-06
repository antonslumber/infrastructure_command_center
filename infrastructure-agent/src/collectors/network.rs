use crate::collectors::sanitize_error_message;
use crate::config::settings::NetworkFilterConfig;
use crate::telemetry::{InterfaceKind, InterfaceState, MetricState, NetworkMetrics};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

/// Raw per-interface snapshot prior to baseline delta calculation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawNetworkInterfaceSample {
    pub id: String,
    pub name: String,
    /// Stable OS instance identity used to detect interface replacement across samples.
    pub instance_key: String,
    /// Whether `instance_key` is backed by a reliable OS identity (e.g., `ifindex` on Linux,
    /// `InterfaceGuid`/`InterfaceLuid` on Windows). Unstable identities never reuse or store
    /// baselines, preventing false throughput across interface replacements.
    pub identity_stable: bool,
    pub classification: MetricState<InterfaceKind>,
    pub operational_state: MetricState<InterfaceState>,
    pub received_bytes: MetricState<u64>,
    pub transmitted_bytes: MetricState<u64>,
    pub received_packets: MetricState<u64>,
    pub transmitted_packets: MetricState<u64>,
}

/// Stored counter baseline for a single network interface.
#[derive(Debug, Clone)]
pub struct NetworkBaseline {
    pub instance_key: String,
    pub received_bytes: Option<u64>,
    pub transmitted_bytes: Option<u64>,
    pub received_packets: Option<u64>,
    pub transmitted_packets: Option<u64>,
    pub sampled_at: Instant,
}

/// Stateful cross-platform network interface collector.
///
/// Discovers active interfaces dynamically, tracks cumulative byte and packet counters,
/// and computes per-interface throughput using actual monotonic elapsed time.
/// Never computes a global sum across interfaces because virtual/bridge/tunnel interfaces
/// may observe overlapping traffic.
pub struct NetworkCollector {
    prev: HashMap<String, NetworkBaseline>,
}

impl Default for NetworkCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkCollector {
    pub fn new() -> Self {
        Self {
            prev: HashMap::new(),
        }
    }

    /// Samples all non-excluded network interfaces and computes per-interface deltas.
    pub fn sample(
        &mut self,
        enabled: bool,
        filter: &NetworkFilterConfig,
    ) -> MetricState<Vec<NetworkMetrics>> {
        if !enabled {
            return MetricState::Disabled;
        }

        match query_platform_interfaces(filter) {
            Ok(samples) => {
                let metrics = compute_network_deltas(&mut self.prev, samples, Instant::now());
                MetricState::Measured(metrics)
            }
            Err(PlatformNetworkError::Unsupported) => MetricState::Unsupported,
            Err(PlatformNetworkError::Unavailable(reason)) => MetricState::Unavailable {
                reason: sanitize_error_message(reason),
            },
            Err(PlatformNetworkError::Error(msg)) => MetricState::Error {
                message: sanitize_error_message(msg),
            },
        }
    }
}

/// Returns `true` if `name` is not in `filter.exclude_interfaces` (case-insensitive).
pub fn should_include_interface(name: &str, filter: &NetworkFilterConfig) -> bool {
    !filter
        .exclude_interfaces
        .iter()
        .any(|ex| ex.trim().eq_ignore_ascii_case(name))
}

/// Computes per-interface cumulative counters and independent throughput rates
/// (`bytes/sec` and `packets/sec`) using actual monotonic elapsed time.
pub fn compute_network_deltas(
    baselines: &mut HashMap<String, NetworkBaseline>,
    samples: Vec<RawNetworkInterfaceSample>,
    now: Instant,
) -> Vec<NetworkMetrics> {
    let active_stable_ids: HashSet<String> = samples
        .iter()
        .filter(|s| s.identity_stable)
        .map(|s| s.id.clone())
        .collect();
    baselines.retain(|id, _| active_stable_ids.contains(id));

    let mut metrics = Vec::with_capacity(samples.len());
    for sample in samples {
        let prev_entry = if sample.identity_stable {
            baselines.get(&sample.id)
        } else {
            None
        };
        let same_identity = sample.identity_stable
            && prev_entry.is_some_and(|prev| prev.instance_key == sample.instance_key);

        let (rx_bps, tx_bps, rx_pps, tx_pps) = match prev_entry {
            Some(prev) if same_identity => {
                let elapsed = now.saturating_duration_since(prev.sampled_at).as_secs_f64();
                if !elapsed.is_finite() || elapsed <= 0.0 {
                    (
                        MetricState::NotSampled,
                        MetricState::NotSampled,
                        MetricState::NotSampled,
                        MetricState::NotSampled,
                    )
                } else {
                    (
                        compute_counter_rate(&sample.received_bytes, prev.received_bytes, elapsed),
                        compute_counter_rate(
                            &sample.transmitted_bytes,
                            prev.transmitted_bytes,
                            elapsed,
                        ),
                        compute_counter_rate(
                            &sample.received_packets,
                            prev.received_packets,
                            elapsed,
                        ),
                        compute_counter_rate(
                            &sample.transmitted_packets,
                            prev.transmitted_packets,
                            elapsed,
                        ),
                    )
                }
            }
            _ => (
                MetricState::NotSampled,
                MetricState::NotSampled,
                MetricState::NotSampled,
                MetricState::NotSampled,
            ),
        };

        if sample.identity_stable {
            baselines.insert(
                sample.id.clone(),
                NetworkBaseline {
                    instance_key: sample.instance_key,
                    received_bytes: sample.received_bytes.measured_value().copied(),
                    transmitted_bytes: sample.transmitted_bytes.measured_value().copied(),
                    received_packets: sample.received_packets.measured_value().copied(),
                    transmitted_packets: sample.transmitted_packets.measured_value().copied(),
                    sampled_at: now,
                },
            );
        }

        metrics.push(NetworkMetrics {
            id: sample.id,
            name: sample.name,
            classification: sample.classification,
            operational_state: sample.operational_state,
            received_bytes: sample.received_bytes,
            transmitted_bytes: sample.transmitted_bytes,
            received_packets: sample.received_packets,
            transmitted_packets: sample.transmitted_packets,
            rx_bytes_per_sec: rx_bps,
            tx_bytes_per_sec: tx_bps,
            rx_packets_per_sec: rx_pps,
            tx_packets_per_sec: tx_pps,
        });
    }

    metrics.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    metrics
}

fn compute_counter_rate(
    curr_state: &MetricState<u64>,
    prev_val: Option<u64>,
    elapsed_secs: f64,
) -> MetricState<f64> {
    let curr = match curr_state {
        MetricState::Measured(v) => *v,
        MetricState::Disabled => return MetricState::Disabled,
        MetricState::NotSampled => return MetricState::NotSampled,
        MetricState::Unsupported => return MetricState::Unsupported,
        MetricState::Error { message } => {
            return MetricState::Error {
                message: message.clone(),
            }
        }
        MetricState::Unavailable { reason } => {
            return MetricState::Unavailable {
                reason: reason.clone(),
            }
        }
    };

    let Some(prev) = prev_val else {
        return MetricState::NotSampled;
    };

    if curr < prev {
        return MetricState::Unavailable {
            reason: sanitize_error_message("network counter reset detected"),
        };
    }

    let delta = curr - prev;
    let rate = (delta as f64) / elapsed_secs;
    if !rate.is_finite() || rate < 0.0 {
        return MetricState::Error {
            message: sanitize_error_message("invalid network throughput calculation"),
        };
    }

    MetricState::Measured(if rate == 0.0 { 0.0 } else { rate })
}

/// Combines unicast and non-unicast packet counters without silent saturation.
pub fn combine_packet_counters(ucast: u64, nucast: u64) -> MetricState<u64> {
    match ucast.checked_add(nucast) {
        Some(total) => MetricState::Measured(total),
        None => MetricState::Error {
            message: sanitize_error_message("packet counter sum overflowed u64"),
        },
    }
}

/// Parses an unsigned 64-bit sysfs counter string.
pub fn parse_u64_counter(raw: &str) -> Result<u64, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("network counter value is empty");
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| "failed to parse network counter")
}

/// Maps Linux `/sys/class/net/<iface>/operstate` strings to [`InterfaceState`]
/// per kernel `Documentation/networking/operstates.rst`.
///
/// - `up` -> `Up`
/// - `down`, `lowerlayerdown`, `notpresent` -> `Down`
/// - `dormant`, `testing`, `unknown`, or unrecognized values -> `Unknown`
pub fn parse_linux_operstate(raw: &str) -> InterfaceState {
    match raw.trim().to_ascii_lowercase().as_str() {
        "up" => InterfaceState::Up,
        "down" | "lowerlayerdown" | "notpresent" => InterfaceState::Down,
        _ => InterfaceState::Unknown,
    }
}

/// Conservative Linux interface classification using ARP hardware type (`type`)
/// and the canonical sysfs device bus path.
///
/// - `772` (`ARPHRD_LOOPBACK`) -> `Loopback`
/// - `768`/`769`/`776`/`778`/`65534` (tunnel / `ARPHRD_NONE` e.g. WireGuard/tun) -> `Tunnel`
/// - `1` (`ARPHRD_ETHER`) with canonical sysfs path under `/sys/devices/pci` -> `Physical`
/// - `1` (`ARPHRD_ETHER`) with canonical sysfs path under `/sys/devices/virtual/net/` -> `Virtual`
/// - Everything else (e.g., VMBus/Hyper-V, USB/platform without PCI confirmation, or missing path)
///   -> `Unknown` (never guesses from interface name or `device.exists()` alone)
pub fn classify_linux_interface(
    arp_type: u32,
    canonical_sysfs_path: Option<&str>,
) -> InterfaceKind {
    const ARPHRD_ETHER: u32 = 1;
    const ARPHRD_TUNNEL: u32 = 768;
    const ARPHRD_TUNNEL6: u32 = 769;
    const ARPHRD_LOOPBACK: u32 = 772;
    const ARPHRD_SIT: u32 = 776;
    const ARPHRD_IPGRE: u32 = 778;
    const ARPHRD_NONE: u32 = 65534;

    match arp_type {
        ARPHRD_LOOPBACK => InterfaceKind::Loopback,
        ARPHRD_TUNNEL | ARPHRD_TUNNEL6 | ARPHRD_SIT | ARPHRD_IPGRE | ARPHRD_NONE => {
            InterfaceKind::Tunnel
        }
        ARPHRD_ETHER => match canonical_sysfs_path {
            Some(p) if p.starts_with("/sys/devices/pci") => InterfaceKind::Physical,
            Some(p) if p.starts_with("/sys/devices/virtual/net/") => InterfaceKind::Virtual,
            _ => InterfaceKind::Unknown,
        },
        _ => InterfaceKind::Unknown,
    }
}

/// Conservative Windows interface classification using `MIB_IF_ROW2` metadata.
pub fn classify_windows_interface(
    if_type: u32,
    tunnel_type: i32,
    hardware_interface: bool,
) -> InterfaceKind {
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_TUNNEL: u32 = 131;

    if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
        InterfaceKind::Loopback
    } else if if_type == IF_TYPE_TUNNEL || tunnel_type != 0 {
        InterfaceKind::Tunnel
    } else if hardware_interface {
        InterfaceKind::Physical
    } else {
        InterfaceKind::Unknown
    }
}

/// Maps Windows `IF_OPER_STATUS` values (`<ifdef.h>`) to [`InterfaceState`].
///
/// - `1` (`IfOperStatusUp`) -> `Up`
/// - `2` (`IfOperStatusDown`), `6` (`IfOperStatusNotPresent`),
///   `7` (`IfOperStatusLowerLayerDown`) -> `Down`
/// - `3` (`Testing`), `4` (`Unknown`), `5` (`Dormant`), or other -> `Unknown`
pub fn map_windows_oper_status(oper_status: i32) -> InterfaceState {
    match oper_status {
        1 => InterfaceState::Up,
        2 | 6 | 7 => InterfaceState::Down,
        _ => InterfaceState::Unknown,
    }
}

/// Reads a Linux sysfs interface directory (e.g., `/sys/class/net/eth0`) without
/// accessing MAC (`address`) or IP configuration.
pub fn read_linux_interface_from_dir(iface_dir: &Path, name: &str) -> RawNetworkInterfaceSample {
    let ifindex = fs::read_to_string(iface_dir.join("ifindex"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());

    let (id, instance_key, identity_stable) = match ifindex {
        Some(idx) => {
            let key = format!("ifindex:{idx}:{name}");
            (key.clone(), key, true)
        }
        None => (format!("name:{name}"), format!("unstable:{name}"), false),
    };

    let operational_state = match fs::read_to_string(iface_dir.join("operstate")) {
        Ok(raw) => MetricState::Measured(parse_linux_operstate(&raw)),
        Err(_) => MetricState::Unavailable {
            reason: sanitize_error_message("operstate unavailable"),
        },
    };

    let canonical_path = fs::canonicalize(iface_dir)
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let classification = match fs::read_to_string(iface_dir.join("type")) {
        Ok(raw) => match raw.trim().parse::<u32>() {
            Ok(arp_type) => MetricState::Measured(classify_linux_interface(
                arp_type,
                canonical_path.as_deref(),
            )),
            Err(_) => MetricState::Error {
                message: sanitize_error_message("failed to parse interface type"),
            },
        },
        Err(_) => MetricState::Unavailable {
            reason: sanitize_error_message("interface type unavailable"),
        },
    };

    let stats_dir = iface_dir.join("statistics");
    RawNetworkInterfaceSample {
        id,
        name: name.to_string(),
        instance_key,
        identity_stable,
        classification,
        operational_state,
        received_bytes: read_sysfs_counter(&stats_dir.join("rx_bytes")),
        transmitted_bytes: read_sysfs_counter(&stats_dir.join("tx_bytes")),
        received_packets: read_sysfs_counter(&stats_dir.join("rx_packets")),
        transmitted_packets: read_sysfs_counter(&stats_dir.join("tx_packets")),
    }
}

/// Enumerates interfaces in a Linux sysfs net directory (e.g. `/sys/class/net`).
///
/// Fails explicitly if directory enumeration encounters an I/O error rather than
/// silently returning a partial list and pruning valid baselines.
pub fn enumerate_linux_interfaces_in(
    net_root: &Path,
    filter: &NetworkFilterConfig,
) -> Result<Vec<RawNetworkInterfaceSample>, PlatformNetworkError> {
    let entries = fs::read_dir(net_root)
        .map_err(|_| PlatformNetworkError::Error("failed to enumerate network interfaces"))?;

    let mut names = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|_| {
            PlatformNetworkError::Error("failed while reading network interface entry")
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.is_empty() && should_include_interface(&name, filter) {
            names.push(name);
        }
    }
    names.sort();

    let mut samples = Vec::with_capacity(names.len());
    for name in names {
        let iface_dir = net_root.join(&name);
        if !iface_dir.exists() {
            // Interface disappeared between read_dir and sampling.
            continue;
        }
        samples.push(read_linux_interface_from_dir(&iface_dir, &name));
    }

    Ok(samples)
}

fn read_sysfs_counter(path: &Path) -> MetricState<u64> {
    match fs::read_to_string(path) {
        Ok(raw) => match parse_u64_counter(&raw) {
            Ok(val) => MetricState::Measured(val),
            Err(msg) => MetricState::Error {
                message: sanitize_error_message(msg),
            },
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => MetricState::Unavailable {
            reason: sanitize_error_message("interface counter unavailable"),
        },
        Err(_) => MetricState::Error {
            message: sanitize_error_message("failed to read interface counter"),
        },
    }
}

// Variants are constructed conditionally per target OS.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformNetworkError {
    Unsupported,
    Unavailable(&'static str),
    Error(&'static str),
}

#[cfg(target_os = "linux")]
fn query_platform_interfaces(
    filter: &NetworkFilterConfig,
) -> Result<Vec<RawNetworkInterfaceSample>, PlatformNetworkError> {
    enumerate_linux_interfaces_in(Path::new("/sys/class/net"), filter)
}

#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Clone, Copy)]
struct WinGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[cfg(target_os = "windows")]
fn query_platform_interfaces(
    filter: &NetworkFilterConfig,
) -> Result<Vec<RawNetworkInterfaceSample>, PlatformNetworkError> {
    use std::ffi::c_void;
    use std::mem::{align_of, offset_of, size_of};

    // Matches `windows::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2` from `<netioapi.h>`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIfRow2 {
        interface_luid: u64,
        interface_index: u32,
        interface_guid: WinGuid,
        alias: [u16; 257],
        description: [u16; 257],
        physical_address_length: u32,
        physical_address: [u8; 32],
        permanent_physical_address: [u8; 32],
        mtu: u32,
        if_type: u32,
        tunnel_type: i32,
        media_type: i32,
        physical_medium_type: i32,
        access_type: i32,
        direction_type: i32,
        interface_and_oper_status_flags: u8,
        oper_status: i32,
        admin_status: i32,
        media_connect_state: i32,
        network_guid: WinGuid,
        connection_type: i32,
        transmit_link_speed: u64,
        receive_link_speed: u64,
        in_octets: u64,
        in_ucast_pkts: u64,
        in_nucast_pkts: u64,
        in_discards: u64,
        in_errors: u64,
        in_unknown_protos: u64,
        in_ucast_octets: u64,
        in_multicast_octets: u64,
        in_broadcast_octets: u64,
        out_octets: u64,
        out_ucast_pkts: u64,
        out_nucast_pkts: u64,
        out_discards: u64,
        out_errors: u64,
        out_ucast_octets: u64,
        out_multicast_octets: u64,
        out_broadcast_octets: u64,
        out_qlen: u64,
    }

    #[repr(C)]
    struct MibIfTable2 {
        num_entries: u32,
        table: [MibIfRow2; 1],
    }

    // Compile-time ABI layout verification against Windows SDK `<netioapi.h>`.
    const _: () = {
        assert!(size_of::<MibIfRow2>() == 1352);
        assert!(align_of::<MibIfRow2>() == 8);
        assert!(offset_of!(MibIfRow2, interface_guid) == 12);
        assert!(offset_of!(MibIfRow2, alias) == 28);
        assert!(offset_of!(MibIfRow2, if_type) == 1128);
        assert!(offset_of!(MibIfRow2, tunnel_type) == 1132);
        assert!(offset_of!(MibIfRow2, interface_and_oper_status_flags) == 1152);
        assert!(offset_of!(MibIfRow2, oper_status) == 1156);
        assert!(offset_of!(MibIfRow2, in_octets) == 1208);
        assert!(offset_of!(MibIfRow2, in_ucast_pkts) == 1216);
        assert!(offset_of!(MibIfRow2, in_nucast_pkts) == 1224);
        assert!(offset_of!(MibIfRow2, out_octets) == 1280);
        assert!(offset_of!(MibIfRow2, out_ucast_pkts) == 1288);
        assert!(offset_of!(MibIfRow2, out_nucast_pkts) == 1296);
        assert!(offset_of!(MibIfTable2, table) == 8);
    };

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetIfTable2(table: *mut *mut MibIfTable2) -> u32;
        fn FreeMibTable(memory: *mut c_void);
    }

    struct MibTableGuard(*mut MibIfTable2);

    impl Drop for MibTableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `GetIfTable2` and is freed exactly once.
                unsafe { FreeMibTable(self.0.cast::<c_void>()) };
                self.0 = std::ptr::null_mut();
            }
        }
    }

    let mut table_ptr: *mut MibIfTable2 = std::ptr::null_mut();
    // SAFETY: `GetIfTable2` allocates a `MIB_IF_TABLE2` and stores its pointer in `table_ptr`.
    let status = unsafe { GetIfTable2(&mut table_ptr) };
    let _guard = MibTableGuard(table_ptr);

    if status != 0 || table_ptr.is_null() {
        return Err(PlatformNetworkError::Error(
            "failed to query Windows network interface table",
        ));
    }

    // SAFETY: `table_ptr` is non-null and 8-byte aligned (allocated by `GetIfTable2`);
    // `num_entries` rows follow contiguously starting at `table.as_ptr()`.
    let rows = unsafe {
        let count = (*table_ptr).num_entries as usize;
        std::slice::from_raw_parts((*table_ptr).table.as_ptr(), count)
    };

    let mut samples = Vec::with_capacity(rows.len());
    for row in rows {
        let alias = utf16_array_to_string(&row.alias);
        let desc = utf16_array_to_string(&row.description);
        let name = if !alias.is_empty() {
            alias
        } else if !desc.is_empty() {
            desc
        } else {
            format!("ifindex-{}", row.interface_index)
        };

        if !should_include_interface(&name, filter) {
            continue;
        }

        let (id, instance_key, identity_stable) = format_windows_interface_id(
            &row.interface_guid,
            row.interface_luid,
            row.interface_index,
        );

        let hardware_iface = (row.interface_and_oper_status_flags & 0x01) != 0;
        let classification = MetricState::Measured(classify_windows_interface(
            row.if_type,
            row.tunnel_type,
            hardware_iface,
        ));
        let operational_state = MetricState::Measured(map_windows_oper_status(row.oper_status));

        // Combine unicast (`InUcastPkts` / `OutUcastPkts`) and non-unicast
        // (`InNUcastPkts` / `OutNUcastPkts`) packets using checked arithmetic.
        let received_packets = combine_packet_counters(row.in_ucast_pkts, row.in_nucast_pkts);
        let transmitted_packets = combine_packet_counters(row.out_ucast_pkts, row.out_nucast_pkts);

        samples.push(RawNetworkInterfaceSample {
            id,
            name,
            instance_key,
            identity_stable,
            classification,
            operational_state,
            received_bytes: MetricState::Measured(row.in_octets),
            transmitted_bytes: MetricState::Measured(row.out_octets),
            received_packets,
            transmitted_packets,
        });
    }

    Ok(samples)
}

#[cfg(target_os = "windows")]
fn utf16_array_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len]).trim().to_string()
}

#[cfg(target_os = "windows")]
fn format_windows_interface_id(guid: &WinGuid, luid: u64, index: u32) -> (String, String, bool) {
    let is_zero = guid.data1 == 0 && guid.data2 == 0 && guid.data3 == 0 && guid.data4 == [0; 8];
    if !is_zero {
        let id = format!(
            "guid:{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            guid.data1,
            guid.data2,
            guid.data3,
            guid.data4[0],
            guid.data4[1],
            guid.data4[2],
            guid.data4[3],
            guid.data4[4],
            guid.data4[5],
            guid.data4[6],
            guid.data4[7],
        );
        return (id.clone(), format!("{id}:{index}"), true);
    }
    if luid != 0 {
        let id = format!("luid:{luid:016x}");
        return (id.clone(), format!("{id}:{index}"), true);
    }
    (
        format!("ifindex:{index}"),
        format!("unstable:{index}"),
        false,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn query_platform_interfaces(
    _filter: &NetworkFilterConfig,
) -> Result<Vec<RawNetworkInterfaceSample>, PlatformNetworkError> {
    Err(PlatformNetworkError::Unsupported)
}
