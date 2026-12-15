//! Standalone Windows native network telemetry collector (zero Python dependency).
//!
//! On Windows, collects interface metadata, 64-bit traffic counters, TCP/UDP socket tables,
//! and process names + full executable paths directly via Win32 IP Helper / Process APIs
//! (`GetIfTable2`, `GetAdaptersAddresses`, `GetExtendedTcpTable`, `GetExtendedUdpTable`,
//! `QueryFullProcessImageNameW`, `CreateToolhelp32Snapshot`) with zero child-process spawns.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const ALL_INTERFACES: &str = "ALL";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawNetIo {
    pub bytes_recv: u64,
    pub packets_recv: u64,
    pub errin: u64,
    pub dropin: u64,
    pub bytes_sent: u64,
    pub packets_sent: u64,
    pub errout: u64,
    pub dropout: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub is_up: bool,
    pub operstate: String,
    pub speed_mbps: u64,
    pub mtu: u64,
    pub ipv4: String,
    pub ipv6: String,
    pub mac: String,
    pub is_loopback: bool,
    pub is_virtual: bool,
}

impl InterfaceInfo {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            is_up: false,
            operstate: "unknown".into(),
            speed_mbps: 0,
            mtu: 0,
            ipv4: "-".into(),
            ipv6: "-".into(),
            mac: "-".into(),
            is_loopback: false,
            is_virtual: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub proto: String,
    pub status: String,
    pub local_addr: String,
    pub local_port: Option<u16>,
    pub remote_addr: String,
    pub remote_port: Option<u16>,
    pub pid: Option<u32>,
    pub process_name: String,
    #[serde(default)]
    pub app_path: String,
    pub direction: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_rate: f64,
    pub tx_rate: f64,
    /// True when per-connection byte counters were measured (IPv4/IPv6 TCP EStats).
    /// UDP / Listen sockets stay false and should display as unmeasured.
    #[serde(default)]
    pub traffic_measured: bool,
    /// Parent process exe name from Toolhelp32 (best-effort; empty when unknown).
    #[serde(default)]
    pub parent_process_name: String,
}

impl ConnectionInfo {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        proto: impl Into<String>,
        status: impl Into<String>,
        local_addr: impl Into<String>,
        local_port: Option<u16>,
        remote_addr: impl Into<String>,
        remote_port: Option<u16>,
        pid: Option<u32>,
        process_name: impl Into<String>,
    ) -> Self {
        Self {
            proto: proto.into(),
            status: status.into(),
            local_addr: local_addr.into(),
            local_port,
            remote_addr: remote_addr.into(),
            remote_port,
            pid,
            process_name: process_name.into(),
            app_path: String::new(),
            direction: "OUT".into(),
            rx_bytes: 0,
            tx_bytes: 0,
            rx_rate: 0.0,
            tx_rate: 0.0,
            traffic_measured: false,
            parent_process_name: String::new(),
        }
    }

    pub fn with_app_path(mut self, app_path: impl Into<String>) -> Self {
        self.app_path = app_path.into();
        self
    }

    pub fn with_parent(mut self, parent_process_name: impl Into<String>) -> Self {
        self.parent_process_name = parent_process_name.into();
        self
    }

    pub fn with_traffic(mut self, rx_bytes: u64, tx_bytes: u64, rx_rate: f64, tx_rate: f64) -> Self {
        self.rx_bytes = rx_bytes;
        self.tx_bytes = tx_bytes;
        self.rx_rate = rx_rate;
        self.tx_rate = tx_rate;
        self.traffic_measured = true;
        self
    }
}

/// Per-application traffic rollup derived from measured IPv4/IPv6 TCP EStats connections.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppTrafficSummary {
    pub process_name: String,
    pub app_path: String,
    pub conn_count: usize,
    pub measured_conn_count: usize,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_rate: f64,
    pub tx_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceMetrics {
    pub info: InterfaceInfo,
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub rx_pps: f64,
    pub tx_pps: f64,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_bytes_session: u64,
    pub tx_bytes_session: u64,
    pub rx_bytes_delta: u64,
    pub tx_bytes_delta: u64,
    pub peak_rx_rate: f64,
    pub peak_tx_rate: f64,
    pub errin: u64,
    pub errout: u64,
    pub dropin: u64,
    pub dropout: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectionStats {
    pub in_count: u64,
    pub out_count: u64,
    pub local_count: u64,
    pub listen_count: u64,
    pub in_rx_rate: f64,
    pub in_tx_rate: f64,
    pub out_rx_rate: f64,
    pub out_tx_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub wall_time: f64,
    pub elapsed_sec: f64,
    pub uptime_sec: f64,
    pub hostname: String,
    pub os_info: String,
    pub interfaces: HashMap<String, InterfaceMetrics>,
    pub aggregate: InterfaceMetrics,
    pub tcp_states: HashMap<String, u64>,
    pub connections: Vec<ConnectionInfo>,
    pub app_traffic: Vec<AppTrafficSummary>,
    pub direction_stats: DirectionStats,
    pub access_limited: bool,
}

impl NetworkSnapshot {
    pub fn primary_ip(&self) -> String {
        for m in self.interfaces.values() {
            if !m.info.is_loopback
                && !m.info.is_virtual
                && m.info.is_up
                && m.info.ipv4 != "-"
                && !m.info.ipv4.is_empty()
            {
                return m.info.ipv4.clone();
            }
        }
        for m in self.interfaces.values() {
            if !m.info.is_loopback && m.info.ipv4 != "-" && !m.info.ipv4.is_empty() {
                return m.info.ipv4.clone();
            }
        }
        "-".into()
    }
}

pub fn is_loopback_interface(name: &str, ipv4: &str) -> bool {
    let lowered = name.trim().to_ascii_lowercase();
    lowered == "lo"
        || lowered == "lo0"
        || lowered.starts_with("loopback")
        || ipv4.starts_with("127.")
}

pub fn is_virtual_adapter_hint(name: &str, description: &str) -> bool {
    let combined = format!("{} {}", name, description).to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "loopback",
        "pseudo",
        "vethernet",
        "hyper-v",
        "vmware",
        "virtualbox",
        "vbox",
        "wsl",
        "tailscale",
        "wireguard",
        "wintun",
        "zerotier",
        "openvpn",
        "tap-windows",
        "tun",
        "teredo",
        "isatap",
        "bluetooth",
        "km-test",
        "virtual",
        "vpn",
    ];
    KEYWORDS.iter().any(|kw| combined.contains(kw))
}

pub fn is_loopback_address(addr: &str) -> bool {
    let mut a = addr
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if let Some((head, _)) = a.split_once('%') {
        a = head.to_string();
    }
    if let Some(rest) = a.strip_prefix("::ffff:") {
        a = rest.to_string();
    }
    a.starts_with("127.") || a == "::1"
}

fn status_rank(status: &str) -> u8 {
    match status {
        "ESTABLISHED" => 0,
        "SYN_SENT" => 1,
        "SYN_RECV" => 2,
        "LISTEN" => 3,
        "CLOSE_WAIT" => 4,
        "TIME_WAIT" => 5,
        "UNCONN" => 6,
        _ => 9,
    }
}

pub fn classify_connection_directions(connections: &mut [ConnectionInfo]) {
    let tcp_listen_ports: HashSet<u16> = connections
        .iter()
        .filter(|c| c.proto.starts_with("TCP") && c.status == "LISTEN")
        .filter_map(|c| c.local_port)
        .collect();
    let udp_listen_ports: HashSet<u16> = connections
        .iter()
        .filter(|c| {
            c.proto.starts_with("UDP")
                && c.status == "UNCONN"
                && c.remote_port.is_none_or(|p| p == 0)
                && (c.remote_addr.is_empty()
                    || matches!(c.remote_addr.as_str(), "0.0.0.0" | "::" | "*"))
        })
        .filter_map(|c| c.local_port)
        .collect();

    for c in connections.iter_mut() {
        if c.status == "LISTEN" {
            c.direction = "LISTEN".into();
        } else if is_loopback_address(&c.local_addr) && is_loopback_address(&c.remote_addr) {
            c.direction = "LOCAL".into();
        } else if c.status == "SYN_SENT" {
            c.direction = "OUT".into();
        } else if c.status == "SYN_RECV" {
            c.direction = "IN".into();
        } else if c.proto.starts_with("TCP") {
            c.direction = if c
                .local_port
                .is_some_and(|p| tcp_listen_ports.contains(&p))
            {
                "IN".into()
            } else {
                "OUT".into()
            };
        } else if c.remote_port.is_none_or(|p| p == 0)
            || c.remote_addr.is_empty()
            || matches!(c.remote_addr.as_str(), "0.0.0.0" | "::" | "*")
        {
            c.direction = "LISTEN".into();
        } else if c
            .local_port
            .is_some_and(|p| udp_listen_ports.contains(&p))
        {
            c.direction = "IN".into();
        } else {
            c.direction = "OUT".into();
        }
    }
}

pub fn sort_connections(connections: &mut [ConnectionInfo]) {
    classify_connection_directions(connections);
    connections.sort_by(|a, b| {
        status_rank(&a.status)
            .cmp(&status_rank(&b.status))
            .then(a.proto.cmp(&b.proto))
            .then(a.local_port.unwrap_or(0).cmp(&b.local_port.unwrap_or(0)))
            .then(a.remote_addr.cmp(&b.remote_addr))
    });
}

fn map_win_state(raw: &str) -> String {
    match raw {
        "LISTENING" => "LISTEN",
        "SYN_RECEIVED" => "SYN_RECV",
        "FIN_WAIT_1" => "FIN_WAIT1",
        "FIN_WAIT_2" => "FIN_WAIT2",
        "CLOSED" => "CLOSE",
        other => other,
    }
    .to_string()
}

pub fn map_mib_tcp_state(state: u32) -> &'static str {
    match state {
        1 => "CLOSE",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RECV",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

pub fn format_mac_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
        return "-".into();
    }
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn extract_process_name_from_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return "-".into();
    }
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed)
        .to_string()
}

pub fn parse_windows_ps_adapters(
    json_text: &str,
) -> (HashMap<String, RawNetIo>, HashMap<String, InterfaceInfo>) {
    let mut io_map = HashMap::new();
    let mut info_map = HashMap::new();
    let trimmed = json_text.trim();
    if trimmed.is_empty() {
        return (io_map, info_map);
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return (io_map, info_map);
    };
    let items: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => return (io_map, info_map),
    };
    for item in items {
        let Some(name) = item.get("Name").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let status_s = item
            .get("Status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_up = status_s == "up";
        let mut mac = item
            .get("MacAddress")
            .and_then(Value::as_str)
            .unwrap_or("-")
            .replace('-', ":")
            .to_ascii_lowercase();
        if mac.is_empty() || mac == "00:00:00:00:00:00" {
            mac = "-".into();
        }
        let ipv4 = item
            .get("IPv4")
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string();
        let ipv6 = item
            .get("IPv6")
            .and_then(Value::as_str)
            .unwrap_or("-")
            .split('%')
            .next()
            .unwrap_or("-")
            .to_string();
        let link_bps = item.get("LinkSpeedBps").and_then(Value::as_i64).unwrap_or(0);
        let speed_mbps = if link_bps > 0 {
            (link_bps / 1_000_000) as u64
        } else {
            0
        };
        let mtu = item.get("Mtu").and_then(Value::as_u64).unwrap_or(0);
        let is_virtual = item
            .get("Virtual")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let u64_f = |k: &str| item.get(k).and_then(Value::as_u64).unwrap_or(0);

        info_map.insert(
            name.to_string(),
            InterfaceInfo {
                name: name.to_string(),
                is_up,
                operstate: if is_up {
                    "up".into()
                } else if status_s.is_empty() {
                    "down".into()
                } else {
                    status_s
                },
                speed_mbps,
                mtu,
                ipv4: ipv4.clone(),
                ipv6,
                mac,
                is_loopback: is_loopback_interface(name, &ipv4),
                is_virtual,
            },
        );
        io_map.insert(
            name.to_string(),
            RawNetIo {
                bytes_recv: u64_f("ReceivedBytes"),
                packets_recv: u64_f("ReceivedUnicastPackets"),
                errin: u64_f("InboundPacketErrors"),
                dropin: u64_f("InboundDiscardedPackets"),
                bytes_sent: u64_f("SentBytes"),
                packets_sent: u64_f("SentUnicastPackets"),
                errout: u64_f("OutboundPacketErrors"),
                dropout: u64_f("OutboundDiscardedPackets"),
            },
        );
    }
    (io_map, info_map)
}

pub fn parse_windows_tasklist(csv_output: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(csv_output.as_bytes());
    for rec in rdr.records().flatten() {
        if rec.len() >= 2 {
            if let Ok(pid) = rec[1].trim().parse::<u32>() {
                map.insert(pid, rec[0].trim().to_string());
            }
        }
    }
    map
}

fn split_win_endpoint(ep: &str) -> (String, Option<u16>) {
    let ep = ep.trim();
    if ep == "*:*" || ep == "*" {
        return (String::new(), None);
    }
    let (addr, port_s) = if let Some(rest) = ep.strip_prefix('[') {
        match rest.split_once("]:") {
            Some(v) => v,
            None => return (ep.to_string(), None),
        }
    } else if let Some(v) = ep.rsplit_once(':') {
        v
    } else {
        return (ep.to_string(), None);
    };
    let port = if port_s == "*" {
        None
    } else {
        port_s.parse().ok()
    };
    (addr.to_string(), port)
}

pub fn parse_windows_netstat_ano(
    output: &str,
    pid_map: Option<&HashMap<u32, String>>,
) -> (Vec<ConnectionInfo>, HashMap<String, u64>) {
    let mut conns = Vec::new();
    let mut tcp_states = HashMap::new();
    let empty = HashMap::new();
    let pmap = pid_map.unwrap_or(&empty);

    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let proto_raw = parts[0].to_ascii_uppercase();
        if proto_raw != "TCP" && proto_raw != "UDP" {
            continue;
        }
        let (laddr, lport) = split_win_endpoint(parts[1]);
        let (raddr, rport) = split_win_endpoint(parts[2]);
        let is_v6 = laddr.contains(':') || raddr.contains(':');
        let proto = if is_v6 {
            format!("{proto_raw}6")
        } else {
            proto_raw.clone()
        };
        let (status, pid_s) = if proto_raw == "TCP" {
            if parts.len() < 5 {
                continue;
            }
            let st = map_win_state(&parts[3].to_ascii_uppercase());
            *tcp_states.entry(st.clone()).or_insert(0) += 1;
            (st, parts[4])
        } else {
            ("UNCONN".into(), parts[3])
        };
        let pid = pid_s.parse::<u32>().ok();
        let proc_name = pid
            .and_then(|p| pmap.get(&p).cloned())
            .unwrap_or_else(|| "-".into());
        conns.push(ConnectionInfo::new(
            proto, status, laddr, lport, raddr, rport, pid, proc_name,
        ));
    }
    sort_connections(&mut conns);
    (conns, tcp_states)
}

#[cfg(target_os = "windows")]
mod win_native {
    use super::{
        extract_process_name_from_path, format_mac_bytes, is_loopback_interface,
        is_virtual_adapter_hint, map_mib_tcp_state, sort_connections, ConnectionInfo,
        InterfaceInfo, RawNetIo,
    };
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, HANDLE,
        INVALID_HANDLE_VALUE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2,
        GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats, SetPerTcp6ConnectionEStats,
        SetPerTcpConnectionEStats, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IF_TABLE2,
        MIB_IF_TYPE_LOOPBACK, MIB_TCP6ROW, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_ESTATS_DATA_ROD_v0, TCP_ESTATS_DATA_RW_v0, TCP_TABLE_OWNER_PID_ALL,
        UDP_TABLE_OWNER_PID, TcpConnectionEstatsData,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{
        IfOperStatusDormant, IfOperStatusDown, IfOperStatusLowerLayerDown, IfOperStatusNotPresent,
        IfOperStatusTesting, IfOperStatusUp, IF_OPER_STATUS,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, IN6_ADDR_0, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const IF_TYPE_TUNNEL: u32 = 131;
    const PID_CACHE_TTL: Duration = Duration::from_secs(5);

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub(super) struct Tcp4Key {
        local_addr: u32,
        local_port: u16,
        remote_addr: u32,
        remote_port: u16,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub(super) struct Tcp6Key {
        local_addr: [u8; 16],
        local_scope: u32,
        local_port: u16,
        remote_addr: [u8; 16],
        remote_scope: u32,
        remote_port: u16,
    }

    /// Tracks IPv4/IPv6 TCP per-connection byte counters via Win32 EStats.
    pub struct TcpEstatsTracker {
        enabled4: HashMap<Tcp4Key, bool>,
        prev4: HashMap<Tcp4Key, (u64, u64)>,
        enabled6: HashMap<Tcp6Key, bool>,
        prev6: HashMap<Tcp6Key, (u64, u64)>,
    }

    impl TcpEstatsTracker {
        pub fn new() -> Self {
            Self {
                enabled4: HashMap::new(),
                prev4: HashMap::new(),
                enabled6: HashMap::new(),
                prev6: HashMap::new(),
            }
        }

        fn make_row4(key: Tcp4Key, state: u32) -> MIB_TCPROW_LH {
            MIB_TCPROW_LH {
                Anonymous: MIB_TCPROW_LH_0 { State: state as i32 },
                dwLocalAddr: key.local_addr,
                dwLocalPort: u32::from(key.local_port.to_be()),
                dwRemoteAddr: key.remote_addr,
                dwRemotePort: u32::from(key.remote_port.to_be()),
            }
        }

        fn make_row6(key: Tcp6Key, state: u32) -> MIB_TCP6ROW {
            MIB_TCP6ROW {
                State: state as i32,
                LocalAddr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: key.local_addr,
                    },
                },
                dwLocalScopeId: key.local_scope,
                dwLocalPort: u32::from(key.local_port.to_be()),
                RemoteAddr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: key.remote_addr,
                    },
                },
                dwRemoteScopeId: key.remote_scope,
                dwRemotePort: u32::from(key.remote_port.to_be()),
            }
        }

        fn rates_from_prev(
            prev: Option<&(u64, u64)>,
            rx: u64,
            tx: u64,
            dt: f64,
        ) -> (f64, f64) {
            if let Some((prev_rx, prev_tx)) = prev {
                let drx = rx.saturating_sub(*prev_rx);
                let dtx = tx.saturating_sub(*prev_tx);
                if dt > 0.0 {
                    (drx as f64 / dt, dtx as f64 / dt)
                } else {
                    (0.0, 0.0)
                }
            } else {
                (0.0, 0.0)
            }
        }

        fn ensure_enabled4(&mut self, key: Tcp4Key, state: u32) {
            if self.enabled4.get(&key).copied().unwrap_or(false) {
                return;
            }
            let row = Self::make_row4(key, state);
            let rw = TCP_ESTATS_DATA_RW_v0 {
                EnableCollection: true,
            };
            let status = unsafe {
                SetPerTcpConnectionEStats(
                    &row,
                    TcpConnectionEstatsData,
                    (&rw as *const TCP_ESTATS_DATA_RW_v0).cast::<u8>(),
                    0,
                    std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
                    0,
                )
            };
            // ERROR_NOT_FOUND / access issues are fine — leave unmeasured.
            if status == 0 {
                self.enabled4.insert(key, true);
            }
        }

        fn ensure_enabled6(&mut self, key: Tcp6Key, state: u32) {
            if self.enabled6.get(&key).copied().unwrap_or(false) {
                return;
            }
            let row = Self::make_row6(key, state);
            let rw = TCP_ESTATS_DATA_RW_v0 {
                EnableCollection: true,
            };
            let status = unsafe {
                SetPerTcp6ConnectionEStats(
                    &row,
                    TcpConnectionEstatsData,
                    (&rw as *const TCP_ESTATS_DATA_RW_v0).cast::<u8>(),
                    0,
                    std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
                    0,
                )
            };
            if status == 0 {
                self.enabled6.insert(key, true);
            }
        }

        /// Returns (rx_bytes, tx_bytes, rx_rate, tx_rate) when IPv4 measurement is available.
        pub fn sample(
            &mut self,
            key: Tcp4Key,
            state: u32,
            dt: f64,
        ) -> Option<(u64, u64, f64, f64)> {
            self.ensure_enabled4(key, state);
            if !self.enabled4.get(&key).copied().unwrap_or(false) {
                return None;
            }
            let row = Self::make_row4(key, state);
            let mut rod = TCP_ESTATS_DATA_ROD_v0::default();
            let status = unsafe {
                GetPerTcpConnectionEStats(
                    &row,
                    TcpConnectionEstatsData,
                    std::ptr::null_mut(),
                    0,
                    0,
                    std::ptr::null_mut(),
                    0,
                    0,
                    (&mut rod as *mut TCP_ESTATS_DATA_ROD_v0).cast::<u8>(),
                    0,
                    std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32,
                )
            };
            if status != 0 {
                return None;
            }
            let rx = rod.DataBytesIn;
            let tx = rod.DataBytesOut;
            let (rx_rate, tx_rate) = Self::rates_from_prev(self.prev4.get(&key), rx, tx, dt);
            self.prev4.insert(key, (rx, tx));
            Some((rx, tx, rx_rate, tx_rate))
        }

        /// Returns (rx_bytes, tx_bytes, rx_rate, tx_rate) when IPv6 measurement is available.
        pub fn sample6(
            &mut self,
            key: Tcp6Key,
            state: u32,
            dt: f64,
        ) -> Option<(u64, u64, f64, f64)> {
            self.ensure_enabled6(key, state);
            if !self.enabled6.get(&key).copied().unwrap_or(false) {
                return None;
            }
            let row = Self::make_row6(key, state);
            let mut rod = TCP_ESTATS_DATA_ROD_v0::default();
            let status = unsafe {
                GetPerTcp6ConnectionEStats(
                    &row,
                    TcpConnectionEstatsData,
                    std::ptr::null_mut(),
                    0,
                    0,
                    std::ptr::null_mut(),
                    0,
                    0,
                    (&mut rod as *mut TCP_ESTATS_DATA_ROD_v0).cast::<u8>(),
                    0,
                    std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32,
                )
            };
            if status != 0 {
                return None;
            }
            let rx = rod.DataBytesIn;
            let tx = rod.DataBytesOut;
            let (rx_rate, tx_rate) = Self::rates_from_prev(self.prev6.get(&key), rx, tx, dt);
            self.prev6.insert(key, (rx, tx));
            Some((rx, tx, rx_rate, tx_rate))
        }

        pub fn retain_active(
            &mut self,
            active4: &std::collections::HashSet<Tcp4Key>,
            active6: &std::collections::HashSet<Tcp6Key>,
        ) {
            self.enabled4.retain(|k, _| active4.contains(k));
            self.prev4.retain(|k, _| active4.contains(k));
            self.enabled6.retain(|k, _| active6.contains(k));
            self.prev6.retain(|k, _| active6.contains(k));
        }
    }

    struct MibTableGuard(*mut MIB_IF_TABLE2);
    impl Drop for MibTableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { FreeMibTable(self.0 as *const c_void) };
            }
        }
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    struct MibIfSnapshot {
        io: RawNetIo,
        hardware_interface: bool,
        filter_interface: bool,
        rx_link_bps: u64,
        tx_link_bps: u64,
    }

    unsafe fn pwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
            if len > 4096 {
                break;
            }
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }

    unsafe fn pstr_to_string(ptr: *const u8) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
            if len > 4096 {
                break;
            }
        }
        String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned()
    }

    fn utf16_slice_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn reg_read_sz(subkey: &str, value_name: &str) -> Option<String> {
        let subkey_w = to_wide_null(subkey);
        let val_w = to_wide_null(value_name);
        let mut buf = [0u16; 256];
        let mut bytes_len = (buf.len() * std::mem::size_of::<u16>()) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                val_w.as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut bytes_len,
            )
        };
        if rc != NO_ERROR || bytes_len < 2 {
            return None;
        }
        let char_count = (bytes_len as usize / 2).min(buf.len());
        let s = utf16_slice_to_string(&buf[..char_count]);
        if s.trim().is_empty() {
            None
        } else {
            Some(s.trim().to_string())
        }
    }

    pub fn detect_windows_os_info() -> String {
        const KEY: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
        let mut product = reg_read_sz(KEY, "ProductName").unwrap_or_else(|| "Windows".into());
        let display_ver = reg_read_sz(KEY, "DisplayVersion").unwrap_or_default();
        let build_str = reg_read_sz(KEY, "CurrentBuildNumber").unwrap_or_default();
        let build_num = build_str.parse::<u32>().unwrap_or(0);
        if build_num >= 22000 && product.contains("Windows 10") {
            product = product.replace("Windows 10", "Windows 11");
        }
        let mut parts = vec![product];
        if !display_ver.is_empty() {
            parts.push(display_ver);
        }
        if build_num > 0 {
            parts.push(format!("(Build {build_num})"));
        }
        parts.join(" ")
    }

    fn map_oper_status(status: IF_OPER_STATUS) -> String {
        if status == IfOperStatusUp {
            "up".into()
        } else if status == IfOperStatusDown {
            "down".into()
        } else if status == IfOperStatusTesting {
            "testing".into()
        } else if status == IfOperStatusDormant {
            "dormant".into()
        } else if status == IfOperStatusNotPresent {
            "not_present".into()
        } else if status == IfOperStatusLowerLayerDown {
            "lower_layer_down".into()
        } else {
            "unknown".into()
        }
    }

    fn collect_if_table2() -> HashMap<u64, MibIfSnapshot> {
        let mut map = HashMap::new();
        let mut table_ptr: *mut MIB_IF_TABLE2 = ptr::null_mut();
        let rc = unsafe { GetIfTable2(&mut table_ptr) };
        if rc != NO_ERROR || table_ptr.is_null() {
            return map;
        }
        let _guard = MibTableGuard(table_ptr);
        unsafe {
            let count = (*table_ptr).NumEntries as usize;
            let rows: &[MIB_IF_ROW2] =
                std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
            for row in rows {
                let luid = row.InterfaceLuid.Value;
                let flags = row.InterfaceAndOperStatusFlags._bitfield;
                let hardware_interface = (flags & 0x01) != 0;
                let filter_interface = (flags & 0x02) != 0;
                map.insert(
                    luid,
                    MibIfSnapshot {
                        io: RawNetIo {
                            bytes_recv: row.InOctets,
                            packets_recv: row.InUcastPkts.saturating_add(row.InNUcastPkts),
                            errin: row.InErrors,
                            dropin: row.InDiscards,
                            bytes_sent: row.OutOctets,
                            packets_sent: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
                            errout: row.OutErrors,
                            dropout: row.OutDiscards,
                        },
                        hardware_interface,
                        filter_interface,
                        rx_link_bps: row.ReceiveLinkSpeed,
                        tx_link_bps: row.TransmitLinkSpeed,
                    },
                );
            }
        }
        map
    }

    pub fn collect_adapters() -> (HashMap<String, RawNetIo>, HashMap<String, InterfaceInfo>) {
        let mut io_map = HashMap::new();
        let mut info_map = HashMap::new();

        let if_stats = collect_if_table2();
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

        let mut buf_len: u32 = 32 * 1024;
        let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
        let mut ok = false;

        for _ in 0..5 {
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    ptr::null(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut buf_len,
                )
            };
            if rc == NO_ERROR {
                ok = true;
                break;
            }
            if rc == ERROR_BUFFER_OVERFLOW && buf_len > 0 {
                buf.resize(buf_len as usize + 4096, 0u8);
                buf_len = buf.len() as u32;
            } else {
                break;
            }
        }

        if !ok || buf.is_empty() {
            return (io_map, info_map);
        }

        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let adapter = unsafe { &*cur };
            let mut name = unsafe { pwstr_to_string(adapter.FriendlyName) };
            if name.trim().is_empty() {
                name = unsafe { pstr_to_string(adapter.AdapterName) };
            }
            let name = name.trim().to_string();
            let desc = unsafe { pwstr_to_string(adapter.Description) };
            let luid = unsafe { adapter.Luid.Value };
            let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };

            if !name.is_empty() {
                let mib = if_stats.get(&luid);
                let is_filter = mib.map(|m| m.filter_interface).unwrap_or(false);
                if !is_filter {
                    let unique_name = if info_map.contains_key(&name) {
                        format!("{name} #{if_index}")
                    } else {
                        name
                    };

                    // Extract preferred IPv4 & IPv6 unicast addresses
                    let mut best_v4: Option<Ipv4Addr> = None;
                    let mut fallback_v4: Option<Ipv4Addr> = None;
                    let mut best_v6: Option<Ipv6Addr> = None;
                    let mut fallback_v6: Option<Ipv6Addr> = None;

                    let mut uaddr = adapter.FirstUnicastAddress;
                    while !uaddr.is_null() {
                        let ua = unsafe { &*uaddr };
                        let sa_ptr = ua.Address.lpSockaddr as *const SOCKADDR;
                        if !sa_ptr.is_null() {
                            let family = unsafe { (*sa_ptr).sa_family };
                            if family == AF_INET {
                                let sin = unsafe { &*(sa_ptr as *const SOCKADDR_IN) };
                                let ip = Ipv4Addr::from(
                                    unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes(),
                                );
                                if !ip.is_link_local() && best_v4.is_none() {
                                    best_v4 = Some(ip);
                                } else if fallback_v4.is_none() {
                                    fallback_v4 = Some(ip);
                                }
                            } else if family == AF_INET6 {
                                let sin6 = unsafe { &*(sa_ptr as *const SOCKADDR_IN6) };
                                let ip = Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte });
                                let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
                                if !is_link_local && best_v6.is_none() {
                                    best_v6 = Some(ip);
                                } else if fallback_v6.is_none() {
                                    fallback_v6 = Some(ip);
                                }
                            }
                        }
                        uaddr = ua.Next;
                    }

                    let ipv4 = best_v4
                        .or(fallback_v4)
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| "-".into());
                    let ipv6 = best_v6
                        .or(fallback_v6)
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| "-".into());

                    let mac_len = (adapter.PhysicalAddressLength as usize).min(8);
                    let mac = format_mac_bytes(&adapter.PhysicalAddress[..mac_len]);

                    let is_up = adapter.OperStatus == IfOperStatusUp;
                    let operstate = map_oper_status(adapter.OperStatus);

                    let rx_bps = mib
                        .map(|m| m.rx_link_bps)
                        .unwrap_or(adapter.ReceiveLinkSpeed);
                    let tx_bps = mib
                        .map(|m| m.tx_link_bps)
                        .unwrap_or(adapter.TransmitLinkSpeed);
                    let clean_bps = |v: u64| if v == u64::MAX { 0 } else { v };
                    let link_bps = clean_bps(rx_bps).max(clean_bps(tx_bps));
                    let speed_mbps = link_bps / 1_000_000;

                    let mtu = if adapter.Mtu == u32::MAX {
                        0
                    } else {
                        adapter.Mtu as u64
                    };

                    let is_loopback = adapter.IfType == MIB_IF_TYPE_LOOPBACK
                        || is_loopback_interface(&unique_name, &ipv4);
                    let hw_iface = mib.map(|m| m.hardware_interface).unwrap_or(true);
                    let is_virtual = is_loopback
                        || !hw_iface
                        || adapter.IfType == IF_TYPE_TUNNEL
                        || is_virtual_adapter_hint(&unique_name, &desc);

                    let raw_io = mib.map(|m| m.io.clone()).unwrap_or_default();

                    info_map.insert(
                        unique_name.clone(),
                        InterfaceInfo {
                            name: unique_name.clone(),
                            is_up,
                            operstate,
                            speed_mbps,
                            mtu,
                            ipv4,
                            ipv6,
                            mac,
                            is_loopback,
                            is_virtual,
                        },
                    );
                    io_map.insert(unique_name, raw_io);
                }
            }

            cur = adapter.Next;
        }

        (io_map, info_map)
    }

    pub struct ProcessResolver {
        cache: HashMap<u32, (String, String, Instant)>,
        last_prune: Instant,
    }

    impl ProcessResolver {
        pub fn new() -> Self {
            Self {
                cache: HashMap::new(),
                last_prune: Instant::now(),
            }
        }

        fn query_process_image(pid: u32) -> Option<(String, String)> {
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if handle.is_null() {
                return None;
            }
            let _guard = HandleGuard(handle);
            let mut buf = [0u16; 1024];
            let mut size = buf.len() as u32;
            let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
            if ok == 0 || size == 0 {
                return None;
            }
            let full_path = String::from_utf16_lossy(&buf[..size as usize]);
            let name = extract_process_name_from_path(&full_path);
            Some((name, full_path))
        }

        /// pid → (exe_name, parent_pid)
        fn snapshot_toolhelp() -> HashMap<u32, (String, u32)> {
            let mut map = HashMap::new();
            let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
            if snap.is_null() || snap == INVALID_HANDLE_VALUE {
                return map;
            }
            let _guard = HandleGuard(snap);
            let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
            while ok != 0 {
                let exe = utf16_slice_to_string(&entry.szExeFile);
                if !exe.is_empty() {
                    map.insert(entry.th32ProcessID, (exe, entry.th32ParentProcessID));
                }
                ok = unsafe { Process32NextW(snap, &mut entry) };
            }
            map
        }

        pub fn resolve(
            &mut self,
            pid: u32,
            now: Instant,
            toolhelp_fallback: &mut Option<HashMap<u32, (String, u32)>>,
        ) -> (String, String) {
            if pid == 0 {
                return ("System Idle Process".into(), String::new());
            }
            if pid == 4 {
                return ("System".into(), String::new());
            }

            if let Some((name, path, ts)) = self.cache.get(&pid) {
                if now.duration_since(*ts) < PID_CACHE_TTL {
                    return (name.clone(), path.clone());
                }
            }

            if let Some((name, path)) = Self::query_process_image(pid) {
                self.cache.insert(pid, (name.clone(), path.clone(), now));
                return (name, path);
            }

            // Fallback to Toolhelp32 snapshot for protected/PPL system processes
            let map = toolhelp_fallback.get_or_insert_with(Self::snapshot_toolhelp);
            if let Some((name, _)) = map.get(&pid) {
                let res = (name.clone(), String::new());
                self.cache.insert(pid, (res.0.clone(), String::new(), now));
                return res;
            }

            ("-".into(), String::new())
        }

        pub fn parent_name(
            pid: u32,
            toolhelp: &HashMap<u32, (String, u32)>,
        ) -> String {
            let Some((_, ppid)) = toolhelp.get(&pid) else {
                return String::new();
            };
            toolhelp
                .get(ppid)
                .map(|(n, _)| n.clone())
                .unwrap_or_default()
        }

        pub fn maybe_prune(&mut self, now: Instant) {
            if now.duration_since(self.last_prune) >= Duration::from_secs(30) {
                self.cache
                    .retain(|_, (_, _, ts)| now.duration_since(*ts) < Duration::from_secs(30));
                self.last_prune = now;
            }
        }
    }

    fn fetch_tcp_table(af: u16) -> Option<Vec<u8>> {
        let mut size: u32 = 16 * 1024;
        let mut buf = vec![0u8; size as usize];
        for _ in 0..5 {
            let rc = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut size,
                    0,
                    af as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if rc == NO_ERROR {
                buf.truncate(size as usize);
                return Some(buf);
            }
            if rc == ERROR_INSUFFICIENT_BUFFER && size > 0 {
                buf.resize(size as usize + 4096, 0u8);
                size = buf.len() as u32;
            } else {
                return None;
            }
        }
        None
    }

    fn fetch_udp_table(af: u16) -> Option<Vec<u8>> {
        let mut size: u32 = 16 * 1024;
        let mut buf = vec![0u8; size as usize];
        for _ in 0..5 {
            let rc = unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut size,
                    0,
                    af as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if rc == NO_ERROR {
                buf.truncate(size as usize);
                return Some(buf);
            }
            if rc == ERROR_INSUFFICIENT_BUFFER && size > 0 {
                buf.resize(size as usize + 4096, 0u8);
                size = buf.len() as u32;
            } else {
                return None;
            }
        }
        None
    }

    pub fn collect_connections(
        resolver: &mut ProcessResolver,
        estats: &mut TcpEstatsTracker,
        dt: f64,
    ) -> (Vec<ConnectionInfo>, HashMap<String, u64>) {
        let now = Instant::now();
        resolver.maybe_prune(now);

        let mut conns = Vec::with_capacity(256);
        let mut tcp_states: HashMap<String, u64> = HashMap::new();
        // Eager Toolhelp snapshot: parent-chain heuristics + protected-process name fallback.
        let mut toolhelp_fallback: Option<HashMap<u32, (String, u32)>> =
            Some(ProcessResolver::snapshot_toolhelp());
        let mut active_tcp4: std::collections::HashSet<Tcp4Key> = std::collections::HashSet::new();
        let mut active_tcp6: std::collections::HashSet<Tcp6Key> = std::collections::HashSet::new();

        // 1. TCP IPv4 (+ optional per-connection EStats byte counters)
        if let Some(buf) = fetch_tcp_table(AF_INET) {
            if buf.len() >= std::mem::size_of::<u32>() {
                let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                let count = unsafe { (*table).dwNumEntries as usize };
                let row_offset =
                    unsafe { ((*table).table.as_ptr() as usize) - (buf.as_ptr() as usize) };
                let needed = row_offset.saturating_add(
                    count.saturating_mul(std::mem::size_of::<MIB_TCPROW_OWNER_PID>()),
                );
                if needed <= buf.len() && count > 0 {
                    let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
                    for row in rows {
                        let status = map_mib_tcp_state(row.dwState).to_string();
                        *tcp_states.entry(status.clone()).or_insert(0) += 1;
                        let laddr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string();
                        let lport = Some(u16::from_be(row.dwLocalPort as u16));
                        let (raddr, rport) = if status == "LISTEN" {
                            ("0.0.0.0".to_string(), Some(0))
                        } else {
                            (
                                Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string(),
                                Some(u16::from_be(row.dwRemotePort as u16)),
                            )
                        };
                        let pid = row.dwOwningPid;
                        let (proc_name, app_path) =
                            resolver.resolve(pid, now, &mut toolhelp_fallback);
                        let parent = toolhelp_fallback
                            .as_ref()
                            .map(|m| ProcessResolver::parent_name(pid, m))
                            .unwrap_or_default();
                        let mut info = ConnectionInfo::new(
                            "TCP",
                            status.clone(),
                            laddr,
                            lport,
                            raddr,
                            rport,
                            Some(pid),
                            proc_name,
                        )
                        .with_app_path(app_path)
                        .with_parent(parent);

                        // EStats is meaningful for non-LISTEN IPv4 TCP sockets.
                        if status != "LISTEN" {
                            if let (Some(lp), Some(rp)) = (lport, rport) {
                                let key = Tcp4Key {
                                    local_addr: row.dwLocalAddr,
                                    local_port: lp,
                                    remote_addr: row.dwRemoteAddr,
                                    remote_port: rp,
                                };
                                active_tcp4.insert(key);
                                if let Some((rx, tx, rx_rate, tx_rate)) =
                                    estats.sample(key, row.dwState, dt)
                                {
                                    info = info.with_traffic(rx, tx, rx_rate, tx_rate);
                                }
                            }
                        }
                        conns.push(info);
                    }
                }
            }
        }
        // 2. TCP IPv6 (+ optional per-connection EStats byte counters)
        if let Some(buf) = fetch_tcp_table(AF_INET6) {
            if buf.len() >= std::mem::size_of::<u32>() {
                let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
                let count = unsafe { (*table).dwNumEntries as usize };
                let row_offset =
                    unsafe { ((*table).table.as_ptr() as usize) - (buf.as_ptr() as usize) };
                let needed = row_offset.saturating_add(
                    count.saturating_mul(std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>()),
                );
                if needed <= buf.len() && count > 0 {
                    let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
                    for row in rows {
                        let status = map_mib_tcp_state(row.dwState).to_string();
                        *tcp_states.entry(status.clone()).or_insert(0) += 1;
                        let laddr = Ipv6Addr::from(row.ucLocalAddr).to_string();
                        let lport = Some(u16::from_be(row.dwLocalPort as u16));
                        let (raddr, rport) = if status == "LISTEN" {
                            ("::".to_string(), Some(0))
                        } else {
                            (
                                Ipv6Addr::from(row.ucRemoteAddr).to_string(),
                                Some(u16::from_be(row.dwRemotePort as u16)),
                            )
                        };
                        let pid = row.dwOwningPid;
                        let (proc_name, app_path) =
                            resolver.resolve(pid, now, &mut toolhelp_fallback);
                        let parent = toolhelp_fallback
                            .as_ref()
                            .map(|m| ProcessResolver::parent_name(pid, m))
                            .unwrap_or_default();
                        let mut info = ConnectionInfo::new(
                            "TCP6",
                            status.clone(),
                            laddr,
                            lport,
                            raddr,
                            rport,
                            Some(pid),
                            proc_name,
                        )
                        .with_app_path(app_path)
                        .with_parent(parent);

                        // EStats is meaningful for non-LISTEN IPv6 TCP sockets.
                        if status != "LISTEN" {
                            if let (Some(lp), Some(rp)) = (lport, rport) {
                                let key = Tcp6Key {
                                    local_addr: row.ucLocalAddr,
                                    local_scope: row.dwLocalScopeId,
                                    local_port: lp,
                                    remote_addr: row.ucRemoteAddr,
                                    remote_scope: row.dwRemoteScopeId,
                                    remote_port: rp,
                                };
                                active_tcp6.insert(key);
                                if let Some((rx, tx, rx_rate, tx_rate)) =
                                    estats.sample6(key, row.dwState, dt)
                                {
                                    info = info.with_traffic(rx, tx, rx_rate, tx_rate);
                                }
                            }
                        }
                        conns.push(info);
                    }
                }
            }
        }

        estats.retain_active(&active_tcp4, &active_tcp6);

        // 3. UDP IPv4
        if let Some(buf) = fetch_udp_table(AF_INET) {
            if buf.len() >= std::mem::size_of::<u32>() {
                let table = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
                let count = unsafe { (*table).dwNumEntries as usize };
                let row_offset =
                    unsafe { ((*table).table.as_ptr() as usize) - (buf.as_ptr() as usize) };
                let needed = row_offset.saturating_add(
                    count.saturating_mul(std::mem::size_of::<MIB_UDPROW_OWNER_PID>()),
                );
                if needed <= buf.len() && count > 0 {
                    let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
                    for row in rows {
                        let laddr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string();
                        let lport = Some(u16::from_be(row.dwLocalPort as u16));
                        let pid = row.dwOwningPid;
                        let (proc_name, app_path) =
                            resolver.resolve(pid, now, &mut toolhelp_fallback);
                        let parent = toolhelp_fallback
                            .as_ref()
                            .map(|m| ProcessResolver::parent_name(pid, m))
                            .unwrap_or_default();
                        conns.push(
                            ConnectionInfo::new(
                                "UDP",
                                "UNCONN",
                                laddr,
                                lport,
                                String::new(),
                                None,
                                Some(pid),
                                proc_name,
                            )
                            .with_app_path(app_path)
                            .with_parent(parent),
                        );
                    }
                }
            }
        }

        // 4. UDP IPv6
        if let Some(buf) = fetch_udp_table(AF_INET6) {
            if buf.len() >= std::mem::size_of::<u32>() {
                let table = buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
                let count = unsafe { (*table).dwNumEntries as usize };
                let row_offset =
                    unsafe { ((*table).table.as_ptr() as usize) - (buf.as_ptr() as usize) };
                let needed = row_offset.saturating_add(
                    count.saturating_mul(std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>()),
                );
                if needed <= buf.len() && count > 0 {
                    let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
                    for row in rows {
                        let laddr = Ipv6Addr::from(row.ucLocalAddr).to_string();
                        let lport = Some(u16::from_be(row.dwLocalPort as u16));
                        let pid = row.dwOwningPid;
                        let (proc_name, app_path) =
                            resolver.resolve(pid, now, &mut toolhelp_fallback);
                        let parent = toolhelp_fallback
                            .as_ref()
                            .map(|m| ProcessResolver::parent_name(pid, m))
                            .unwrap_or_default();
                        conns.push(
                            ConnectionInfo::new(
                                "UDP6",
                                "UNCONN",
                                laddr,
                                lport,
                                String::new(),
                                None,
                                Some(pid),
                                proc_name,
                            )
                            .with_app_path(app_path)
                            .with_parent(parent),
                        );
                    }
                }
            }
        }

        sort_connections(&mut conns);
        (conns, tcp_states)
    }
}

pub struct WindowsCollector {
    hostname: String,
    os_info: String,
    start: Instant,
    last: Option<Instant>,
    prev_counters: HashMap<String, RawNetIo>,
    session_rx: HashMap<String, u64>,
    session_tx: HashMap<String, u64>,
    peak_rx: HashMap<String, f64>,
    peak_tx: HashMap<String, f64>,
    agg_session_rx: u64,
    agg_session_tx: u64,
    agg_peak_rx: f64,
    agg_peak_tx: f64,
    meta_cache: HashMap<String, InterfaceInfo>,
    #[cfg(target_os = "windows")]
    proc_resolver: win_native::ProcessResolver,
    #[cfg(target_os = "windows")]
    tcp_estats: win_native::TcpEstatsTracker,
}

impl WindowsCollector {
    pub fn new() -> Self {
        let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".into());
        #[cfg(target_os = "windows")]
        let os_info = win_native::detect_windows_os_info();
        #[cfg(not(target_os = "windows"))]
        let os_info = "Windows".to_string();

        Self {
            hostname,
            os_info,
            start: Instant::now(),
            last: None,
            prev_counters: HashMap::new(),
            session_rx: HashMap::new(),
            session_tx: HashMap::new(),
            peak_rx: HashMap::new(),
            peak_tx: HashMap::new(),
            agg_session_rx: 0,
            agg_session_tx: 0,
            agg_peak_rx: 0.0,
            agg_peak_tx: 0.0,
            meta_cache: HashMap::new(),
            #[cfg(target_os = "windows")]
            proc_resolver: win_native::ProcessResolver::new(),
            #[cfg(target_os = "windows")]
            tcp_estats: win_native::TcpEstatsTracker::new(),
        }
    }

    pub fn sample(&mut self, include_connections: bool) -> NetworkSnapshot {
        let now = Instant::now();
        let now_wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);

        #[cfg(target_os = "windows")]
        let (counters, info_map) = win_native::collect_adapters();
        #[cfg(not(target_os = "windows"))]
        let (counters, info_map): (HashMap<String, RawNetIo>, HashMap<String, InterfaceInfo>) =
            (HashMap::new(), HashMap::new());

        if !info_map.is_empty() {
            self.meta_cache = info_map;
        }

        let dt = self
            .last
            .map(|t| now.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);
        let has_prev = self.last.is_some() && dt > 0.001;

        let mut interfaces = HashMap::new();
        let (mut agg_rx_rate, mut agg_tx_rate) = (0.0, 0.0);
        let (mut agg_rx_pps, mut agg_tx_pps) = (0.0, 0.0);
        let (mut agg_rx_total, mut agg_tx_total) = (0u64, 0u64);
        let (mut agg_rx_delta, mut agg_tx_delta) = (0u64, 0u64);
        let (mut agg_errin, mut agg_errout, mut agg_dropin, mut agg_dropout) =
            (0u64, 0u64, 0u64, 0u64);
        let mut active_non_lo = 0usize;

        for (name, cur) in &counters {
            let info = self.meta_cache.get(name).cloned().unwrap_or_else(|| {
                let mut i = InterfaceInfo::new(name.clone());
                i.is_loopback = is_loopback_interface(name, "-");
                i
            });
            let (rx_delta, tx_delta, rx_rate, tx_rate, rx_pps, tx_pps) = if has_prev {
                if let Some(prev) = self.prev_counters.get(name) {
                    let rxd = cur.bytes_recv.saturating_sub(prev.bytes_recv);
                    let txd = cur.bytes_sent.saturating_sub(prev.bytes_sent);
                    let rxp = cur.packets_recv.saturating_sub(prev.packets_recv);
                    let txp = cur.packets_sent.saturating_sub(prev.packets_sent);
                    (
                        rxd,
                        txd,
                        rxd as f64 / dt,
                        txd as f64 / dt,
                        rxp as f64 / dt,
                        txp as f64 / dt,
                    )
                } else {
                    (0, 0, 0.0, 0.0, 0.0, 0.0)
                }
            } else {
                (0, 0, 0.0, 0.0, 0.0, 0.0)
            };

            let srx = self.session_rx.entry(name.clone()).or_insert(0);
            *srx += rx_delta;
            let stx = self.session_tx.entry(name.clone()).or_insert(0);
            *stx += tx_delta;
            let prx = self.peak_rx.entry(name.clone()).or_insert(0.0);
            if rx_rate > *prx {
                *prx = rx_rate;
            }
            let ptx = self.peak_tx.entry(name.clone()).or_insert(0.0);
            if tx_rate > *ptx {
                *ptx = tx_rate;
            }

            if !info.is_loopback {
                if info.is_up {
                    active_non_lo += 1;
                }
                agg_rx_rate += rx_rate;
                agg_tx_rate += tx_rate;
                agg_rx_pps += rx_pps;
                agg_tx_pps += tx_pps;
                agg_rx_total += cur.bytes_recv;
                agg_tx_total += cur.bytes_sent;
                agg_rx_delta += rx_delta;
                agg_tx_delta += tx_delta;
                agg_errin += cur.errin;
                agg_errout += cur.errout;
                agg_dropin += cur.dropin;
                agg_dropout += cur.dropout;
            }

            interfaces.insert(
                name.clone(),
                InterfaceMetrics {
                    info,
                    rx_rate,
                    tx_rate,
                    rx_pps,
                    tx_pps,
                    rx_bytes_total: cur.bytes_recv,
                    tx_bytes_total: cur.bytes_sent,
                    rx_bytes_session: *srx,
                    tx_bytes_session: *stx,
                    rx_bytes_delta: rx_delta,
                    tx_bytes_delta: tx_delta,
                    peak_rx_rate: *prx,
                    peak_tx_rate: *ptx,
                    errin: cur.errin,
                    errout: cur.errout,
                    dropin: cur.dropin,
                    dropout: cur.dropout,
                },
            );
        }

        self.agg_session_rx += agg_rx_delta;
        self.agg_session_tx += agg_tx_delta;
        if agg_rx_rate > self.agg_peak_rx {
            self.agg_peak_rx = agg_rx_rate;
        }
        if agg_tx_rate > self.agg_peak_tx {
            self.agg_peak_tx = agg_tx_rate;
        }
        self.prev_counters = counters;
        self.last = Some(now);

        let mut agg_info = InterfaceInfo::new(ALL_INTERFACES);
        agg_info.is_up = active_non_lo > 0;
        agg_info.operstate = if active_non_lo > 0 { "up" } else { "down" }.into();
        agg_info.ipv4 = format!("{active_non_lo} active NIC(s)");

        let aggregate = InterfaceMetrics {
            info: agg_info,
            rx_rate: agg_rx_rate,
            tx_rate: agg_tx_rate,
            rx_pps: agg_rx_pps,
            tx_pps: agg_tx_pps,
            rx_bytes_total: agg_rx_total,
            tx_bytes_total: agg_tx_total,
            rx_bytes_session: self.agg_session_rx,
            tx_bytes_session: self.agg_session_tx,
            rx_bytes_delta: agg_rx_delta,
            tx_bytes_delta: agg_tx_delta,
            peak_rx_rate: self.agg_peak_rx,
            peak_tx_rate: self.agg_peak_tx,
            errin: agg_errin,
            errout: agg_errout,
            dropin: agg_dropin,
            dropout: agg_dropout,
        };

        let (connections, tcp_states, direction_stats, app_traffic) = if include_connections {
            #[cfg(target_os = "windows")]
            let (mut conns, states) =
                win_native::collect_connections(&mut self.proc_resolver, &mut self.tcp_estats, dt);
            #[cfg(not(target_os = "windows"))]
            let (mut conns, states): (Vec<ConnectionInfo>, HashMap<String, u64>) =
                (Vec::new(), HashMap::new());

            sort_connections(&mut conns);
            let apps = summarize_app_traffic(&conns);

            let mut stats = DirectionStats::default();
            for c in &conns {
                match c.direction.as_str() {
                    "LISTEN" => stats.listen_count += 1,
                    "LOCAL" => {
                        if c.status == "ESTABLISHED" {
                            stats.local_count += 1;
                        }
                    }
                    "IN" => {
                        if c.status == "ESTABLISHED" {
                            stats.in_count += 1;
                        }
                    }
                    "OUT" => {
                        if c.status == "ESTABLISHED" {
                            stats.out_count += 1;
                        }
                    }
                    _ => {}
                }
            }
            (conns, states, stats, apps)
        } else {
            (
                Vec::new(),
                HashMap::new(),
                DirectionStats::default(),
                Vec::new(),
            )
        };

        NetworkSnapshot {
            wall_time: now_wall,
            elapsed_sec: dt,
            uptime_sec: now.duration_since(self.start).as_secs_f64(),
            hostname: self.hostname.clone(),
            os_info: self.os_info.clone(),
            interfaces,
            aggregate,
            tcp_states,
            connections,
            app_traffic,
            direction_stats,
            access_limited: false,
        }
    }
}

fn summarize_app_traffic(conns: &[ConnectionInfo]) -> Vec<AppTrafficSummary> {
    #[derive(Default)]
    struct Acc {
        process_name: String,
        app_path: String,
        conn_count: usize,
        measured_conn_count: usize,
        rx_bytes: u64,
        tx_bytes: u64,
        rx_rate: f64,
        tx_rate: f64,
    }
    let mut map: HashMap<String, Acc> = HashMap::new();
    for c in conns {
        if c.process_name.is_empty() || c.process_name == "-" || c.process_name == "?" {
            continue;
        }
        if c.status == "LISTEN" || c.direction == "LISTEN" {
            continue;
        }
        let key = if c.app_path.is_empty() {
            format!("name:{}", c.process_name.to_ascii_lowercase())
        } else {
            format!("path:{}", c.app_path.to_ascii_lowercase())
        };
        let acc = map.entry(key).or_insert_with(|| Acc {
            process_name: c.process_name.clone(),
            app_path: c.app_path.clone(),
            ..Acc::default()
        });
        acc.conn_count += 1;
        if c.traffic_measured {
            acc.measured_conn_count += 1;
            acc.rx_bytes = acc.rx_bytes.saturating_add(c.rx_bytes);
            acc.tx_bytes = acc.tx_bytes.saturating_add(c.tx_bytes);
            acc.rx_rate += c.rx_rate;
            acc.tx_rate += c.tx_rate;
        }
    }
    let mut out: Vec<AppTrafficSummary> = map
        .into_values()
        .map(|a| AppTrafficSummary {
            process_name: a.process_name,
            app_path: a.app_path,
            conn_count: a.conn_count,
            measured_conn_count: a.measured_conn_count,
            rx_bytes: a.rx_bytes,
            tx_bytes: a.tx_bytes,
            rx_rate: a.rx_rate,
            tx_rate: a.tx_rate,
        })
        .collect();
    out.sort_by(|a, b| {
        (b.rx_rate + b.tx_rate)
            .partial_cmp(&(a.rx_rate + a.tx_rate))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| (b.rx_bytes + b.tx_bytes).cmp(&(a.rx_bytes + a.tx_bytes)))
            .then_with(|| b.conn_count.cmp(&a.conn_count))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_tasklist_and_netstat() {
        let csv_out = "\"chrome.exe\",\"8840\",\"Console\",\"1\",\"250,000 K\"\n";
        let pmap = parse_windows_tasklist(csv_out);
        assert_eq!(pmap.get(&8840).map(String::as_str), Some("chrome.exe"));

        let ano = "  TCP    192.168.0.88:55123     192.168.0.171:8765     ESTABLISHED     8840\n";
        let (conns, states) = parse_windows_netstat_ano(ano, Some(&pmap));
        assert_eq!(states.get("ESTABLISHED"), Some(&1));
        assert_eq!(conns[0].process_name, "chrome.exe");
    }

    #[test]
    fn formats_mac_and_extracts_process_name() {
        assert_eq!(
            format_mac_bytes(&[0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03]),
            "aa:bb:cc:01:02:03"
        );
        assert_eq!(format_mac_bytes(&[0, 0, 0, 0, 0, 0]), "-");
        assert_eq!(
            extract_process_name_from_path(r"C:\Program Files\Google\Chrome\chrome.exe"),
            "chrome.exe"
        );
        assert_eq!(map_mib_tcp_state(2), "LISTEN");
        assert_eq!(map_mib_tcp_state(5), "ESTABLISHED");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn live_native_windows_collector_samples_fast_with_app_paths() {
        let mut collector = WindowsCollector::new();
        assert!(
            collector.os_info.contains("Windows"),
            "unexpected os_info: {}",
            collector.os_info
        );

        let t0 = Instant::now();
        let snap1 = collector.sample(true);
        let first_ms = t0.elapsed().as_millis();

        let t1 = Instant::now();
        let snap2 = collector.sample(true);
        let second_ms = t1.elapsed().as_millis();

        assert!(
            !snap1.interfaces.is_empty(),
            "expected at least one Windows network adapter"
        );
        assert!(
            !snap2.connections.is_empty(),
            "expected active TCP/UDP sockets on Windows"
        );

        let resolved_paths = snap2
            .connections
            .iter()
            .filter(|c| !c.app_path.is_empty())
            .count();
        println!(
            "[native-collector] os_info='{}' primary_ip='{}' interfaces={} connections={} resolved_app_paths={} first={}ms second={}ms",
            snap2.os_info,
            snap2.primary_ip(),
            snap2.interfaces.len(),
            snap2.connections.len(),
            resolved_paths,
            first_ms,
            second_ms
        );
        assert!(
            resolved_paths > 0,
            "expected at least one connection with resolved full app_path"
        );

        // Second sample should be cached and blazingly fast (< 500ms even under load)
        assert!(
            second_ms < 500,
            "native collector too slow: first={}ms second={}ms",
            first_ms,
            second_ms
        );
    }
}
