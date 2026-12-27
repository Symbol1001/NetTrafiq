//! 100% local, zero-outbound Windows DNS cache & hosts-file domain resolver.
//!
//! Reads the local Windows DNS Client Cache via `dnsapi.dll` (`DnsGetCacheDataTable` +
//! `DnsQuery_W` with `DNS_QUERY_NO_WIRE_QUERY`) and `%SystemRoot%\System32\drivers\etc\hosts`.
//! Strictly never sends DNS packets over the network.

use crate::geoip::normalize_ip;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_CACHED_IPS: usize = 8192;
const REFRESH_INTERVAL: Duration = Duration::from_secs(4);
const HOSTS_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

pub struct LocalDnsCache {
    ip_to_domain: Mutex<HashMap<String, String>>,
    hosts_map: Mutex<HashMap<String, String>>,
    last_refresh: Mutex<Option<Instant>>,
    last_hosts_refresh: Mutex<Option<Instant>>,
}

impl Default for LocalDnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalDnsCache {
    pub fn new() -> Self {
        let cache = Self {
            ip_to_domain: Mutex::new(HashMap::new()),
            hosts_map: Mutex::new(HashMap::new()),
            last_refresh: Mutex::new(None),
            last_hosts_refresh: Mutex::new(None),
        };
        cache.refresh_if_due();
        cache
    }

    /// Refresh from Windows local DNS cache (at most once every `REFRESH_INTERVAL`).
    pub fn refresh_if_due(&self) {
        let do_hosts = {
            let mut last = self.last_hosts_refresh.lock().unwrap();
            let due = last
                .map(|t| t.elapsed() >= HOSTS_REFRESH_INTERVAL)
                .unwrap_or(true);
            if due {
                *last = Some(Instant::now());
            }
            due
        };
        if do_hosts {
            let parsed = parse_windows_hosts();
            if let Ok(mut guard) = self.hosts_map.lock() {
                *guard = parsed;
            }
        }

        let do_dns = {
            let mut last = self.last_refresh.lock().unwrap();
            let due = last
                .map(|t| t.elapsed() >= REFRESH_INTERVAL)
                .unwrap_or(true);
            if due {
                *last = Some(Instant::now());
            }
            due
        };
        if !do_dns {
            return;
        }

        let fresh = read_windows_dns_cache();
        if fresh.is_empty() {
            return;
        }
        if let Ok(mut map) = self.ip_to_domain.lock() {
            if map.len() + fresh.len() > MAX_CACHED_IPS {
                map.clear();
            }
            for (ip, domain) in fresh {
                map.insert(ip, domain);
            }
        }
    }

    /// Look up the best-known domain name for `remote_ip` (normalized).
    pub fn lookup(&self, remote_ip: &str) -> Option<String> {
        let ip = normalize_ip(remote_ip);
        if ip.is_empty() {
            return None;
        }
        if let Ok(map) = self.ip_to_domain.lock() {
            if let Some(d) = map.get(&ip) {
                return Some(d.clone());
            }
        }
        if let Ok(hosts) = self.hosts_map.lock() {
            if let Some(d) = hosts.get(&ip) {
                return Some(d.clone());
            }
        }
        None
    }

    /// Snapshot of all known `ip -> domain` mappings for fast lock-free UI rendering.
    pub fn snapshot(&self) -> HashMap<String, String> {
        let mut out = self
            .hosts_map
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        if let Ok(map) = self.ip_to_domain.lock() {
            for (k, v) in map.iter() {
                out.insert(k.clone(), v.clone());
            }
        }
        out
    }
}

fn is_useful_domain(name: &str) -> bool {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() || !n.contains('.') {
        return false;
    }
    if n.ends_with(".in-addr.arpa")
        || n.ends_with(".ip6.arpa")
        || n.ends_with(".local")
        || n == "localhost"
    {
        return false;
    }
    true
}

fn parse_hosts_content(content: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip_raw) = parts.next() else {
            continue;
        };
        let ip = normalize_ip(ip_raw);
        if ip.is_empty() || ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0" {
            continue;
        }
        for host in parts {
            let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if is_useful_domain(&clean) {
                out.entry(ip.clone()).or_insert(clean);
                break;
            }
        }
    }
    out
}

fn parse_windows_hosts() -> HashMap<String, String> {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let path = Path::new(&sysroot).join(r"System32\drivers\etc\hosts");
    let Ok(content) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    parse_hosts_content(&content)
}

#[cfg(windows)]
fn read_windows_dns_cache() -> Vec<(String, String)> {
    use std::ffi::c_void;
    use std::ptr;

    const DNS_TYPE_A: u16 = 0x0001;
    const DNS_TYPE_AAAA: u16 = 0x001c;
    const DNS_QUERY_NO_WIRE_QUERY: u32 = 0x0000_0010;
    const DNS_FREE_FLAT: i32 = 0;
    const DNS_FREE_RECORD_LIST: i32 = 1;

    #[repr(C)]
    struct DnsCacheEntry {
        next: *mut DnsCacheEntry,
        name: *mut u16,
        record_type: u16,
        data_length: u16,
        flags: u32,
    }

    #[repr(C)]
    struct DnsRecordHeader {
        next: *mut DnsRecordHeader,
        name: *mut u16,
        record_type: u16,
        data_length: u16,
        flags: u32,
        ttl: u32,
        reserved: u32,
    }

    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsGetCacheDataTable(entry: *mut *mut DnsCacheEntry) -> i32;
        fn DnsQuery_W(
            psz_name: *const u16,
            w_type: u16,
            options: u32,
            p_extra: *mut c_void,
            pp_query_results: *mut *mut DnsRecordHeader,
            p_reserved: *mut *mut c_void,
        ) -> i32;
        fn DnsRecordListFree(p_record_list: *mut c_void, free_type: i32);
        fn DnsFree(p_data: *mut c_void, free_type: i32);
    }

    unsafe fn wide_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 512 && *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }

    let mut out = Vec::new();
    let mut head: *mut DnsCacheEntry = ptr::null_mut();

    unsafe {
        if DnsGetCacheDataTable(&mut head) == 0 || head.is_null() {
            return out;
        }

        // Collect (wide_name_with_nul, domain_string, record_type) first and free cache entries.
        let mut queries: Vec<(Vec<u16>, String, u16)> = Vec::new();
        let mut cur = head;
        let mut guard = 0usize;
        while !cur.is_null() && guard < 4096 {
            guard += 1;
            let next = (*cur).next;
            let rtype = (*cur).record_type;
            if (rtype == DNS_TYPE_A || rtype == DNS_TYPE_AAAA) && !(*cur).name.is_null() {
                let domain = wide_to_string((*cur).name)
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if is_useful_domain(&domain) {
                    let mut wide: Vec<u16> = domain.encode_utf16().collect();
                    wide.push(0);
                    queries.push((wide, domain, rtype));
                }
            }
            if !(*cur).name.is_null() {
                DnsFree((*cur).name as *mut c_void, DNS_FREE_FLAT);
            }
            DnsFree(cur as *mut c_void, DNS_FREE_FLAT);
            cur = next;
        }

        // Resolve cached A / AAAA records strictly without wire queries.
        for (wide_name, domain, rtype) in queries {
            let mut rec_head: *mut DnsRecordHeader = ptr::null_mut();
            let status = DnsQuery_W(
                wide_name.as_ptr(),
                rtype,
                DNS_QUERY_NO_WIRE_QUERY,
                ptr::null_mut(),
                &mut rec_head,
                ptr::null_mut(),
            );
            if status == 0 && !rec_head.is_null() {
                let mut rec = rec_head;
                let mut rguard = 0usize;
                while !rec.is_null() && rguard < 64 {
                    rguard += 1;
                    let rec_type = (*rec).record_type;
                    let data_len = (*rec).data_length as usize;
                    let data_ptr = (rec as *const u8).add(std::mem::size_of::<DnsRecordHeader>());
                    if rec_type == DNS_TYPE_A && data_len >= 4 {
                        let b = std::slice::from_raw_parts(data_ptr, 4);
                        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string();
                        out.push((ip, domain.clone()));
                    } else if rec_type == DNS_TYPE_AAAA && data_len >= 16 {
                        let mut b = [0u8; 16];
                        ptr::copy_nonoverlapping(data_ptr, b.as_mut_ptr(), 16);
                        let ip = Ipv6Addr::from(b).to_string();
                        out.push((ip, domain.clone()));
                    }
                    rec = (*rec).next;
                }
                DnsRecordListFree(rec_head as *mut c_void, DNS_FREE_RECORD_LIST);
            }
        }
    }

    out
}

#[cfg(not(windows))]
fn read_windows_dns_cache() -> Vec<(String, String)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_entries_and_filters_noise() {
        let sample = r#"
# comment
127.0.0.1 localhost
93.184.216.34 example.com www.example.com
2001:db8::1 api.example.org # inline
192.168.1.50 printer.local
"#;
        let map = parse_hosts_content(sample);
        assert_eq!(map.get("93.184.216.34").map(String::as_str), Some("example.com"));
        assert_eq!(map.get("2001:db8::1").map(String::as_str), Some("api.example.org"));
        assert!(!map.contains_key("127.0.0.1"));
        assert!(!map.contains_key("192.168.1.50"));
    }

    #[test]
    fn reads_live_windows_dns_cache_without_crash() {
        let cache = LocalDnsCache::new();
        let snap = cache.snapshot();
        println!("[dns-cache] local offline cached IP->domain entries={}", snap.len());
    }
}
