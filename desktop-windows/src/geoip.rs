//! 100% Local Offline GeoIP resolver using MaxMind / DB-IP `.mmdb` databases (zero outbound traffic).
//!
//! Automatically discovers City/Country and ASN `.mmdb` files from:
//! 1. `NETTRAFIQ_GEOIP_DB` / `NETTRAFIQ_GEOIP_ASN_DB` environment variables
//! 2. `%LOCALAPPDATA%\NetTrafiq\geoip\`
//! 3. `<exe_dir>\geoip\` and `<exe_dir>\`
//! 4. `assets\geoip\` (development convenience)

use crate::storage::app_data_dir;
use chrono::{DateTime, Datelike, Local};
use maxminddb::{geoip2, Mmap, Reader};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoLocation {
    pub ip: String,
    pub scope: String,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub isp: String,
    pub resolved: bool,
    pub label: String,
}

impl GeoLocation {
    pub fn with_label(mut self) -> Self {
        self.label = match self.scope.as_str() {
            "loopback" => "本機內部 (Loopback)".into(),
            "tailscale" => "Tailscale / VPN".into(),
            "lan" => "區域網路 (LAN)".into(),
            "unspecified" => "監聽位址".into(),
            _ if !self.resolved => "未安裝離線資料庫".into(),
            _ => {
                let mut parts: Vec<&str> = Vec::new();
                for p in [self.country.as_str(), self.region.as_str(), self.city.as_str()] {
                    if !p.is_empty() && p != "-" {
                        if parts
                            .last()
                            .map(|last| !last.eq_ignore_ascii_case(p))
                            .unwrap_or(true)
                        {
                            parts.push(p);
                        }
                    }
                }
                if parts.is_empty() {
                    "未知地區".into()
                } else {
                    parts.join(" · ")
                }
            }
        };
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoDbStatus {
    pub offline_only: bool,
    pub city_loaded: bool,
    pub city_db_type: Option<String>,
    pub city_db_path: Option<String>,
    pub city_build_epoch: Option<u64>,
    pub city_version_ym: Option<String>,
    pub city_build_date: Option<String>,
    pub asn_loaded: bool,
    pub asn_db_type: Option<String>,
    pub asn_db_path: Option<String>,
    pub asn_build_date: Option<String>,
    pub update_recommended: bool,
    pub geoip_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedOrigin {
    country: String,
    country_code: String,
    city: String,
    lat: f64,
    lon: f64,
}

pub fn normalize_ip(raw: &str) -> String {
    let mut s = raw
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .split('%')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if let Some(rest) = s.strip_prefix("::ffff:") {
        s = rest.to_string();
    }
    if s == "*" {
        return String::new();
    }
    s
}

pub fn classify_ip_scope(ip_str: &str) -> &'static str {
    let cleaned = normalize_ip(ip_str);
    if cleaned.is_empty() {
        return "unspecified";
    }
    let Ok(ip) = cleaned.parse::<IpAddr>() else {
        return "unspecified";
    };
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                "unspecified"
            } else if v4.is_loopback() {
                "loopback"
            } else if is_tailscale_v4(v4) {
                "tailscale"
            } else if v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
            {
                "lan"
            } else {
                "public"
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                "unspecified"
            } else if v6.is_loopback() {
                "loopback"
            } else {
                let segs = v6.segments();
                if (segs[0] & 0xfe00) == 0xfc00
                    || (segs[0] & 0xffc0) == 0xfe80
                    || v6.is_multicast()
                {
                    "lan"
                } else {
                    "public"
                }
            }
        }
    }
}

fn is_tailscale_v4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    oct[0] == 100 && (oct[1] & 0xc0) == 64
}

pub fn geoip_dir() -> PathBuf {
    app_data_dir().join("geoip")
}

fn origin_config_path() -> PathBuf {
    app_data_dir().join("origin.json")
}

struct LoadedDb {
    reader: Reader<Mmap>,
    db_type: String,
    build_epoch: u64,
    path: PathBuf,
}

struct ResolverInner {
    city_db: Option<LoadedDb>,
    asn_db: Option<LoadedDb>,
    mem: HashMap<String, GeoLocation>,
}

pub struct GeoIpResolver {
    inner: Mutex<ResolverInner>,
    origin: Mutex<GeoLocation>,
}

impl GeoIpResolver {
    pub fn start(_legacy_db_path: Option<PathBuf>) -> Arc<Self> {
        let _ = std::fs::create_dir_all(geoip_dir());
        let (city_db, asn_db) = discover_and_open_databases();
        let origin = load_local_origin();

        Arc::new(Self {
            inner: Mutex::new(ResolverInner {
                city_db,
                asn_db,
                mem: HashMap::new(),
            }),
            origin: Mutex::new(origin),
        })
    }

    /// Release currently open memory-mapped `.mmdb` handles so files can be replaced on Windows.
    pub fn unload(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.city_db = None;
        inner.asn_db = None;
        inner.mem.clear();
    }

    /// Re-scan local directories and reload `.mmdb` files without restarting.
    pub fn reload(&self) -> GeoDbStatus {
        let _ = std::fs::create_dir_all(geoip_dir());
        self.unload();
        let (city_db, asn_db) = discover_and_open_databases();
        {
            let mut inner = self.inner.lock().unwrap();
            inner.city_db = city_db;
            inner.asn_db = asn_db;
        }
        self.status()
    }

    pub fn status(&self) -> GeoDbStatus {
        let inner = self.inner.lock().unwrap();
        let city_build_epoch = inner.city_db.as_ref().map(|d| d.build_epoch);
        let city_version_ym = city_build_epoch.and_then(format_epoch_ym);
        let city_build_date = city_build_epoch.and_then(format_epoch_date);
        let asn_build_date = inner
            .asn_db
            .as_ref()
            .and_then(|d| format_epoch_date(d.build_epoch));
        let update_recommended = is_monthly_update_recommended(city_version_ym.as_deref());

        GeoDbStatus {
            offline_only: true,
            city_loaded: inner.city_db.is_some(),
            city_db_type: inner.city_db.as_ref().map(|d| d.db_type.clone()),
            city_db_path: inner
                .city_db
                .as_ref()
                .map(|d| d.path.to_string_lossy().into_owned()),
            city_build_epoch,
            city_version_ym,
            city_build_date,
            asn_loaded: inner.asn_db.is_some(),
            asn_db_type: inner.asn_db.as_ref().map(|d| d.db_type.clone()),
            asn_db_path: inner
                .asn_db
                .as_ref()
                .map(|d| d.path.to_string_lossy().into_owned()),
            asn_build_date,
            update_recommended,
            geoip_dir: geoip_dir().to_string_lossy().into_owned(),
        }
    }

    pub fn get_origin(&self) -> GeoLocation {
        self.origin.lock().unwrap().clone()
    }

    pub fn set_origin(&self, country: &str, country_code: &str, city: &str, lat: f64, lon: f64) {
        let lat = lat.clamp(-85.0, 85.0);
        let lon = lon.clamp(-180.0, 180.0);
        let loc = GeoLocation {
            ip: "local".into(),
            scope: "public".into(),
            country: country.trim().into(),
            country_code: country_code.trim().to_ascii_uppercase(),
            region: String::new(),
            city: city.trim().into(),
            lat: Some(lat),
            lon: Some(lon),
            isp: "Local Host".into(),
            resolved: true,
            label: String::new(),
        }
        .with_label();
        *self.origin.lock().unwrap() = loc;

        let saved = SavedOrigin {
            country: country.trim().into(),
            country_code: country_code.trim().to_ascii_uppercase(),
            city: city.trim().into(),
            lat,
            lon,
        };
        let path = origin_config_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json_str) = serde_json::to_string_pretty(&saved) {
            let _ = std::fs::write(path, json_str);
        }
    }

    /// Synchronous, zero-latency, zero-outbound lookup for all IPs.
    pub fn lookup_many(&self, ips: &[String]) -> (HashMap<String, GeoLocation>, usize) {
        let mut out = HashMap::new();
        let mut inner = self.inner.lock().unwrap();

        for raw in ips {
            let ip_str = normalize_ip(raw);
            if ip_str.is_empty() || out.contains_key(&ip_str) {
                continue;
            }
            let scope = classify_ip_scope(&ip_str);
            if scope != "public" {
                out.insert(
                    ip_str.clone(),
                    GeoLocation {
                        ip: ip_str.clone(),
                        scope: scope.into(),
                        country: "-".into(),
                        country_code: String::new(),
                        region: String::new(),
                        city: String::new(),
                        lat: None,
                        lon: None,
                        isp: String::new(),
                        resolved: true,
                        label: String::new(),
                    }
                    .with_label(),
                );
                continue;
            }

            if let Some(hit) = inner.mem.get(&ip_str).cloned() {
                out.insert(ip_str, hit);
                continue;
            }

            let resolved = resolve_offline(&ip_str, inner.city_db.as_ref(), inner.asn_db.as_ref());
            if inner.city_db.is_some() || inner.asn_db.is_some() {
                // Keep memory cache bounded
                if inner.mem.len() >= 16_384 {
                    inner.mem.clear();
                }
                inner.mem.insert(ip_str.clone(), resolved.clone());
            }
            out.insert(ip_str, resolved);
        }

        // Offline lookup is always instantaneous (0 pending)
        (out, 0)
    }
}

fn pick_name(names: &geoip2::Names<'_>) -> String {
    names
        .english
        .or(names.simplified_chinese)
        .unwrap_or("")
        .to_string()
}

fn resolve_offline(
    ip_str: &str,
    city_db: Option<&LoadedDb>,
    asn_db: Option<&LoadedDb>,
) -> GeoLocation {
    let Ok(addr) = ip_str.parse::<IpAddr>() else {
        return GeoLocation {
            ip: ip_str.into(),
            scope: "unspecified".into(),
            country: "-".into(),
            country_code: String::new(),
            region: String::new(),
            city: String::new(),
            lat: None,
            lon: None,
            isp: String::new(),
            resolved: false,
            label: String::new(),
        }
        .with_label();
    };

    let mut country = String::new();
    let mut country_code = String::new();
    let mut region = String::new();
    let mut city = String::new();
    let mut lat: Option<f64> = None;
    let mut lon: Option<f64> = None;
    let mut isp = String::new();
    let mut any_hit = false;

    if let Some(db) = city_db {
        if let Ok(lookup) = db.reader.lookup(addr) {
            if let Ok(Some(rec)) = lookup.decode::<geoip2::City<'_>>() {
                let c = if !rec.country.is_empty() {
                    &rec.country
                } else {
                    &rec.registered_country
                };
                if let Some(iso) = c.iso_code {
                    country_code = iso.to_string();
                }
                country = pick_name(&c.names);
                if let Some(sub) = rec.subdivisions.first() {
                    region = pick_name(&sub.names);
                }
                city = pick_name(&rec.city.names);
                lat = rec.location.latitude;
                lon = rec.location.longitude;
                if !country.is_empty() || !country_code.is_empty() || lat.is_some() {
                    any_hit = true;
                }
            }
        }
    }

    if let Some(db) = asn_db {
        if let Ok(lookup) = db.reader.lookup(addr) {
            if let Ok(Some(rec)) = lookup.decode::<geoip2::Asn<'_>>() {
                if let Some(org) = rec.autonomous_system_organization {
                    isp = match rec.autonomous_system_number {
                        Some(num) => format!("AS{num} {org}"),
                        None => org.to_string(),
                    };
                }
            }
        }
    }

    GeoLocation {
        ip: ip_str.into(),
        scope: "public".into(),
        country: if country.is_empty() { "-".into() } else { country },
        country_code,
        region,
        city,
        lat,
        lon,
        isp,
        resolved: any_hit,
        label: String::new(),
    }
    .with_label()
}

fn format_epoch_ym(epoch: u64) -> Option<String> {
    if epoch == 0 {
        return None;
    }
    DateTime::from_timestamp(epoch as i64, 0).map(|dt| dt.format("%Y-%m").to_string())
}

fn format_epoch_date(epoch: u64) -> Option<String> {
    if epoch == 0 {
        return None;
    }
    DateTime::from_timestamp(epoch as i64, 0).map(|dt| dt.format("%Y-%m-%d").to_string())
}

/// Purely local freshness check (zero network calls):
/// recommends an update once the system date is >= the 3rd of a newer month than the local `.mmdb`.
pub fn is_monthly_update_recommended(local_ym: Option<&str>) -> bool {
    let Some(local) = local_ym else {
        return false;
    };
    let now = Local::now();
    if now.day() < 3 {
        return false;
    }
    let current_ym = now.format("%Y-%m").to_string();
    local < current_ym.as_str()
}

fn try_open_mmdb(path: &Path) -> Option<LoadedDb> {
    if !path.is_file() {
        return None;
    }
    // SAFETY: `.mmdb` databases are static read-only files opened from trusted local directories.
    let reader = unsafe { Reader::open_mmap(path) }.ok()?;
    let meta = reader.metadata();
    let db_type = meta.database_type.clone();
    let build_epoch = meta.build_epoch;
    Some(LoadedDb {
        reader,
        db_type,
        build_epoch,
        path: path.to_path_buf(),
    })
}

fn discover_and_open_databases() -> (Option<LoadedDb>, Option<LoadedDb>) {
    let mut city_db: Option<LoadedDb> = None;
    let mut asn_db: Option<LoadedDb> = None;

    // 1. Explicit environment variable overrides
    if let Ok(p) = std::env::var("NETTRAFIQ_GEOIP_DB") {
        if let Some(db) = try_open_mmdb(Path::new(p.trim())) {
            city_db = Some(db);
        }
    }
    if let Ok(p) = std::env::var("NETTRAFIQ_GEOIP_ASN_DB") {
        if let Some(db) = try_open_mmdb(Path::new(p.trim())) {
            asn_db = Some(db);
        }
    }

    // 2. Scan candidate directories in priority order
    let mut dirs_to_scan: Vec<PathBuf> = vec![geoip_dir(), app_data_dir()];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            dirs_to_scan.push(exe_dir.join("geoip"));
            dirs_to_scan.push(exe_dir.to_path_buf());
        }
    }
    dirs_to_scan.push(PathBuf::from("assets").join("geoip"));

    for dir in dirs_to_scan {
        if city_db.is_some() && asn_db.is_some() {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut mmdb_files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("mmdb"))
                        .unwrap_or(false)
            })
            .collect();
        // Sort reverse lexicographically so newer dated filenames (e.g. 2026-12) come first
        mmdb_files.sort();
        mmdb_files.reverse();

        for path in mmdb_files {
            let Some(db) = try_open_mmdb(&path) else {
                continue;
            };
            let kind = db.db_type.to_ascii_lowercase();
            if kind.contains("asn") || kind.contains("isp") {
                if asn_db.is_none() {
                    asn_db = Some(db);
                }
            } else if kind.contains("city") {
                // Always prefer City over Country
                let replace = city_db
                    .as_ref()
                    .map(|cur| !cur.db_type.to_ascii_lowercase().contains("city"))
                    .unwrap_or(true);
                if replace {
                    city_db = Some(db);
                }
            } else if kind.contains("country") && city_db.is_none() {
                city_db = Some(db);
            }
        }
    }

    (city_db, asn_db)
}

fn load_local_origin() -> GeoLocation {
    // 1. Optional env var override: NETTRAFIQ_ORIGIN="Taipei,25.033,121.5654"
    if let Ok(raw) = std::env::var("NETTRAFIQ_ORIGIN") {
        let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
        if parts.len() >= 3 {
            if let (Ok(lat), Ok(lon)) = (parts[1].parse::<f64>(), parts[2].parse::<f64>()) {
                return GeoLocation {
                    ip: "local".into(),
                    scope: "public".into(),
                    country: parts[0].into(),
                    country_code: String::new(),
                    region: String::new(),
                    city: String::new(),
                    lat: Some(lat.clamp(-85.0, 85.0)),
                    lon: Some(lon.clamp(-180.0, 180.0)),
                    isp: "Local Host".into(),
                    resolved: true,
                    label: parts[0].into(),
                };
            }
        }
    }

    // 2. Saved local origin.json
    if let Ok(text) = std::fs::read_to_string(origin_config_path()) {
        if let Ok(saved) = serde_json::from_str::<SavedOrigin>(&text) {
            return GeoLocation {
                ip: "local".into(),
                scope: "public".into(),
                country: saved.country,
                country_code: saved.country_code,
                region: String::new(),
                city: saved.city,
                lat: Some(saved.lat.clamp(-85.0, 85.0)),
                lon: Some(saved.lon.clamp(-180.0, 180.0)),
                isp: "Local Host".into(),
                resolved: true,
                label: String::new(),
            }
            .with_label();
        }
    }

    // 3. Offline default (Taiwan · Taipei) — zero outbound request
    GeoLocation {
        ip: "local".into(),
        scope: "public".into(),
        country: "Taiwan".into(),
        country_code: "TW".into(),
        region: String::new(),
        city: "Taipei".into(),
        lat: Some(25.033),
        lon: Some(121.5654),
        isp: "Local Host".into(),
        resolved: true,
        label: "Taiwan · Taipei".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_local_and_public_ips_without_network() {
        assert_eq!(classify_ip_scope("127.0.0.1"), "loopback");
        assert_eq!(classify_ip_scope("192.168.1.5"), "lan");
        assert_eq!(classify_ip_scope("100.64.0.1"), "tailscale");
        assert_eq!(classify_ip_scope("8.8.8.8"), "public");
        assert_eq!(classify_ip_scope("208.95.112.1"), "public");
    }

    #[test]
    fn offline_resolver_is_zero_pending() {
        let resolver = GeoIpResolver::start(None);
        let status = resolver.status();
        assert!(status.offline_only);
        let (map, pending) = resolver.lookup_many(&["127.0.0.1".into(), "192.168.1.1".into()]);
        assert_eq!(pending, 0);
        assert_eq!(map["127.0.0.1"].scope, "loopback");
        assert_eq!(map["192.168.1.1"].scope, "lan");
    }
}
