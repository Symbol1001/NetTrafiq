//! SQLite PolicyEngine for NetTrafiq (windows_native_policy_v1) (allow / deny / ask rules + seen_apps).

use crate::storage::app_data_dir;
use ipnet::IpNet;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    #[serde(default)]
    pub app_path: String,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub remote_cidr: String,
    #[serde(default)]
    pub remote_domain: String,
    #[serde(default = "default_direction")]
    pub direction: String,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default)]
    pub ttl_sec: Option<i64>,
    #[serde(default)]
    pub created_at: f64,
    #[serde(default)]
    pub expires_at: Option<f64>,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_direction() -> String {
    "out".into()
}
fn default_action() -> String {
    "ask".into()
}
fn default_enabled() -> bool {
    true
}

impl PolicyRule {
    pub fn is_expired(&self) -> bool {
        self.expires_at
            .map(|exp| now_epoch() >= exp)
            .unwrap_or(false)
    }

    pub fn normalize(mut self) -> Self {
        if self.id.trim().is_empty() {
            self.id = Uuid::new_v4().simple().to_string();
        }
        self.direction = match self.direction.to_ascii_lowercase().as_str() {
            "in" => "in".into(),
            "both" => "both".into(),
            _ => "out".into(),
        };
        self.action = match self.action.to_ascii_lowercase().as_str() {
            "allow" => "allow".into(),
            "deny" => "deny".into(),
            _ => "ask".into(),
        };
        if self.created_at <= 0.0 {
            self.created_at = now_epoch();
        }
        if self.expires_at.is_none() {
            if let Some(ttl) = self.ttl_sec {
                if ttl > 0 {
                    self.expires_at = Some(self.created_at + ttl as f64);
                }
            }
        }
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyDecision {
    pub action: String,
    pub matched_rule_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicySummary {
    pub rules_total: usize,
    pub rules_active: usize,
    pub seen_apps: usize,
    pub enforce_mode: String,
    pub backend: String,
}

fn now_epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn ip_matches_cidr(remote_ip: &str, rule_cidr: &str) -> bool {
    let target = rule_cidr.trim();
    if target.is_empty() || target == "*" || target == "0.0.0.0/0" || target == "::/0" {
        return true;
    }
    let ip_clean = remote_ip
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .split('%')
        .next()
        .unwrap_or("")
        .trim();
    let Ok(addr) = ip_clean.parse::<IpAddr>() else {
        return false;
    };
    if let Ok(net) = target.parse::<IpNet>() {
        return net.contains(&addr);
    }
    if let Ok(single) = target.parse::<IpAddr>() {
        return single == addr;
    }
    false
}

fn domain_matches(remote_domain: &str, rule_domain: &str) -> bool {
    let target = rule_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.is_empty() || target == "*" {
        return true;
    }
    let dom = remote_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if dom.is_empty() {
        return false;
    }
    if let Some(suffix) = target.strip_prefix("*.") {
        dom == suffix || dom.ends_with(&format!(".{suffix}"))
    } else {
        dom == target || dom.ends_with(&format!(".{target}"))
    }
}

pub struct PolicyEngine {
    conn: Mutex<Connection>,
}

impl PolicyEngine {
    pub fn open(db_path: Option<PathBuf>) -> rusqlite::Result<Self> {
        let path = db_path.unwrap_or_else(|| app_data_dir().join("policy.db"));
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(&path)?;
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn init_schema(conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS policy_rules (
                 id TEXT PRIMARY KEY,
                 app_path TEXT NOT NULL DEFAULT '',
                 process_name TEXT NOT NULL DEFAULT '',
                 remote_cidr TEXT NOT NULL DEFAULT '',
                 remote_domain TEXT NOT NULL DEFAULT '',
                 direction TEXT NOT NULL DEFAULT 'out',
                 action TEXT NOT NULL DEFAULT 'ask',
                 ttl_sec INTEGER,
                 created_at REAL NOT NULL,
                 expires_at REAL,
                 note TEXT NOT NULL DEFAULT '',
                 enabled INTEGER NOT NULL DEFAULT 1
             );
             CREATE TABLE IF NOT EXISTS seen_apps (
                 app_key TEXT PRIMARY KEY,
                 process_name TEXT NOT NULL DEFAULT '',
                 app_path TEXT NOT NULL DEFAULT '',
                 first_seen REAL NOT NULL,
                 last_seen REAL NOT NULL,
                 seen_count INTEGER NOT NULL DEFAULT 1
             );",
        )?;
        Ok(())
    }

    pub fn upsert_rule(&self, rule: PolicyRule) -> PolicyRule {
        let r = rule.normalize();
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO policy_rules
                (id, app_path, process_name, remote_cidr, remote_domain, direction, action, ttl_sec, created_at, expires_at, note, enabled)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO UPDATE SET
                app_path=excluded.app_path,
                process_name=excluded.process_name,
                remote_cidr=excluded.remote_cidr,
                remote_domain=excluded.remote_domain,
                direction=excluded.direction,
                action=excluded.action,
                ttl_sec=excluded.ttl_sec,
                expires_at=excluded.expires_at,
                note=excluded.note,
                enabled=excluded.enabled",
            params![
                r.id,
                r.app_path,
                r.process_name,
                r.remote_cidr,
                r.remote_domain,
                r.direction,
                r.action,
                r.ttl_sec,
                r.created_at,
                r.expires_at,
                r.note,
                if r.enabled { 1 } else { 0 },
            ],
        );
        r
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remember_connection(
        &self,
        process_name: &str,
        app_path: &str,
        remote_ip: &str,
        direction: &str,
        action: &str,
        ttl_sec: Option<i64>,
        note: &str,
    ) -> PolicyRule {
        self.remember_connection_with_domain(
            process_name,
            app_path,
            remote_ip,
            "",
            direction,
            action,
            ttl_sec,
            note,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remember_connection_with_domain(
        &self,
        process_name: &str,
        app_path: &str,
        remote_ip: &str,
        remote_domain: &str,
        direction: &str,
        action: &str,
        ttl_sec: Option<i64>,
        note: &str,
    ) -> PolicyRule {
        let dir = match direction.to_ascii_lowercase().as_str() {
            "in" => "in",
            "both" => "both",
            _ => "out",
        };
        let remote_cidr = if remote_ip.contains('/') {
            remote_ip.trim().to_string()
        } else if let Ok(ip) = remote_ip.trim().parse::<IpAddr>() {
            match ip {
                IpAddr::V4(_) => format!("{ip}/32"),
                IpAddr::V6(_) => format!("{ip}/128"),
            }
        } else {
            remote_ip.trim().to_string()
        };
        let clean_domain = remote_domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();

        // Update matching existing rule if same app + remote + direction
        let existing_id = self.list_rules().into_iter().find(|r| {
            r.process_name.eq_ignore_ascii_case(process_name.trim())
                && r.app_path.eq_ignore_ascii_case(app_path.trim())
                && r.remote_cidr == remote_cidr
                && r.direction == dir
        });

        let rule = PolicyRule {
            id: existing_id
                .map(|r| r.id)
                .unwrap_or_else(|| Uuid::new_v4().simple().to_string()),
            app_path: app_path.trim().to_string(),
            process_name: process_name.trim().to_string(),
            remote_cidr,
            remote_domain: clean_domain,
            direction: dir.into(),
            action: action.to_string(),
            ttl_sec,
            created_at: now_epoch(),
            expires_at: ttl_sec.filter(|&t| t > 0).map(|t| now_epoch() + t as f64),
            note: note.to_string(),
            enabled: true,
        };
        self.upsert_rule(rule)
    }

    pub fn list_rules(&self) -> Vec<PolicyRule> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, app_path, process_name, remote_cidr, remote_domain, direction, action, ttl_sec, created_at, expires_at, note, enabled
             FROM policy_rules ORDER BY created_at DESC",
        ) {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok(PolicyRule {
                    id: row.get(0)?,
                    app_path: row.get(1)?,
                    process_name: row.get(2)?,
                    remote_cidr: row.get(3)?,
                    remote_domain: row.get(4)?,
                    direction: row.get(5)?,
                    action: row.get(6)?,
                    ttl_sec: row.get(7)?,
                    created_at: row.get(8)?,
                    expires_at: row.get(9)?,
                    note: row.get(10)?,
                    enabled: row.get::<_, i64>(11)? != 0,
                })
            }) {
                for r in rows.flatten() {
                    out.push(r);
                }
            }
        }
        out
    }

    pub fn get_rule(&self, id: &str) -> Option<PolicyRule> {
        self.list_rules().into_iter().find(|r| r.id == id)
    }

    pub fn delete_rule(&self, id: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM policy_rules WHERE id = ?1", params![id])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    /// Active (enabled, not expired) Deny rules — what we expect mirrored as `NetTrafiq_*`.
    pub fn active_deny_rules(&self) -> Vec<PolicyRule> {
        self.list_rules()
            .into_iter()
            .filter(|r| r.enabled && !r.is_expired() && r.action.eq_ignore_ascii_case("deny"))
            .collect()
    }

    /// Replace all Deny rows with `rules` (Allow/Ask kept). Used when Defender is source of truth.
    pub fn replace_deny_rules(&self, rules: Vec<PolicyRule>) {
        let deny_ids: Vec<String> = self
            .list_rules()
            .into_iter()
            .filter(|r| r.action.eq_ignore_ascii_case("deny"))
            .map(|r| r.id)
            .collect();
        for id in deny_ids {
            let _ = self.delete_rule(&id);
        }
        for r in rules {
            let mut r = r.normalize();
            r.action = "deny".into();
            r.enabled = true;
            self.upsert_rule(r);
        }
    }

    pub fn evaluate(
        &self,
        process_name: &str,
        app_path: &str,
        remote_ip: &str,
        direction: &str,
    ) -> PolicyDecision {
        self.evaluate_with_domain(process_name, app_path, remote_ip, "", direction)
    }

    pub fn evaluate_with_domain(
        &self,
        process_name: &str,
        app_path: &str,
        remote_ip: &str,
        remote_domain: &str,
        direction: &str,
    ) -> PolicyDecision {
        let dir = direction.trim().to_ascii_lowercase();
        let rules = self.list_rules();
        let mut best: Option<(i32, PolicyRule)> = None;

        for r in rules {
            if !r.enabled || r.is_expired() {
                continue;
            }
            if r.direction != "both" && r.direction != dir {
                continue;
            }
            let mut score = 0;
            if !r.app_path.is_empty() {
                if !r.app_path.eq_ignore_ascii_case(app_path) {
                    continue;
                }
                score += 40;
            }
            if !r.process_name.is_empty() {
                if !r.process_name.eq_ignore_ascii_case(process_name) {
                    continue;
                }
                score += 30;
            }
            if !r.remote_cidr.is_empty() && r.remote_cidr.trim() != "*" {
                if !ip_matches_cidr(remote_ip, &r.remote_cidr) {
                    continue;
                }
                score += 20;
            }
            if !r.remote_domain.trim().is_empty() && r.remote_domain.trim() != "*" {
                if !domain_matches(remote_domain, &r.remote_domain) {
                    continue;
                }
                score += 25;
            }
            if r.action == "deny" {
                score += 5;
            }
            if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                best = Some((score, r));
            }
        }

        if let Some((_, rule)) = best {
            PolicyDecision {
                action: rule.action,
                matched_rule_id: Some(rule.id),
                reason: "matched_policy_rule".into(),
            }
        } else {
            PolicyDecision {
                action: "ask".into(),
                matched_rule_id: None,
                reason: "default_ask".into(),
            }
        }
    }

    pub fn note_app_seen(&self, process_name: &str, app_path: &str) -> bool {
        let key = if !app_path.trim().is_empty() {
            app_path.trim().to_ascii_lowercase()
        } else {
            process_name.trim().to_ascii_lowercase()
        };
        if key.is_empty() || key == "-" || key == "?" {
            return false;
        }
        let now = now_epoch();
        let conn = self.conn.lock().unwrap();
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM seen_apps WHERE app_key = ?1",
                params![key],
                |_| Ok(true),
            )
            .unwrap_or(false);
        if exists {
            let _ = conn.execute(
                "UPDATE seen_apps SET last_seen = ?1, seen_count = seen_count + 1 WHERE app_key = ?2",
                params![now, key],
            );
            false
        } else {
            let _ = conn.execute(
                "INSERT INTO seen_apps (app_key, process_name, app_path, first_seen, last_seen, seen_count)
                 VALUES (?1, ?2, ?3, ?4, ?4, 1)",
                params![key, process_name.trim(), app_path.trim(), now],
            );
            true
        }
    }

    pub fn summary(&self) -> PolicySummary {
        let rules = self.list_rules();
        let active = rules.iter().filter(|r| r.enabled && !r.is_expired()).count();
        let seen_apps: usize = self
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM seen_apps", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(0)
            .max(0) as usize;
        PolicySummary {
            rules_total: rules.len(),
            rules_active: active,
            seen_apps,
            enforce_mode: "record_only".into(),
            backend: "windows_native_policy_v1".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_and_evaluate_cidr() {
        let eng = PolicyEngine::open_in_memory().unwrap();
        let rule = eng.remember_connection("curl", "", "1.1.1.1", "out", "allow", None, "");
        assert_eq!(rule.remote_cidr, "1.1.1.1/32");
        let dec = eng.evaluate("curl", "", "1.1.1.1", "out");
        assert_eq!(dec.action, "allow");
        let miss = eng.evaluate("curl", "", "8.8.8.8", "out");
        assert_eq!(miss.action, "ask");
    }

    #[test]
    fn evaluates_windows_app_path_case_insensitively() {
        let eng = PolicyEngine::open_in_memory().unwrap();
        let _ = eng.remember_connection(
            "chrome.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "1.1.1.1",
            "out",
            "allow",
            None,
            "",
        );
        let dec = eng.evaluate(
            "CHROME.EXE",
            r"c:\program files\google\chrome\application\chrome.exe",
            "1.1.1.1",
            "out",
        );
        assert_eq!(dec.action, "allow");
        let other_path = eng.evaluate(
            "chrome.exe",
            r"D:\Temp\chrome.exe",
            "1.1.1.1",
            "out",
        );
        assert_eq!(other_path.action, "ask");
    }

    #[test]
    fn evaluates_remote_domain_exact_and_wildcard() {
        let eng = PolicyEngine::open_in_memory().unwrap();
        let _ = eng.remember_connection_with_domain(
            "curl.exe",
            "",
            "*",
            "*.github.com",
            "out",
            "deny",
            None,
            "block github",
        );
        let hit = eng.evaluate_with_domain(
            "curl.exe",
            "",
            "140.82.112.4",
            "api.github.com",
            "out",
        );
        assert_eq!(hit.action, "deny");
        let root_hit = eng.evaluate_with_domain(
            "curl.exe",
            "",
            "140.82.112.4",
            "github.com",
            "out",
        );
        assert_eq!(root_hit.action, "deny");
        let miss = eng.evaluate_with_domain(
            "curl.exe",
            "",
            "1.1.1.1",
            "example.com",
            "out",
        );
        assert_eq!(miss.action, "ask");
    }
}
