use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::json::{parse_json, JsonValue};
use crate::util::now_iso8601;

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub id: String,
    pub timestamp: String,
    pub action: String,
    pub risk: String,
    pub decision: String,
    pub snapshot_id: Option<String>,
    pub summary: String,
}

impl AuditEntry {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("id", JsonValue::str_val(&self.id)),
            ("timestamp", JsonValue::str_val(&self.timestamp)),
            ("action", JsonValue::str_val(&self.action)),
            ("risk", JsonValue::str_val(&self.risk)),
            ("decision", JsonValue::str_val(&self.decision)),
            (
                "snapshot_id",
                match &self.snapshot_id {
                    Some(s) => JsonValue::str_val(s),
                    None => JsonValue::Null,
                },
            ),
            ("summary", JsonValue::str_val(&self.summary)),
        ])
    }

    fn from_json(val: &JsonValue) -> Option<Self> {
        Some(Self {
            id: val.get_str("id")?.to_string(),
            timestamp: val.get_str("timestamp")?.to_string(),
            action: val.get_str("action")?.to_string(),
            risk: val.get_str("risk")?.to_string(),
            decision: val.get_str("decision")?.to_string(),
            snapshot_id: val
                .get("snapshot_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            summary: val.get_str("summary").unwrap_or("").to_string(),
        })
    }
}

pub struct AuditLog {
    log_path: PathBuf,
    entries: Vec<AuditEntry>,
    next_seq: usize,
}

impl AuditLog {
    pub fn new(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("failed to create data dir: {}", e))?;
        let log_path = data_dir.join("audit.jsonl");
        let mut entries = Vec::new();
        if log_path.exists() {
            let content = fs::read_to_string(&log_path)
                .map_err(|e| format!("failed to read audit log: {}", e))?;
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = parse_json(trimmed) {
                    if let Some(entry) = AuditEntry::from_json(&val) {
                        entries.push(entry);
                    }
                }
            }
        }
        let next_seq = entries.len() + 1;
        Ok(Self {
            log_path,
            entries,
            next_seq,
        })
    }

    pub fn record(
        &mut self,
        action: &str,
        risk: &str,
        decision: &str,
        snapshot_id: Option<String>,
        summary: &str,
    ) -> Result<AuditEntry, String> {
        let entry = AuditEntry {
            id: format!("aud-{:04}", self.next_seq),
            timestamp: now_iso8601(),
            action: action.to_string(),
            risk: risk.to_string(),
            decision: decision.to_string(),
            snapshot_id,
            summary: summary.to_string(),
        };
        self.next_seq += 1;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
            .map_err(|e| format!("failed to open audit log: {}", e))?;
        writeln!(file, "{}", entry.to_json().to_json_string())
            .map_err(|e| format!("failed to append audit log: {}", e))?;

        self.entries.push(entry.clone());
        Ok(entry)
    }

    pub fn list(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::now_unix_secs;

    #[test]
    fn test_audit_append_and_reload() {
        let dir = std::env::temp_dir().join(format!("aibox_audit_test_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut log = AuditLog::new(&dir).unwrap();
            let e = log
                .record("sandbox.write", "Medium", "allowed", Some("snap-0001".into()), "Wrote note.txt")
                .unwrap();
            assert_eq!(e.id, "aud-0001");
            assert_eq!(log.count(), 1);
        }
        {
            let log = AuditLog::new(&dir).unwrap();
            assert_eq!(log.count(), 1);
            assert_eq!(log.list()[0].action, "sandbox.write");
            assert_eq!(log.list()[0].snapshot_id.as_deref(), Some("snap-0001"));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
