use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::json::{parse_json, JsonValue};
use crate::util::now_iso8601;

#[derive(Debug, Clone)]
pub struct SnapshotRecord {
    pub id: String,
    pub created_at: String,
    pub action: String,
    pub target_path: String,
    pub existed_before: bool,
    pub rolled_back: bool,
}

impl SnapshotRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("id", JsonValue::str_val(&self.id)),
            ("created_at", JsonValue::str_val(&self.created_at)),
            ("action", JsonValue::str_val(&self.action)),
            ("target_path", JsonValue::str_val(&self.target_path)),
            ("existed_before", JsonValue::Bool(self.existed_before)),
            ("rolled_back", JsonValue::Bool(self.rolled_back)),
        ])
    }

    fn from_json(val: &JsonValue) -> Option<Self> {
        Some(Self {
            id: val.get_str("id")?.to_string(),
            created_at: val.get_str("created_at")?.to_string(),
            action: val.get_str("action")?.to_string(),
            target_path: val.get_str("target_path")?.to_string(),
            existed_before: val.get_bool("existed_before").unwrap_or(false),
            rolled_back: val.get_bool("rolled_back").unwrap_or(false),
        })
    }
}

pub struct SnapshotManager {
    sandbox_dir: PathBuf,
    snapshots_dir: PathBuf,
    records: Vec<SnapshotRecord>,
    next_seq: usize,
}

pub struct SandboxPath {
    pub relative: PathBuf,
    pub full: PathBuf,
}

impl SnapshotManager {
    pub fn new(data_dir: &Path) -> Result<Self, String> {
        let sandbox_dir = data_dir.join("sandbox");
        let snapshots_dir = data_dir.join("snapshots");
        fs::create_dir_all(&sandbox_dir)
            .map_err(|e| format!("failed to create sandbox dir: {}", e))?;
        fs::create_dir_all(&snapshots_dir)
            .map_err(|e| format!("failed to create snapshots dir: {}", e))?;
        let sandbox_dir = fs::canonicalize(&sandbox_dir)
            .map_err(|e| format!("failed to canonicalize sandbox dir: {}", e))?;

        let mut records = Vec::new();
        if let Ok(entries) = fs::read_dir(&snapshots_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("json") {
                    if let Ok(content) = fs::read_to_string(&path) {
                        if let Ok(val) = parse_json(&content) {
                            if let Some(rec) = SnapshotRecord::from_json(&val) {
                                records.push(rec);
                            }
                        }
                    }
                }
            }
        }
        records.sort_by(|a, b| a.id.cmp(&b.id));
        let next_seq = records.len() + 1;

        Ok(Self {
            sandbox_dir,
            snapshots_dir,
            records,
            next_seq,
        })
    }

    pub fn sandbox_dir(&self) -> &Path {
        &self.sandbox_dir
    }

    pub fn resolve_sandbox_path(&self, rel: &str) -> Result<SandboxPath, String> {
        let input = Path::new(rel.trim());
        if input.as_os_str().is_empty() {
            return Err("empty file path".to_string());
        }
        if input.is_absolute() {
            return Err(format!("absolute path blocked: {}", rel));
        }

        let mut clean = PathBuf::new();
        for comp in input.components() {
            match comp {
                Component::Normal(p) => clean.push(p),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!("path traversal or absolute path blocked: {}", rel));
                }
            }
        }

        let mut candidate = self.sandbox_dir.clone();
        for component in clean.components() {
            let Component::Normal(name) = component else {
                return Err(format!("invalid sandbox path: {}", rel));
            };
            candidate.push(name);
            match fs::symlink_metadata(&candidate) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() {
                        return Err(format!("symlink in sandbox path is blocked: {}", rel));
                    }
                    let canonical = fs::canonicalize(&candidate)
                        .map_err(|e| format!("failed to canonicalize sandbox path: {}", e))?;
                    if !canonical.starts_with(&self.sandbox_dir) {
                        return Err(format!("sandbox path escapes sandbox root: {}", rel));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(format!("failed to inspect sandbox path: {}", e)),
            }
        }

        if clean.as_os_str().is_empty() {
            return Ok(SandboxPath {
                relative: clean,
                full: self.sandbox_dir.clone(),
            });
        }
        let full = self.sandbox_dir.join(&clean);
        let mut ancestor = full.as_path();
        while !ancestor.exists() {
            ancestor = ancestor
                .parent()
                .ok_or_else(|| "sandbox path has no existing ancestor".to_string())?;
        }
        let canonical_ancestor = fs::canonicalize(ancestor)
            .map_err(|e| format!("failed to canonicalize sandbox ancestor: {}", e))?;
        if !canonical_ancestor.starts_with(&self.sandbox_dir) {
            return Err(format!("sandbox path escapes sandbox root: {}", rel));
        }
        Ok(SandboxPath { relative: clean, full })
    }

    pub fn create_snapshot(&mut self, rel_path: &str, action: &str) -> Result<SnapshotRecord, String> {
        let resolved = self.resolve_sandbox_path(rel_path)?;
        let target = resolved.full;
        let clean_rel = resolved.relative;
        let id = format!("snap-{:04}", self.next_seq);
        self.next_seq += 1;

        let existed_before = target.exists();
        if existed_before {
            let bytes = fs::read(&target)
                .map_err(|e| format!("failed to read target for snapshot: {}", e))?;
            let bak_path = self.snapshots_dir.join(format!("{}.bak", id));
            fs::write(&bak_path, bytes)
                .map_err(|e| format!("failed to write snapshot backup: {}", e))?;
        }

        let rec = SnapshotRecord {
            id: id.clone(),
            created_at: now_iso8601(),
            action: action.to_string(),
            target_path: clean_rel.to_string_lossy().into_owned(),
            existed_before,
            rolled_back: false,
        };
        self.save_meta(&rec)?;
        self.records.push(rec.clone());
        Ok(rec)
    }

    pub fn undo(&mut self, id: &str) -> Result<SnapshotRecord, String> {
        let idx = self
            .records
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| format!("snapshot '{}' not found", id))?;

        if self.records[idx].rolled_back {
            return Err(format!("snapshot '{}' was already rolled back", id));
        }

        let target = self.resolve_sandbox_path(&self.records[idx].target_path)?.full;

        if self.records[idx].existed_before {
            let bak_path = self.snapshots_dir.join(format!("{}.bak", id));
            let bytes = fs::read(&bak_path)
                .map_err(|e| format!("failed to read backup for '{}': {}", id, e))?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create parent dir: {}", e))?;
            }
            let checked_target = self.resolve_sandbox_path(&self.records[idx].target_path)?.full;
            if checked_target != target {
                return Err("sandbox target changed while restoring".to_string());
            }
            fs::write(&checked_target, bytes)
                .map_err(|e| format!("failed to restore file: {}", e))?;
        } else if target.exists() {
            fs::remove_file(&target)
                .map_err(|e| format!("failed to remove newly created file: {}", e))?;
        }

        self.records[idx].rolled_back = true;
        let updated = self.records[idx].clone();
        self.save_meta(&updated)?;
        Ok(updated)
    }

    fn save_meta(&self, rec: &SnapshotRecord) -> Result<(), String> {
        let meta_path = self.snapshots_dir.join(format!("{}.meta.json", rec.id));
        fs::write(&meta_path, rec.to_json().to_json_string())
            .map_err(|e| format!("failed to save snapshot metadata: {}", e))
    }

    pub fn list(&self) -> &[SnapshotRecord] {
        &self.records
    }

    pub fn count(&self) -> usize {
        self.records.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::now_unix_secs;
    use std::os::unix::fs::symlink;

    #[test]
    fn test_snapshot_and_undo_new_and_existing_file() {
        let dir = std::env::temp_dir().join(format!("aibox_snap_test_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);

        let mut mgr = SnapshotManager::new(&dir).unwrap();

        // 1. New file creation -> undo removes it
        let snap1 = mgr.create_snapshot("note.txt", "sandbox.write").unwrap();
        assert!(!snap1.existed_before);
        let note_path = mgr.sandbox_dir().join("note.txt");
        fs::write(&note_path, b"first version").unwrap();
        assert!(note_path.exists());

        // 2. Overwrite existing file -> undo restores previous content
        let snap2 = mgr.create_snapshot("note.txt", "sandbox.write").unwrap();
        assert!(snap2.existed_before);
        fs::write(&note_path, b"second version").unwrap();

        mgr.undo(&snap2.id).unwrap();
        assert_eq!(fs::read_to_string(&note_path).unwrap(), "first version");

        mgr.undo(&snap1.id).unwrap();
        assert!(!note_path.exists());

        // 3. Path traversal blocked
        assert!(mgr.resolve_sandbox_path("../etc/passwd").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_resolver_rejects_escape_and_symlink_paths() {
        let dir = std::env::temp_dir().join(format!("aibox_paths_test_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);
        let mgr = SnapshotManager::new(&dir).unwrap();
        assert!(mgr.resolve_sandbox_path("../x").is_err());
        assert!(mgr.resolve_sandbox_path("/etc/passwd").is_err());
        assert!(mgr.resolve_sandbox_path("normal/nested/file.txt").is_ok());

        let sandbox = mgr.sandbox_dir().to_path_buf();
        symlink("/etc", sandbox.join("etc-link")).unwrap();
        assert!(mgr.resolve_sandbox_path("etc-link/passwd").is_err());

        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, sandbox.join("parent-link")).unwrap();
        assert!(mgr.resolve_sandbox_path("parent-link/child.txt").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_resolver_allows_normal_nested_paths() {
        let dir = std::env::temp_dir().join(format!("aibox_nested_path_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);
        let mut mgr = SnapshotManager::new(&dir).unwrap();
        let resolved = mgr.resolve_sandbox_path("nested/dir/file.txt").unwrap();
        assert!(resolved.full.starts_with(mgr.sandbox_dir()));
        mgr.create_snapshot("nested/dir/file.txt", "sandbox.write").unwrap();
        fs::create_dir_all(resolved.full.parent().unwrap()).unwrap();
        fs::write(&resolved.full, b"safe").unwrap();
        assert_eq!(fs::read(&resolved.full).unwrap(), b"safe");
        let _ = fs::remove_dir_all(&dir);
    }
}
