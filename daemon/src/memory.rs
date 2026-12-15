use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};

use crate::json::{parse_json, JsonValue};
use crate::util::{hex_decode, hex_encode, hmac_sha256, now_iso8601, random_bytes, sha256};

const MAGIC: &[u8; 6] = b"AIBOX1";
const VERSION_LEGACY: u8 = 1;
const VERSION_AEAD: u8 = 2;

#[derive(Debug, Clone)]
pub struct MemoryEntry {
    pub key: String,
    pub value: String,
    pub updated_at: String,
}

impl MemoryEntry {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("key", JsonValue::str_val(&self.key)),
            ("value", JsonValue::str_val(&self.value)),
            ("updated_at", JsonValue::str_val(&self.updated_at)),
        ])
    }

    fn from_json(val: &JsonValue) -> Option<Self> {
        Some(Self {
            key: val.get_str("key")?.to_string(),
            value: val.get_str("value")?.to_string(),
            updated_at: val.get_str("updated_at").unwrap_or("").to_string(),
        })
    }
}

pub struct MemoryStore {
    enc_path: PathBuf,
    master_key: [u8; 32],
    entries: Vec<MemoryEntry>,
}

impl MemoryStore {
    pub fn new(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("failed to create data dir: {}", e))?;

        let master_key = load_or_create_key(data_dir)?;
        let enc_path = data_dir.join("memory.enc");

        let mut store = Self {
            enc_path,
            master_key,
            entries: Vec::new(),
        };

        if store.enc_path.exists() {
            store.load()?;
        }

        Ok(store)
    }

    pub fn add(&mut self, key: &str, value: &str) -> Result<MemoryEntry, String> {
        let trimmed_key = key.trim();
        if trimmed_key.is_empty() {
            return Err("memory key cannot be empty".to_string());
        }
        let entry = MemoryEntry {
            key: trimmed_key.to_string(),
            value: value.to_string(),
            updated_at: now_iso8601(),
        };

        if let Some(existing) = self.entries.iter_mut().find(|e| e.key == trimmed_key) {
            *existing = entry.clone();
        } else {
            self.entries.push(entry.clone());
        }

        self.save()?;
        Ok(entry)
    }

    pub fn list(&self) -> &[MemoryEntry] {
        &self.entries
    }

    pub fn search(&self, query: &str) -> Vec<MemoryEntry> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return self.entries.clone();
        }
        self.entries
            .iter()
            .filter(|e| e.key.to_lowercase().contains(&q) || e.value.to_lowercase().contains(&q))
            .cloned()
            .collect()
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }

    fn save(&mut self) -> Result<(), String> {
        let arr = JsonValue::Array(self.entries.iter().map(|e| e.to_json()).collect());
        let plaintext = arr.to_json_string().into_bytes();

        let nonce = self.next_nonce()?;
        let cipher = ChaCha20Poly1305::new((&self.master_key).into());
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
            .map_err(|_| "failed to encrypt memory".to_string())?;

        let mut blob = Vec::with_capacity(7 + nonce.len() + ciphertext.len());
        blob.extend_from_slice(MAGIC);
        blob.push(VERSION_AEAD);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        fs::write(&self.enc_path, blob)
            .map_err(|e| format!("failed to write encrypted memory: {}", e))
    }

    fn load(&mut self) -> Result<(), String> {
        let blob = fs::read(&self.enc_path)
            .map_err(|e| format!("failed to read encrypted memory: {}", e))?;
        if blob.len() < MAGIC.len() + 1 {
            return Err("corrupted memory.enc: file too short".to_string());
        }
        if &blob[0..6] != MAGIC {
            return Err("corrupted memory.enc: bad magic header".to_string());
        }
        let (plaintext, should_migrate) = match blob[6] {
            VERSION_AEAD => match decrypt_v2(&self.master_key, &blob[7..]) {
                Ok(plaintext) => (plaintext, false),
                Err(_) => (decrypt_legacy(&self.master_key, &blob[6..])?, true),
            },
            VERSION_LEGACY => match decrypt_legacy(&self.master_key, &blob[7..]) {
                Ok(plaintext) => (plaintext, true),
                Err(_) => (decrypt_legacy(&self.master_key, &blob[6..])?, true),
            },
            _ => (decrypt_legacy(&self.master_key, &blob[6..])?, true),
        };
        let json_str = String::from_utf8(plaintext)
            .map_err(|_| "decrypted memory is not valid UTF-8".to_string())?;
        let val = parse_json(&json_str)?;
        let arr = val
            .as_array()
            .ok_or_else(|| "decrypted memory is not a JSON array".to_string())?;

        self.entries = arr.iter().filter_map(MemoryEntry::from_json).collect();
        if should_migrate {
            self.save()?;
        }
        Ok(())
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], String> {
        random_bytes::<12>()
    }
}

fn decrypt_v2(master_key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() < 12 + 16 {
        return Err("corrupted memory.enc: AEAD payload too short".to_string());
    }
    let cipher = ChaCha20Poly1305::new(master_key.into());
    cipher
        .decrypt(Nonce::from_slice(&payload[..12]), &payload[12..])
        .map_err(|_| "memory.enc authentication failed".to_string())
}

fn decrypt_legacy(master_key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() < 16 + 32 {
        return Err("corrupted legacy memory.enc: file too short".to_string());
    }
    let nonce: [u8; 16] = payload[..16].try_into().unwrap();
    let tag: [u8; 32] = payload[16..48].try_into().unwrap();
    let ciphertext = &payload[48..];
    let enc_key = hmac_sha256(master_key, b"aibox-enc-v1");
    let mac_key = hmac_sha256(master_key, b"aibox-mac-v1");
    let mut mac_input = Vec::with_capacity(16 + ciphertext.len());
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(ciphertext);
    let expected_tag = hmac_sha256(&mac_key, &mac_input);
    if !constant_time_eq(&tag, &expected_tag) {
        return Err("legacy memory.enc HMAC verification failed".to_string());
    }
    Ok(xor_keystream(&enc_key, &nonce, ciphertext))
}

fn xor_keystream(enc_key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (block_idx, chunk) in data.chunks(32).enumerate() {
        let mut input = Vec::with_capacity(32 + 16 + 8);
        input.extend_from_slice(enc_key);
        input.extend_from_slice(nonce);
        input.extend_from_slice(&(block_idx as u64).to_be_bytes());
        let ks = sha256(&input);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn load_or_create_key(data_dir: &Path) -> Result<[u8; 32], String> {
    if let Ok(key_path) = std::env::var("AIBOX_MEMORY_KEY_FILE") {
        if !key_path.trim().is_empty() {
            return load_key_file(Path::new(&key_path));
        }
    }

    load_or_create_key_at_path(&data_dir.join("memory.key"))
}

fn load_or_create_key_at_path(key_path: &Path) -> Result<[u8; 32], String> {
    match load_key_file(key_path) {
        Ok(key) => return Ok(key),
        Err(e) if key_path.exists() => return Err(e),
        Err(_) => {}
    }

    let key = random_bytes::<32>()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(key_path)
        .map_err(|e| format!("failed to create memory.key: {}", e))?;
    file.write_all(hex_encode(&key).as_bytes())
        .map_err(|e| format!("failed to write memory.key: {}", e))?;
    Ok(key)
}

fn load_key_file(key_path: &Path) -> Result<[u8; 32], String> {
    let metadata = fs::metadata(key_path)
        .map_err(|e| format!("failed to read memory.key metadata: {}", e))?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "memory key {} has group/world permissions; fix with: chmod 600 {}",
            key_path.display(),
            key_path.display()
        ));
    }
    let bytes = fs::read(key_path).map_err(|e| format!("failed to read memory.key: {}", e))?;
    let decoded = if bytes.len() == 32 {
        bytes
    } else {
        hex_decode(std::str::from_utf8(&bytes).map_err(|_| "memory.key is not valid UTF-8".to_string())?)?
    };
    if decoded.len() != 32 {
        return Err("memory.key must contain exactly 32 random bytes or 64 hex characters".to_string());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::now_unix_secs;

    #[test]
    fn test_encrypted_memory_roundtrip_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("aibox_mem_test_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);

        {
            let mut store = MemoryStore::new(&dir).unwrap();
            store.add("api_token_hint", "stored safely in vault").unwrap();
            store.add("preferred_editor", "helix").unwrap();
            assert_eq!(store.count(), 2);
            assert_eq!(store.search("vault").len(), 1);
        }

        // Verify file on disk is not plaintext
        let raw = fs::read(dir.join("memory.enc")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("stored safely in vault"));

        // Reload and verify decryption
        {
            let store = MemoryStore::new(&dir).unwrap();
            assert_eq!(store.count(), 2);
            assert_eq!(store.search("helix")[0].key, "preferred_editor");
        }

        // Tamper with ciphertext -> authenticated decryption must fail.
        let mut tampered = fs::read(dir.join("memory.enc")).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        fs::write(dir.join("memory.enc"), tampered).unwrap();
        assert!(MemoryStore::new(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_memory_file_migrates_to_chacha20_poly1305() {
        let dir = std::env::temp_dir().join(format!("aibox_mem_migration_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);
        let store = MemoryStore::new(&dir).unwrap();
        let legacy_entries = JsonValue::Array(vec![
            MemoryEntry {
                key: "legacy_key".to_string(),
                value: "legacy_value".to_string(),
                updated_at: "2026-01-01T00:00:00Z".to_string(),
            }
            .to_json(),
        ]);
        let plaintext = legacy_entries.to_json_string().into_bytes();
        let nonce = [0x5au8; 16];
        let enc_key = hmac_sha256(&store.master_key, b"aibox-enc-v1");
        let mac_key = hmac_sha256(&store.master_key, b"aibox-mac-v1");
        let ciphertext = xor_keystream(&enc_key, &nonce, &plaintext);
        let mut mac_input = nonce.to_vec();
        mac_input.extend_from_slice(&ciphertext);
        let tag = hmac_sha256(&mac_key, &mac_input);
        let mut legacy_blob = MAGIC.to_vec();
        legacy_blob.extend_from_slice(&nonce);
        legacy_blob.extend_from_slice(&tag);
        legacy_blob.extend_from_slice(&ciphertext);
        fs::write(&store.enc_path, legacy_blob).unwrap();
        drop(store);

        let migrated = MemoryStore::new(&dir).unwrap();
        assert_eq!(migrated.count(), 1);
        assert_eq!(migrated.list()[0].key, "legacy_key");
        let current_blob = fs::read(dir.join("memory.enc")).unwrap();
        assert_eq!(&current_blob[..MAGIC.len()], MAGIC);
        assert_eq!(current_blob[MAGIC.len()], VERSION_AEAD);
        assert!(current_blob.len() >= MAGIC.len() + 1 + 12 + 16);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_memory_key_permissions_are_restricted() {
        let dir = std::env::temp_dir().join(format!("aibox_key_mode_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("memory.key");
        load_or_create_key_at_path(&key_path).unwrap();
        assert_eq!(fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();
        let err = load_or_create_key_at_path(&key_path).unwrap_err();
        assert!(err.contains("chmod 600"));
        let _ = fs::remove_dir_all(&dir);
    }
}
