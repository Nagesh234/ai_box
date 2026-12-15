use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{parse_json, JsonValue};
use crate::util::{hex_decode, hex_encode, hmac_sha256, now_iso8601, sha256};

const MAGIC: &[u8; 6] = b"AIBOX1";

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
    nonce_counter: u64,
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
            nonce_counter: 1,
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

        let nonce = self.next_nonce();
        let enc_key = hmac_sha256(&self.master_key, b"aibox-enc-v1");
        let mac_key = hmac_sha256(&self.master_key, b"aibox-mac-v1");

        let ciphertext = xor_keystream(&enc_key, &nonce, &plaintext);

        let mut mac_input = Vec::with_capacity(16 + ciphertext.len());
        mac_input.extend_from_slice(&nonce);
        mac_input.extend_from_slice(&ciphertext);
        let tag = hmac_sha256(&mac_key, &mac_input);

        let mut blob = Vec::with_capacity(6 + 16 + 32 + ciphertext.len());
        blob.extend_from_slice(MAGIC);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&tag);
        blob.extend_from_slice(&ciphertext);

        fs::write(&self.enc_path, blob)
            .map_err(|e| format!("failed to write encrypted memory: {}", e))
    }

    fn load(&mut self) -> Result<(), String> {
        let blob = fs::read(&self.enc_path)
            .map_err(|e| format!("failed to read encrypted memory: {}", e))?;
        if blob.len() < 6 + 16 + 32 {
            return Err("corrupted memory.enc: file too short".to_string());
        }
        if &blob[0..6] != MAGIC {
            return Err("corrupted memory.enc: bad magic header".to_string());
        }

        let nonce: [u8; 16] = blob[6..22].try_into().unwrap();
        let tag: [u8; 32] = blob[22..54].try_into().unwrap();
        let ciphertext = &blob[54..];

        let enc_key = hmac_sha256(&self.master_key, b"aibox-enc-v1");
        let mac_key = hmac_sha256(&self.master_key, b"aibox-mac-v1");

        let mut mac_input = Vec::with_capacity(16 + ciphertext.len());
        mac_input.extend_from_slice(&nonce);
        mac_input.extend_from_slice(ciphertext);
        let expected_tag = hmac_sha256(&mac_key, &mac_input);

        if !constant_time_eq(&tag, &expected_tag) {
            return Err("memory.enc HMAC verification failed".to_string());
        }

        let plaintext = xor_keystream(&enc_key, &nonce, ciphertext);
        let json_str = String::from_utf8(plaintext)
            .map_err(|_| "decrypted memory is not valid UTF-8".to_string())?;
        let val = parse_json(&json_str)?;
        let arr = val
            .as_array()
            .ok_or_else(|| "decrypted memory is not a JSON array".to_string())?;

        self.entries = arr.iter().filter_map(MemoryEntry::from_json).collect();
        Ok(())
    }

    fn next_nonce(&mut self) -> [u8; 16] {
        self.nonce_counter += 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut seed = Vec::with_capacity(32);
        seed.extend_from_slice(&nanos.to_le_bytes());
        seed.extend_from_slice(&self.nonce_counter.to_le_bytes());
        seed.extend_from_slice(&std::process::id().to_le_bytes());
        let h = sha256(&seed);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&h[..16]);
        nonce
    }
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
    if let Ok(env_key) = std::env::var("AIBOX_MEMORY_KEY") {
        if !env_key.trim().is_empty() {
            return Ok(sha256(env_key.as_bytes()));
        }
    }

    let key_path = data_dir.join("memory.key");
    if key_path.exists() {
        let hex = fs::read_to_string(&key_path)
            .map_err(|e| format!("failed to read memory.key: {}", e))?;
        let bytes = hex_decode(&hex)?;
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut entropy = Vec::new();
    entropy.extend_from_slice(&nanos.to_le_bytes());
    entropy.extend_from_slice(&std::process::id().to_le_bytes());
    let stack_var = 0u64;
    let ptr_val = &stack_var as *const u64 as usize;
    entropy.extend_from_slice(&ptr_val.to_le_bytes());
    let key = sha256(&entropy);

    fs::write(&key_path, hex_encode(&key))
        .map_err(|e| format!("failed to write memory.key: {}", e))?;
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

        // Tamper with ciphertext -> should fail HMAC
        let mut tampered = fs::read(dir.join("memory.enc")).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        fs::write(dir.join("memory.enc"), tampered).unwrap();
        assert!(MemoryStore::new(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
