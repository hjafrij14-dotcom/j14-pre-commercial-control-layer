//! Append-only audit log with a SHA-256 hash chain. One JSON object per line.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: String,
    pub actor_user_id: Option<String>,
    pub actor_username: Option<String>,
    pub kind: String,
    pub subject: Option<String>,
    pub outcome: String,
    pub detail: Option<String>,
    pub prev_hash: String,
}

pub struct AuditLog {
    path: PathBuf,
    last_hash: Mutex<String>,
}

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

impl AuditLog {
    pub fn open(path: &Path) -> Result<Self> {
        if !path.exists() { File::create(path)?; }
        let last = verify_chain(path)?;
        Ok(Self { path: path.to_path_buf(), last_hash: Mutex::new(last) })
    }

    pub fn append(&self, mut ev: AuditEvent) -> Result<()> {
        ev.ts = now_iso();
        let prev_hash = self.last_hash.lock().unwrap().clone();
        ev.prev_hash = prev_hash;
        let line = serde_json::to_string(&ev).map_err(|_| Error::Internal("audit_ser"))?;
        let hash = sha256_hex(line.as_bytes());
        let mut f = OpenOptions::new().append(true).create(true).open(&self.path)?;
        f.write_all(line.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        *self.last_hash.lock().unwrap() = hash;
        Ok(())
    }

    pub fn verify(&self) -> Result<()> { verify_chain(&self.path).map(|_| ()) }

    pub fn tail(&self, n: usize) -> Result<Vec<AuditEvent>> {
        let f = File::open(&self.path)?;
        let mut out = Vec::new();
        for line in BufReader::new(f).lines() {
            let line = line?;
            if line.trim().is_empty() { continue; }
            let ev: AuditEvent = serde_json::from_str(&line).map_err(|_| Error::Internal("audit_de"))?;
            out.push(ev);
        }
        let start = out.len().saturating_sub(n);
        Ok(out.split_off(start))
    }
}

fn verify_chain(path: &Path) -> Result<String> {
    let f = File::open(path)?;
    let mut prev = GENESIS_HASH.to_string();
    for (i, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() { continue; }
        let ev: AuditEvent = serde_json::from_str(&line).map_err(|_| Error::Internal("audit_de"))?;
        if ev.prev_hash != prev {
            tracing::error!(index = i, "audit chain mismatch");
            return Err(Error::Integrity);
        }
        prev = sha256_hex(line.as_bytes());
    }
    Ok(prev)
}

fn sha256_hex(b: &[u8]) -> String {
    let digest = Sha256::digest(b);
    let mut s = String::with_capacity(64);
    for byte in digest { s.push_str(&format!("{:02x}", byte)); }
    s
}

fn now_iso() -> String {
    use time::format_description::well_known::Rfc3339;
    use time::OffsetDateTime;
    OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default()
}

pub fn ev(kind: &str, outcome: &str) -> AuditEvent {
    AuditEvent {
        ts: String::new(), actor_user_id: None, actor_username: None,
        kind: kind.to_string(), subject: None, outcome: outcome.to_string(),
        detail: None, prev_hash: String::new(),
    }
}
