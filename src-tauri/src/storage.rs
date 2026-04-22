//! SQLite-backed user store plus master-key-wrapped secret storage.

use std::path::Path;
use std::sync::Mutex;

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::rbac::Role;

pub const KEYCHAIN_SERVICE: &str = "j14-pccl";
pub const KEYCHAIN_ACCOUNT_MASTER: &str = "master-key";

pub struct Db { conn: Mutex<Connection> }

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub role: Role,
    pub password_phc: String,
    pub must_change_password: bool,
    pub totp_wrapped: Option<Vec<u8>>,
    pub totp_required: bool,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL,
                password_phc TEXT NOT NULL,
                must_change_password INTEGER NOT NULL DEFAULT 0,
                totp_wrapped BLOB,
                totp_required INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS destinations (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                auth_wrapped BLOB,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
            "#,
        )?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    pub fn any_user(&self) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let c: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        Ok(c > 0)
    }

    pub fn count_role(&self, role: Role) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM users WHERE role = ?1",
            params![role.as_str()], |r| r.get(0),
        )?)
    }

    pub fn create_user(&self, username: &str, role: Role, password_phc: &str, must_change: bool, totp_required: bool) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO users (id, username, role, password_phc, must_change_password, totp_required) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, username, role.as_str(), password_phc, must_change as i64, totp_required as i64],
        )?;
        Ok(id)
    }

    pub fn find_by_username(&self, username: &str) -> Result<Option<UserRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username, role, password_phc, must_change_password, totp_wrapped, totp_required \
             FROM users WHERE username = ?1",
            params![username], row_to_user,
        ).optional().map_err(Error::from)
    }

    pub fn find_by_id(&self, id: &str) -> Result<Option<UserRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username, role, password_phc, must_change_password, totp_wrapped, totp_required \
             FROM users WHERE id = ?1",
            params![id], row_to_user,
        ).optional().map_err(Error::from)
    }

    pub fn list_users(&self) -> Result<Vec<UserRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, username, role, password_phc, must_change_password, totp_wrapped, totp_required FROM users ORDER BY username",
        )?;
        let rows = stmt.query_map([], row_to_user)?.collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn set_password(&self, user_id: &str, phc: &str, must_change: bool) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE users SET password_phc = ?1, must_change_password = ?2, updated_at = datetime('now') WHERE id = ?3",
            params![phc, must_change as i64, user_id],
        )?;
        Ok(())
    }

    pub fn set_role(&self, user_id: &str, role: Role) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE users SET role = ?1, updated_at = datetime('now') WHERE id = ?2",
            params![role.as_str(), user_id],
        )?;
        Ok(())
    }

    pub fn set_totp(&self, user_id: &str, wrapped: Option<&[u8]>, required: bool) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE users SET totp_wrapped = ?1, totp_required = ?2, updated_at = datetime('now') WHERE id = ?3",
            params![wrapped, required as i64, user_id],
        )?;
        Ok(())
    }

    pub fn delete_user(&self, user_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM users WHERE id = ?1", params![user_id])?;
        Ok(())
    }
}

fn row_to_user(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRecord> {
    let role_s: String = r.get(2)?;
    let role = Role::parse(&role_s).unwrap_or(Role::User);
    Ok(UserRecord {
        id: r.get(0)?,
        username: r.get(1)?,
        role,
        password_phc: r.get(3)?,
        must_change_password: r.get::<_, i64>(4)? != 0,
        totp_wrapped: r.get(5)?,
        totp_required: r.get::<_, i64>(6)? != 0,
    })
}

pub mod keychain {
    use super::*;
    use keyring::Entry;

    /// Load the master key. Errors with MasterKeyMissing if not present — never
    /// silently regenerates (prevents accidentally invalidating wrapped secrets).
    pub fn load_master_key() -> Result<[u8; 32]> {
        let entry = Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_MASTER)?;
        match entry.get_password() {
            Ok(existing) => {
                let bytes = hex_decode(&existing).ok_or(Error::Crypto("master_key_hex"))?;
                if bytes.len() != 32 { return Err(Error::Crypto("master_key_len")); }
                let mut out = [0u8; 32]; out.copy_from_slice(&bytes);
                Ok(out)
            }
            Err(keyring::Error::NoEntry) => {
                tracing::error!("master key entry missing from OS keychain");
                Err(Error::MasterKeyMissing)
            }
            Err(e) => Err(Error::Keyring(e)),
        }
    }

    /// Bootstrap helper: create a new master key or return the existing one (for
    /// partial/retried bootstraps). Call sites MUST verify empty-DB state first.
    pub fn create_master_key() -> Result<[u8; 32]> {
        let entry = Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_MASTER)?;
        match entry.get_password() {
            Ok(existing) => {
                let bytes = hex_decode(&existing).ok_or(Error::Crypto("master_key_hex"))?;
                if bytes.len() != 32 { return Err(Error::Crypto("master_key_len")); }
                let mut out = [0u8; 32]; out.copy_from_slice(&bytes);
                Ok(out)
            }
            Err(keyring::Error::NoEntry) => {
                let mut key = [0u8; 32];
                OsRng.fill_bytes(&mut key);
                entry.set_password(&hex_encode(&key))?;
                tracing::info!("master key created in OS keychain");
                Ok(key)
            }
            Err(e) => Err(Error::Keyring(e)),
        }
    }

    fn hex_encode(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b { s.push_str(&format!("{:02x}", byte)); }
        s
    }
    fn hex_decode(s: &str) -> Option<Vec<u8>> {
        if s.len() % 2 != 0 { return None; }
        let mut out = Vec::with_capacity(s.len() / 2);
        for i in (0..s.len()).step_by(2) {
            out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
        }
        Some(out)
    }
}

pub fn wrap_secret(master: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(master).map_err(|_| Error::Crypto("aesgcm_key"))?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), plaintext).map_err(|_| Error::Crypto("aesgcm_seal"))?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn unwrap_secret(master: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 13 { return Err(Error::Crypto("aesgcm_short")); }
    let (nonce, ct) = blob.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(master).map_err(|_| Error::Crypto("aesgcm_key"))?;
    cipher.decrypt(Nonce::from_slice(nonce), ct).map_err(|_| Error::Crypto("aesgcm_open"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrap_round_trip() {
        let master = [7u8; 32];
        let pt = b"sensitive";
        let ct = wrap_secret(&master, pt).unwrap();
        assert_ne!(&ct[12..], pt);
        assert_eq!(unwrap_secret(&master, &ct).unwrap(), pt);
        assert!(unwrap_secret(&[8u8; 32], &ct).is_err());
    }
}
