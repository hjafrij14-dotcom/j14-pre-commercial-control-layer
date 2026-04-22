//! Authentication: Argon2id password hashing, TOTP MFA (RFC 6238), and a
//! session manager with idle timeout, absolute TTL, privileged re-auth
//! freshness, and window-label binding.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2, Params, Version,
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::rbac::Role;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub const ABSOLUTE_TTL: Duration = Duration::from_secs(8 * 60 * 60);
pub const PRIVILEGED_REAUTH_WINDOW: Duration = Duration::from_secs(5 * 60);
pub const TOTP_PERIOD_SECS: u64 = 30;
pub const TOTP_DIGITS: u32 = 6;
pub const TOTP_STEP_TOLERANCE: i64 = 1;

fn argon2_instance() -> Argon2<'static> {
    let params = Params::new(65_536, 3, 4, None).expect("valid argon2 params");
    Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(plain: &mut String) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let phc = argon2_instance()
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|_| Error::Argon2("hash"))?
        .to_string();
    plain.zeroize();
    Ok(phc)
}

pub fn verify_password(plain: &mut String, phc: &str) -> Result<bool> {
    let parsed = PasswordHash::new(phc).map_err(|_| Error::Argon2("parse"))?;
    let ok = argon2_instance()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok();
    plain.zeroize();
    Ok(ok)
}

pub fn check_password_policy(password: &str, username: &str) -> Result<()> {
    if password.len() < 12 { return Err(Error::PasswordPolicy("min_length_12")); }
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_ascii_alphanumeric());
    if !(has_lower && has_upper && has_digit && has_symbol) {
        return Err(Error::PasswordPolicy("mixed_classes_required"));
    }
    if !username.is_empty() && password.to_lowercase().contains(&username.to_lowercase()) {
        return Err(Error::PasswordPolicy("contains_username"));
    }
    Ok(())
}

pub fn generate_totp_secret() -> String {
    let mut seed = [0u8; 20];
    OsRng.fill_bytes(&mut seed);
    let b32 = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &seed);
    seed.zeroize();
    b32
}

pub fn verify_totp(b32_secret: &str, code: &str, unix_secs: u64) -> Result<bool> {
    if code.len() != TOTP_DIGITS as usize || !code.chars().all(|c| c.is_ascii_digit()) {
        return Ok(false);
    }
    let mut seed = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, b32_secret)
        .ok_or(Error::Crypto("totp_seed"))?;
    let step = unix_secs / TOTP_PERIOD_SECS;
    let mut matched = false;
    for d in -TOTP_STEP_TOLERANCE..=TOTP_STEP_TOLERANCE {
        let t = (step as i64 + d) as u64;
        let expected = hotp(&seed, t);
        let expected_str = format!("{:0>width$}", expected, width = TOTP_DIGITS as usize);
        if expected_str.as_bytes().ct_eq(code.as_bytes()).into() {
            matched = true;
        }
    }
    seed.zeroize();
    Ok(matched)
}

fn hotp(seed: &[u8], counter: u64) -> u32 {
    type HmacSha1 = Hmac<Sha1>;
    let mut mac = HmacSha1::new_from_slice(seed).expect("hmac key");
    mac.update(&counter.to_be_bytes());
    let tag = mac.finalize().into_bytes();
    let offset = (tag[tag.len() - 1] & 0x0F) as usize;
    let bin = u32::from_be_bytes([
        tag[offset] & 0x7F, tag[offset + 1], tag[offset + 2], tag[offset + 3],
    ]);
    bin % 10u32.pow(TOTP_DIGITS)
}

pub fn totp_provisioning_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    let iss = urlencode(issuer);
    let acc = urlencode(account);
    format!(
        "otpauth://totp/{iss}:{acc}?secret={secret_b32}&issuer={iss}&algorithm=SHA1&digits={digits}&period={period}",
        digits = TOTP_DIGITS,
        period = TOTP_PERIOD_SECS,
    )
}

fn urlencode(s: &str) -> String {
    s.chars().flat_map(|c| {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') { vec![c] }
        else {
            let mut buf = [0u8; 4];
            c.encode_utf8(&mut buf).bytes()
                .flat_map(|b| format!("%{:02X}", b).chars().collect::<Vec<_>>()).collect()
        }
    }).collect()
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub user_id: String,
    pub username: String,
    pub role: Role,
    pub window_label: String,
    pub created: Instant,
    pub last_used: Instant,
    pub privileged_reauth_at: Option<Instant>,
}

impl Session {
    pub fn is_privileged_fresh(&self, now: Instant) -> bool {
        match self.privileged_reauth_at {
            Some(t) => now.saturating_duration_since(t) <= PRIVILEGED_REAUTH_WINDOW,
            None => false,
        }
    }
}

#[derive(Default)]
pub struct SessionManager { inner: Mutex<Vec<Session>> }

impl SessionManager {
    pub fn new() -> Self { Self::default() }

    pub fn create(&self, user_id: String, username: String, role: Role, window_label: String) -> Session {
        let id = Uuid::new_v4().to_string();
        let now = Instant::now();
        let session = Session {
            id: id.clone(), user_id, username, role, window_label,
            created: now, last_used: now, privileged_reauth_at: None,
        };
        self.inner.lock().unwrap().push(session.clone());
        session
    }

    pub fn touch(&self, session_id: &str, window_label: &str) -> Result<Session> {
        let mut guard = self.inner.lock().unwrap();
        let now = Instant::now();
        let mut to_return: Option<Session> = None;
        guard.retain(|s| {
            now.saturating_duration_since(s.created) <= ABSOLUTE_TTL
                && now.saturating_duration_since(s.last_used) <= IDLE_TIMEOUT
        });
        if let Some(s) = guard.iter_mut().find(|s| s.id == session_id) {
            if s.window_label != window_label { return Err(Error::NotAuthorised); }
            s.last_used = now;
            to_return = Some(s.clone());
        }
        to_return.ok_or(Error::SessionInvalid)
    }

    pub fn mark_privileged(&self, session_id: &str) -> Result<()> {
        let mut guard = self.inner.lock().unwrap();
        let s = guard.iter_mut().find(|s| s.id == session_id).ok_or(Error::SessionInvalid)?;
        s.privileged_reauth_at = Some(Instant::now());
        Ok(())
    }

    pub fn require_privileged(&self, session_id: &str) -> Result<()> {
        let guard = self.inner.lock().unwrap();
        let s = guard.iter().find(|s| s.id == session_id).ok_or(Error::SessionInvalid)?;
        if s.is_privileged_fresh(Instant::now()) { Ok(()) } else { Err(Error::PrivilegedReauthRequired) }
    }

    pub fn invalidate(&self, session_id: &str) {
        let mut guard = self.inner.lock().unwrap();
        guard.retain(|s| s.id != session_id);
    }

    pub fn invalidate_user(&self, user_id: &str) {
        let mut guard = self.inner.lock().unwrap();
        guard.retain(|s| s.user_id != user_id);
    }

    pub fn count(&self) -> usize { self.inner.lock().unwrap().len() }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthOutcome {
    pub user_id: String,
    pub username: String,
    pub role: Role,
    pub mfa_required: bool,
}

pub trait AuthProvider: Send + Sync {
    fn authenticate(&self, username: &str, password: &mut String) -> Result<AuthOutcome>;
    fn verify_mfa(&self, user_id: &str, code: &str, unix_secs: u64) -> Result<()>;
    fn has_mfa(&self, user_id: &str) -> Result<bool>;
}
