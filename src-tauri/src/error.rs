//! Unified error type. Errors serialise to the frontend as `{ code, message }`.

use serde::{Serialize, Serializer};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("authentication failed")]
    AuthFailed,
    #[error("mfa required")]
    MfaRequired,
    #[error("mfa invalid")]
    MfaInvalid,
    #[error("session not found or expired")]
    SessionInvalid,
    #[error("session idle timeout")]
    SessionIdleTimeout,
    #[error("privileged re-authentication required")]
    PrivilegedReauthRequired,
    #[error("not authorised")]
    NotAuthorised,
    #[error("module not found")]
    ModuleNotFound,
    #[error("module not permitted for role")]
    ModuleNotPermitted,
    #[error("password policy violation: {0}")]
    PasswordPolicy(&'static str),
    #[error("bootstrap required")]
    BootstrapRequired,
    #[error("bootstrap already complete")]
    BootstrapComplete,
    #[error("at least one root admin must exist")]
    LastRootAdmin,
    #[error("integrity check failed")]
    Integrity,
    #[error("master key missing from OS keychain; break-glass recovery required")]
    MasterKeyMissing,
    #[error("io error")]
    Io(#[from] std::io::Error),
    #[error("db error")]
    Db(#[from] rusqlite::Error),
    #[error("keychain error")]
    Keyring(#[from] keyring::Error),
    #[error("crypto error: {0}")]
    Crypto(&'static str),
    #[error("argon2 error: {0}")]
    Argon2(&'static str),
    #[error("invalid input: {0}")]
    BadInput(&'static str),
    #[error("internal error: {0}")]
    Internal(&'static str),
}

impl Serialize for Error {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("Error", 2)?;
        st.serialize_field("code", self.code())?;
        st.serialize_field("message", &self.to_string())?;
        st.end()
    }
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::AuthFailed => "auth_failed",
            Self::MfaRequired => "mfa_required",
            Self::MfaInvalid => "mfa_invalid",
            Self::SessionInvalid => "session_invalid",
            Self::SessionIdleTimeout => "session_idle_timeout",
            Self::PrivilegedReauthRequired => "privileged_reauth_required",
            Self::NotAuthorised => "not_authorised",
            Self::ModuleNotFound => "module_not_found",
            Self::ModuleNotPermitted => "module_not_permitted",
            Self::PasswordPolicy(_) => "password_policy",
            Self::BootstrapRequired => "bootstrap_required",
            Self::BootstrapComplete => "bootstrap_complete",
            Self::LastRootAdmin => "last_root_admin",
            Self::Integrity => "integrity",
            Self::MasterKeyMissing => "master_key_missing",
            Self::Io(_) => "io",
            Self::Db(_) => "db",
            Self::Keyring(_) => "keyring",
            Self::Crypto(_) => "crypto",
            Self::Argon2(_) => "argon2",
            Self::BadInput(_) => "bad_input",
            Self::Internal(_) => "internal",
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
