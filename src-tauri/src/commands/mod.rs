pub mod auth_cmd;
pub mod launcher_cmd;
pub mod admin_cmd;
pub mod publish_cmd;

use crate::auth::Session;
use crate::error::{Error, Result};
use crate::AppState;
use tauri::{State, Window};

/// Centralised guard: touches the session (enforcing idle/absolute TTL) and binds
/// it to the caller's window. Returns the live Session on success.
pub(crate) fn guard(state: &State<'_, AppState>, window: &Window, session_id: &str) -> Result<Session> {
    if session_id.is_empty() { return Err(Error::SessionInvalid); }
    state.sessions.touch(session_id, window.label())
}

pub(crate) fn guard_privileged(state: &State<'_, AppState>, session_id: &str) -> Result<()> {
    state.sessions.require_privileged(session_id)
}
