//! Authentication commands exposed to the frontend.

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State, Window, WebviewUrl, WebviewWindowBuilder};

use super::guard;
use crate::audit::ev;
use crate::auth::{self, check_password_policy, hash_password, verify_password, verify_totp};
use crate::error::{Error, Result};
use crate::rbac::Role;
use crate::storage::{keychain, wrap_secret};
use crate::AppState;

#[derive(Debug, Serialize)]
pub struct LoginOk {
    pub session_id: String,
    pub username: String,
    pub role: Role,
    pub must_change_password: bool,
}

#[derive(Debug, Deserialize)]
pub struct LoginReq {
    pub username: String,
    pub password: String,
    #[serde(default)] pub totp: Option<String>,
}

#[tauri::command]
pub async fn bootstrap_required(state: State<'_, AppState>) -> Result<bool> {
    Ok(!state.db.any_user()?)
}

#[derive(Debug, Deserialize)]
pub struct BootstrapReq {
    pub username: String,
    pub password: String,
    pub enable_mfa: bool,
}

#[derive(Debug, Serialize)]
pub struct BootstrapOk {
    pub user_id: String,
    pub totp_provisioning_uri: Option<String>,
    pub totp_recovery_note: String,
}

#[tauri::command]
pub async fn bootstrap_create_root_admin(state: State<'_, AppState>, req: BootstrapReq) -> Result<BootstrapOk> {
    if state.db.any_user()? { return Err(Error::BootstrapComplete); }
    check_password_policy(&req.password, &req.username)?;
    let mut plain = req.password;
    let phc = hash_password(&mut plain)?;
    let uid = state.db.create_user(&req.username, Role::RootAdmin, &phc, false, req.enable_mfa)?;

    let master = keychain::create_master_key()?;

    let mut provisioning: Option<String> = None;
    if req.enable_mfa {
        let secret_b32 = auth::generate_totp_secret();
        let wrapped = wrap_secret(&master, secret_b32.as_bytes())?;
        state.db.set_totp(&uid, Some(&wrapped), true)?;
        provisioning = Some(auth::totp_provisioning_uri("J14-PCCL", &req.username, &secret_b32));
    }

    let mut e = ev("bootstrap_root_admin", "ok");
    e.actor_user_id = Some(uid.clone());
    e.actor_username = Some(req.username.clone());
    state.audit.append(e)?;

    Ok(BootstrapOk {
        user_id: uid,
        totp_provisioning_uri: provisioning,
        totp_recovery_note: "Store the TOTP secret or recovery info offline. Losing both the password and MFA device without a second Root Admin requires break-glass recovery (see ADMIN-OPERATIONS.md §6).".into(),
    })
}

#[tauri::command]
pub async fn login(app: AppHandle, state: State<'_, AppState>, window: Window, req: LoginReq) -> Result<LoginOk> {
    if window.label() != "login" { return Err(Error::NotAuthorised); }

    let user = state.db.find_by_username(&req.username)?.ok_or(Error::AuthFailed)?;

    let mut plain = req.password;
    let ok = verify_password(&mut plain, &user.password_phc)?;
    if !ok {
        let mut e = ev("login_failure", "denied");
        e.actor_username = Some(req.username.clone());
        state.audit.append(e)?;
        return Err(Error::AuthFailed);
    }

    if user.totp_required {
        let code = req.totp.clone().ok_or(Error::MfaRequired)?;
        let master = keychain::load_master_key()?;
        let wrapped = user.totp_wrapped.as_ref().ok_or(Error::MfaInvalid)?;
        let seed_bytes = crate::storage::unwrap_secret(&master, wrapped)?;
        let seed_b32 = std::str::from_utf8(&seed_bytes).map_err(|_| Error::Crypto("totp_seed_utf8"))?;
        if !verify_totp(seed_b32, &code, now_unix())? {
            let mut e = ev("mfa_failure", "denied");
            e.actor_user_id = Some(user.id.clone());
            e.actor_username = Some(user.username.clone());
            state.audit.append(e)?;
            return Err(Error::MfaInvalid);
        }
    }

    let session = state.sessions.create(user.id.clone(), user.username.clone(), user.role, "shell".into());

    if app.get_webview_window("shell").is_none() {
        let url = format!("src/shell.html?session={}", session.id);
        WebviewWindowBuilder::new(&app, "shell", WebviewUrl::App(url.into()))
            .title("J14 Pre-Commercial Control Layer")
            .inner_size(1100.0, 780.0)
            .resizable(true).center().visible(true)
            .build().map_err(|_| Error::Internal("shell_window"))?;
    }
    let _ = window.close();

    let mut e = ev("login_success", "ok");
    e.actor_user_id = Some(user.id.clone());
    e.actor_username = Some(user.username.clone());
    state.audit.append(e)?;

    Ok(LoginOk {
        session_id: session.id,
        username: user.username,
        role: user.role,
        must_change_password: user.must_change_password,
    })
}

#[tauri::command]
pub async fn logout(app: AppHandle, state: State<'_, AppState>, session_id: String) -> Result<()> {
    state.sessions.invalidate(&session_id);
    let mut e = ev("logout", "ok");
    e.subject = Some(session_id);
    state.audit.append(e)?;

    if app.get_webview_window("login").is_none() {
        WebviewWindowBuilder::new(&app, "login", WebviewUrl::App("index.html".into()))
            .title("J14 Pre-Commercial Control Layer")
            .inner_size(520.0, 640.0)
            .resizable(false).center().visible(true)
            .build().map_err(|_| Error::Internal("login_window"))?;
    }

    let all_labels: Vec<String> = app.webview_windows().keys()
        .filter(|l| l.as_str() != "login").cloned().collect();
    for label in all_labels {
        if let Some(w) = app.get_webview_window(&label) { let _ = w.close(); }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct PrivilegedReauthReq {
    pub session_id: String,
    pub password: String,
    #[serde(default)] pub totp: Option<String>,
}

#[tauri::command]
pub async fn privileged_reauth(state: State<'_, AppState>, window: Window, req: PrivilegedReauthReq) -> Result<()> {
    let sess = guard(&state, &window, &req.session_id)?;
    let user = state.db.find_by_id(&sess.user_id)?.ok_or(Error::SessionInvalid)?;

    let mut plain = req.password;
    if !verify_password(&mut plain, &user.password_phc)? {
        let mut e = ev("privileged_reauth", "denied");
        e.actor_user_id = Some(user.id.clone());
        state.audit.append(e)?;
        return Err(Error::AuthFailed);
    }
    if user.totp_required {
        let code = req.totp.ok_or(Error::MfaRequired)?;
        let master = keychain::load_master_key()?;
        let wrapped = user.totp_wrapped.ok_or(Error::MfaInvalid)?;
        let seed_bytes = crate::storage::unwrap_secret(&master, &wrapped)?;
        let seed_b32 = std::str::from_utf8(&seed_bytes).map_err(|_| Error::Crypto("totp_seed_utf8"))?;
        if !verify_totp(seed_b32, &code, now_unix())? { return Err(Error::MfaInvalid); }
    }
    state.sessions.mark_privileged(&req.session_id)?;
    let mut e = ev("privileged_reauth", "ok");
    e.actor_user_id = Some(user.id.clone());
    state.audit.append(e)?;
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordReq {
    pub session_id: String,
    pub current_password: String,
    pub new_password: String,
}

#[tauri::command]
pub async fn change_password(state: State<'_, AppState>, window: Window, req: ChangePasswordReq) -> Result<()> {
    let sess = guard(&state, &window, &req.session_id)?;
    let user = state.db.find_by_id(&sess.user_id)?.ok_or(Error::SessionInvalid)?;

    let mut current = req.current_password;
    if !verify_password(&mut current, &user.password_phc)? { return Err(Error::AuthFailed); }
    check_password_policy(&req.new_password, &user.username)?;
    let mut new = req.new_password;
    let phc = hash_password(&mut new)?;
    state.db.set_password(&user.id, &phc, false)?;

    let mut e = ev("password_changed", "ok");
    e.actor_user_id = Some(user.id.clone());
    state.audit.append(e)?;
    Ok(())
}

#[tauri::command]
pub async fn who_am_i(state: State<'_, AppState>, window: Window, session_id: String) -> Result<LoginOk> {
    let sess = guard(&state, &window, &session_id)?;
    let u = state.db.find_by_id(&sess.user_id)?.ok_or(Error::SessionInvalid)?;
    Ok(LoginOk {
        session_id, username: u.username, role: u.role,
        must_change_password: u.must_change_password,
    })
}

fn now_unix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
