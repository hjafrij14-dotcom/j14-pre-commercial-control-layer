//! Admin console commands. Every command requires a valid session bound to the
//! admin window, the RootAdmin role via rbac::Engine, a privileged re-auth
//! within the last 5 minutes, and writes an audit entry.

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State, Window, WebviewUrl, WebviewWindowBuilder};

use super::{guard, guard_privileged};
use crate::audit::{ev, AuditEvent};
use crate::auth::{check_password_policy, hash_password};
use crate::error::{Error, Result};
use crate::rbac::{ent, Role};
use crate::AppState;

#[derive(Debug, Serialize)]
pub struct UserDto {
    pub id: String,
    pub username: String,
    pub role: Role,
    pub must_change_password: bool,
    pub totp_required: bool,
}

#[tauri::command]
pub async fn open_admin_console(app: AppHandle, state: State<'_, AppState>, window: Window, session_id: String) -> Result<()> {
    let sess = guard(&state, &window, &session_id)?;
    state.rbac.authorize(sess.role, ent::ADMIN_CONSOLE)?;
    if app.get_webview_window("admin").is_none() {
        let url = format!("src/shell.html?session={}#admin", sess.id);
        WebviewWindowBuilder::new(&app, "admin", WebviewUrl::App(url.into()))
            .title("J14 · Admin")
            .inner_size(1000.0, 720.0)
            .resizable(true).center()
            .build().map_err(|_| Error::Internal("admin_window"))?;
    }
    Ok(())
}

#[tauri::command]
pub async fn admin_list_users(state: State<'_, AppState>, window: Window, session_id: String) -> Result<Vec<UserDto>> {
    let sess = guard(&state, &window, &session_id)?;
    state.rbac.authorize(sess.role, ent::ADMIN_USERS)?;
    Ok(state.db.list_users()?.into_iter().map(|u| UserDto {
        id: u.id, username: u.username, role: u.role,
        must_change_password: u.must_change_password, totp_required: u.totp_required,
    }).collect())
}

#[derive(Debug, Deserialize)]
pub struct CreateUserReq {
    pub session_id: String,
    pub username: String,
    pub role: Role,
    pub temporary_password: String,
    pub require_mfa: bool,
}

#[tauri::command]
pub async fn admin_create_user(state: State<'_, AppState>, window: Window, req: CreateUserReq) -> Result<String> {
    let sess = guard(&state, &window, &req.session_id)?;
    state.rbac.authorize(sess.role, ent::ADMIN_USERS)?;
    guard_privileged(&state, &req.session_id)?;
    check_password_policy(&req.temporary_password, &req.username)?;
    let mut plain = req.temporary_password;
    let phc = hash_password(&mut plain)?;
    let uid = state.db.create_user(&req.username, req.role, &phc, true, req.require_mfa)?;
    let mut e = ev("user_created", "ok");
    e.actor_user_id = Some(sess.user_id.clone());
    e.subject = Some(uid.clone());
    e.detail = Some(format!("role={}", req.role.as_str()));
    state.audit.append(e)?;
    Ok(uid)
}

#[derive(Debug, Deserialize)]
pub struct ChangeRoleReq {
    pub session_id: String,
    pub target_user_id: String,
    pub new_role: Role,
}

#[tauri::command]
pub async fn admin_change_role(state: State<'_, AppState>, window: Window, req: ChangeRoleReq) -> Result<()> {
    let sess = guard(&state, &window, &req.session_id)?;
    state.rbac.authorize(sess.role, ent::ADMIN_USERS)?;
    guard_privileged(&state, &req.session_id)?;

    let target = state.db.find_by_id(&req.target_user_id)?.ok_or(Error::BadInput("unknown_user"))?;
    if target.role == Role::RootAdmin && req.new_role != Role::RootAdmin
        && state.db.count_role(Role::RootAdmin)? <= 1 {
        return Err(Error::LastRootAdmin);
    }
    state.db.set_role(&req.target_user_id, req.new_role)?;
    state.sessions.invalidate_user(&req.target_user_id);
    let mut e = ev("user_role_changed", "ok");
    e.actor_user_id = Some(sess.user_id.clone());
    e.subject = Some(req.target_user_id.clone());
    e.detail = Some(format!("from={} to={}", target.role.as_str(), req.new_role.as_str()));
    state.audit.append(e)?;
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordReq {
    pub session_id: String,
    pub target_user_id: String,
    pub temporary_password: String,
}

#[tauri::command]
pub async fn admin_reset_password(state: State<'_, AppState>, window: Window, req: ResetPasswordReq) -> Result<()> {
    let sess = guard(&state, &window, &req.session_id)?;
    state.rbac.authorize(sess.role, ent::ADMIN_USERS)?;
    guard_privileged(&state, &req.session_id)?;
    let target = state.db.find_by_id(&req.target_user_id)?.ok_or(Error::BadInput("unknown_user"))?;
    check_password_policy(&req.temporary_password, &target.username)?;
    let mut plain = req.temporary_password;
    let phc = hash_password(&mut plain)?;
    state.db.set_password(&target.id, &phc, true)?;
    state.sessions.invalidate_user(&target.id);
    let mut e = ev("user_password_reset", "ok");
    e.actor_user_id = Some(sess.user_id.clone());
    e.subject = Some(target.id);
    state.audit.append(e)?;
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct DeleteUserReq {
    pub session_id: String,
    pub target_user_id: String,
}

#[tauri::command]
pub async fn admin_delete_user(state: State<'_, AppState>, window: Window, req: DeleteUserReq) -> Result<()> {
    let sess = guard(&state, &window, &req.session_id)?;
    state.rbac.authorize(sess.role, ent::ADMIN_USERS)?;
    guard_privileged(&state, &req.session_id)?;
    let target = state.db.find_by_id(&req.target_user_id)?.ok_or(Error::BadInput("unknown_user"))?;
    if target.role == Role::RootAdmin && state.db.count_role(Role::RootAdmin)? <= 1 {
        return Err(Error::LastRootAdmin);
    }
    state.db.delete_user(&target.id)?;
    state.sessions.invalidate_user(&target.id);
    let mut e = ev("user_deleted", "ok");
    e.actor_user_id = Some(sess.user_id.clone());
    e.subject = Some(target.id);
    state.audit.append(e)?;
    Ok(())
}

#[tauri::command]
pub async fn admin_audit_tail(state: State<'_, AppState>, window: Window, session_id: String, n: usize) -> Result<Vec<AuditEvent>> {
    let sess = guard(&state, &window, &session_id)?;
    state.rbac.authorize(sess.role, ent::ADMIN_AUDIT_READ)?;
    state.audit.tail(n.min(1000))
}

#[tauri::command]
pub async fn admin_audit_verify(state: State<'_, AppState>, window: Window, session_id: String) -> Result<()> {
    let sess = guard(&state, &window, &session_id)?;
    state.rbac.authorize(sess.role, ent::ADMIN_AUDIT_READ)?;
    state.audit.verify()
}
