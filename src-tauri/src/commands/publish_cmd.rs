//! Controlled publish workflow for Super User. Root Admin approves out-of-band
//! via `j14-pccl-cli approve` (writes a signed manifest); Super User can then
//! publish the already-approved item.

use serde::{Deserialize, Serialize};
use std::path::Path;
use tauri::{AppHandle, Manager, State, Window, WebviewUrl, WebviewWindowBuilder};

use super::{guard, guard_privileged};
use crate::audit::ev;
use crate::error::{Error, Result};
use crate::rbac::ent;
use crate::AppState;

#[derive(Debug, Serialize)]
pub struct PendingItem {
    pub id: String,
    pub title: String,
    pub approved_by: String,
    pub approved_at: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct ApprovalManifest {
    id: String,
    title: String,
    approved_by: String,
    approved_at: String,
    sig_hex: String,
}

#[tauri::command]
pub async fn open_publish_console(app: AppHandle, state: State<'_, AppState>, window: Window, session_id: String) -> Result<()> {
    let sess = guard(&state, &window, &session_id)?;
    state.rbac.authorize(sess.role, ent::PUBLISH)?;
    if app.get_webview_window("publish").is_none() {
        let url = format!("src/shell.html?session={}#publish", sess.id);
        WebviewWindowBuilder::new(&app, "publish", WebviewUrl::App(url.into()))
            .title("J14 · Publish")
            .inner_size(900.0, 640.0)
            .resizable(true).center()
            .build().map_err(|_| Error::Internal("publish_window"))?;
    }
    Ok(())
}

#[tauri::command]
pub async fn publish_list_pending(state: State<'_, AppState>, window: Window, session_id: String) -> Result<Vec<PendingItem>> {
    let sess = guard(&state, &window, &session_id)?;
    state.rbac.authorize(sess.role, ent::PUBLISH)?;
    let root = state.data_dir.join("staging");
    let mut out = Vec::new();
    if !root.exists() { return Ok(out); }
    for entry in std::fs::read_dir(&root)? {
        let entry = entry?;
        let p = entry.path();
        if !p.is_dir() { continue; }
        let manifest = p.join("approval.json");
        if !manifest.exists() { continue; }
        if let Ok(text) = std::fs::read_to_string(&manifest) {
            if let Ok(m) = serde_json::from_str::<ApprovalManifest>(&text) {
                out.push(PendingItem { id: m.id, title: m.title, approved_by: m.approved_by, approved_at: m.approved_at });
            }
        }
    }
    out.sort_by(|a, b| a.approved_at.cmp(&b.approved_at));
    Ok(out)
}

#[derive(Debug, Deserialize)]
pub struct PublishReq {
    pub session_id: String,
    pub item_id: String,
}

#[tauri::command]
pub async fn publish_item(state: State<'_, AppState>, window: Window, req: PublishReq) -> Result<()> {
    let sess = guard(&state, &window, &req.session_id)?;
    state.rbac.authorize(sess.role, ent::PUBLISH)?;
    guard_privileged(&state, &req.session_id)?;

    let staging = state.data_dir.join("staging").join(&req.item_id);
    let published = state.data_dir.join("published").join(&req.item_id);
    if !staging.exists() { return Err(Error::BadInput("staging_missing")); }
    let manifest_path = staging.join("approval.json");
    let text = std::fs::read_to_string(&manifest_path)?;
    let manifest: ApprovalManifest = serde_json::from_str(&text).map_err(|_| Error::Internal("approval_manifest_parse"))?;

    let master = crate::storage::keychain::load_master_key()?;
    if !verify_approval(&master, &manifest) {
        let mut e = ev("publish", "denied");
        e.actor_user_id = Some(sess.user_id.clone());
        e.subject = Some(manifest.id.clone());
        e.detail = Some("signature_invalid".into());
        state.audit.append(e)?;
        return Err(Error::NotAuthorised);
    }

    let tmp = state.data_dir.join("published").join(format!("{}.tmp", req.item_id));
    if tmp.exists() { std::fs::remove_dir_all(&tmp)?; }
    copy_dir(&staging, &tmp)?;
    if published.exists() { std::fs::remove_dir_all(&published)?; }
    std::fs::rename(&tmp, &published)?;

    let mut e = ev("publish", "ok");
    e.actor_user_id = Some(sess.user_id.clone());
    e.subject = Some(manifest.id.clone());
    state.audit.append(e)?;
    Ok(())
}

fn verify_approval(master: &[u8; 32], m: &ApprovalManifest) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let canonical = format!("{}|{}|{}|{}", m.id, m.title, m.approved_by, m.approved_at);
    let mut mac = HmacSha256::new_from_slice(master).expect("mac key");
    mac.update(canonical.as_bytes());
    let expected = mac.finalize().into_bytes();
    let sig = match hex_decode(&m.sig_hex) { Some(s) => s, None => return false };
    use subtle::ConstantTimeEq;
    sig.ct_eq(&expected[..]).into()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 { return None; }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() { copy_dir(&from, &to)?; } else { std::fs::copy(&from, &to)?; }
    }
    Ok(())
}
