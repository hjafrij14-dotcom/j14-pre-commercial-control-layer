//! Module launcher. Backend enforces session + RBAC + module policy before any
//! window is opened.

use serde::Serialize;
use tauri::{AppHandle, Manager, State, Window, WebviewUrl, WebviewWindowBuilder};

use super::guard;
use crate::audit::ev;
use crate::error::{Error, Result};
use crate::modules::Module;
use crate::rbac::Role;
use crate::AppState;

#[derive(Debug, Serialize)]
pub struct LauncherItem {
    pub id: String,
    pub display_name: String,
    pub user_preview: bool,
    pub restricted: bool,
}

impl From<&Module> for LauncherItem {
    fn from(m: &Module) -> Self {
        Self {
            id: m.id.clone(),
            display_name: m.display_name.clone(),
            user_preview: m.user_preview,
            restricted: m.restricted,
        }
    }
}

#[tauri::command]
pub async fn list_launchable_modules(state: State<'_, AppState>, window: Window, session_id: String) -> Result<Vec<LauncherItem>> {
    let sess = guard(&state, &window, &session_id)?;
    Ok(state.modules.list_for_role(sess.role).iter().map(|m| LauncherItem::from(*m)).collect())
}

#[tauri::command]
pub async fn launch_module(app: AppHandle, state: State<'_, AppState>, window: Window, session_id: String, module_id: String) -> Result<String> {
    let sess = guard(&state, &window, &session_id)?;

    let module = state.modules.get(&module_id).cloned().ok_or(Error::ModuleNotFound)?;
    state.rbac.authorize(sess.role, &module.required_entitlement)?;
    let entry = state.modules.resolve_entry(&module_id, sess.role)?;

    let label = format!("module-{}", module.id);
    if app.get_webview_window(&label).is_some() {
        let mut e = ev("module_launch", "duplicate");
        e.actor_user_id = Some(sess.user_id.clone());
        e.subject = Some(module.id.clone());
        let _ = state.audit.append(e);
        return Ok(label);
    }

    let url = WebviewUrl::App(entry.into());
    let mut builder = WebviewWindowBuilder::new(&app, &label, url)
        .title(format!("J14 · {}", module.display_name))
        .inner_size(1100.0, 780.0)
        .resizable(true).center().visible(true);

    if sess.role == Role::User {
        builder = builder.initialization_script(WATERMARK_JS);
    }

    let _w = builder.build().map_err(|_| Error::Internal("module_window"))?;

    let mut e = ev("module_launch", "ok");
    e.actor_user_id = Some(sess.user_id.clone());
    e.actor_username = Some(sess.username.clone());
    e.subject = Some(module.id.clone());
    e.detail = Some(format!("role={}", sess.role.as_str()));
    state.audit.append(e)?;
    Ok(label)
}

const WATERMARK_JS: &str = r#"
(function(){
  function install(){
    try {
      if (document.getElementById('__j14_watermark')) return;
      var d = document.createElement('div');
      d.id = '__j14_watermark';
      d.style.cssText = [
        'position:fixed','inset:0','pointer-events:none','z-index:2147483647',
        'background-image:repeating-linear-gradient(-30deg, rgba(255,255,255,0.08) 0 2px, transparent 2px 140px)',
        'mix-blend-mode:difference'
      ].join(';');
      var t = document.createElement('div');
      t.style.cssText = [
        'position:fixed','inset:0','display:flex','align-items:center','justify-content:center',
        'font:600 14px/1.3 system-ui,sans-serif','color:rgba(255,255,255,0.25)',
        'transform:rotate(-30deg)','pointer-events:none','user-select:none'
      ].join(';');
      t.textContent = 'J14 PRE-COMMERCIAL PREVIEW — NOT FOR REDISTRIBUTION';
      d.appendChild(t);
      (document.body || document.documentElement).appendChild(d);
      document.addEventListener('contextmenu', function(e){ e.preventDefault(); }, true);
      document.addEventListener('dragstart', function(e){ e.preventDefault(); }, true);
      document.addEventListener('copy', function(e){ e.preventDefault(); }, true);
    } catch(_) {}
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', install);
  } else { install(); }
})();
"#;
