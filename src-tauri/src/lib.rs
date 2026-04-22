//! J14 Pre-Commercial Control Layer — application entry point.

pub mod audit;
pub mod auth;
pub mod commands;
pub mod error;
pub mod modules;
pub mod rbac;
pub mod storage;

use std::path::PathBuf;
use tauri::Manager;

pub struct AppState {
    pub db: storage::Db,
    pub audit: audit::AuditLog,
    pub sessions: auth::SessionManager,
    pub rbac: rbac::Engine,
    pub modules: modules::Registry,
    pub data_dir: PathBuf,
}

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .compact()
        .init();

    tauri::Builder::default()
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut p = std::fs::metadata(&data_dir)?.permissions();
                p.set_mode(0o700);
                let _ = std::fs::set_permissions(&data_dir, p);
            }

            let db = storage::Db::open(&data_dir.join("pccl.db"))?;
            let audit = audit::AuditLog::open(&data_dir.join("audit.log"))?;

            let modules_dir = app
                .path()
                .resolve("modules", tauri::path::BaseDirectory::Resource)
                .unwrap_or_else(|_| PathBuf::from("modules"));
            let registry = if modules_dir.exists() {
                modules::Registry::load_from_dir(&modules_dir)?
            } else {
                modules::Registry::built_in_demo()
            };

            app.manage(AppState {
                db, audit,
                sessions: auth::SessionManager::new(),
                rbac: rbac::Engine::default(),
                modules: registry,
                data_dir,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::auth_cmd::bootstrap_required,
            commands::auth_cmd::bootstrap_create_root_admin,
            commands::auth_cmd::login,
            commands::auth_cmd::logout,
            commands::auth_cmd::privileged_reauth,
            commands::auth_cmd::change_password,
            commands::auth_cmd::who_am_i,
            commands::launcher_cmd::list_launchable_modules,
            commands::launcher_cmd::launch_module,
            commands::admin_cmd::open_admin_console,
            commands::admin_cmd::admin_list_users,
            commands::admin_cmd::admin_create_user,
            commands::admin_cmd::admin_change_role,
            commands::admin_cmd::admin_reset_password,
            commands::admin_cmd::admin_delete_user,
            commands::admin_cmd::admin_audit_tail,
            commands::admin_cmd::admin_audit_verify,
            commands::publish_cmd::open_publish_console,
            commands::publish_cmd::publish_list_pending,
            commands::publish_cmd::publish_item,
        ])
        .run(tauri::generate_context!())
        .expect("error while running J14 Pre-Commercial Control Layer");
}
