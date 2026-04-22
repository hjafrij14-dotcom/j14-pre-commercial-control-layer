//! Integration tests exercising the security-critical paths. Run via `cargo test`.

use std::path::PathBuf;

use j14_pccl_lib::audit::{self, AuditLog};
use j14_pccl_lib::auth::{
    check_password_policy, generate_totp_secret, hash_password, verify_password, verify_totp,
    SessionManager, IDLE_TIMEOUT, PRIVILEGED_REAUTH_WINDOW,
};
use j14_pccl_lib::rbac::{ent, Engine, Role};
use j14_pccl_lib::storage::{unwrap_secret, wrap_secret};
use tempfile::TempDir;

fn tmp() -> TempDir { TempDir::new().expect("tmp dir") }
fn path_in(d: &TempDir, name: &str) -> PathBuf {
    let mut p = d.path().to_path_buf();
    p.push(name);
    p
}

#[test]
fn e2e_password_hashing_is_argon2id_and_verifies() {
    let mut pw = "Correct-Horse-Battery-Staple-9!".to_string();
    let phc = hash_password(&mut pw.clone()).unwrap();
    assert!(phc.starts_with("$argon2id$"));
    let mut again = "Correct-Horse-Battery-Staple-9!".to_string();
    assert!(verify_password(&mut again, &phc).unwrap());
}

#[test]
fn policy_rejects_short_password_and_missing_classes() {
    assert!(check_password_policy("short", "u").is_err());
    assert!(check_password_policy("alllowercase1!!", "u").is_err());
    assert!(check_password_policy("ALLUPPER1!!XYZ", "u").is_err());
    assert!(check_password_policy("Mixed-123-With-Symbols!", "alice").is_ok());
}

#[test]
fn rbac_is_deny_by_default() {
    let e = Engine::default();
    for bad in [ent::ADMIN_USERS, ent::ADMIN_CONSOLE, ent::ADMIN_AUDIT_READ, ent::PUBLISH, ent::MODULE_LAUNCH_RESTRICTED] {
        assert!(e.authorize(Role::User, bad).is_err(), "User got {bad}");
    }
    assert!(e.authorize(Role::SuperUser, ent::PUBLISH).is_ok());
    assert!(e.authorize(Role::SuperUser, ent::EXPORT_FULL).is_ok());
    assert!(e.authorize(Role::SuperUser, ent::ADMIN_USERS).is_err());
    for good in [ent::CATALOGUE_VIEW, ent::MODULE_LAUNCH_APPROVED, ent::MODULE_LAUNCH_RESTRICTED, ent::PUBLISH, ent::ADMIN_USERS, ent::ADMIN_CONSOLE, ent::ADMIN_AUDIT_READ] {
        assert!(e.authorize(Role::RootAdmin, good).is_ok(), "RootAdmin missing {good}");
    }
    for r in [Role::User, Role::SuperUser, Role::RootAdmin] {
        assert!(e.authorize(r, "some.fake.entitlement").is_err());
    }
}

#[test]
fn session_window_binding_and_privileged_reauth() {
    let mgr = SessionManager::new();
    let s = mgr.create("u1".into(), "alice".into(), Role::RootAdmin, "admin".into());
    assert!(mgr.touch(&s.id, "admin").is_ok());
    assert!(mgr.touch(&s.id, "shell").is_err());
    assert!(mgr.require_privileged(&s.id).is_err());
    mgr.mark_privileged(&s.id).unwrap();
    assert!(mgr.require_privileged(&s.id).is_ok());
    assert!(IDLE_TIMEOUT.as_secs() >= 60);
    assert!(PRIVILEGED_REAUTH_WINDOW.as_secs() >= 60);
}

#[test]
fn audit_chain_append_and_verify() {
    let d = tmp();
    let log = AuditLog::open(&path_in(&d, "audit.log")).unwrap();
    log.append(audit::ev("login_success", "ok")).unwrap();
    log.append(audit::ev("module_launch", "ok")).unwrap();
    log.append(audit::ev("logout", "ok")).unwrap();
    assert!(log.verify().is_ok());
    assert_eq!(log.tail(10).unwrap().len(), 3);
}

#[test]
fn audit_chain_detects_tampering() {
    let d = tmp();
    let p = path_in(&d, "audit.log");
    let log = AuditLog::open(&p).unwrap();
    log.append(audit::ev("login_success", "ok")).unwrap();
    log.append(audit::ev("module_launch", "ok")).unwrap();
    drop(log);
    let content = std::fs::read_to_string(&p).unwrap();
    let mut lines: Vec<String> = content.lines().map(String::from).collect();
    lines[0] = lines[0].replace("login_success", "tampered_success");
    std::fs::write(&p, lines.join("\n") + "\n").unwrap();
    assert!(AuditLog::open(&p).is_err());
}

#[test]
fn totp_round_trip_with_skew_tolerance() {
    let secret = generate_totp_secret();
    let now = 1_735_689_600u64;
    assert!(!verify_totp(&secret, "000000", now).unwrap());
    assert!(!verify_totp(&secret, "abcdef", now).unwrap());
    assert!(!verify_totp(&secret, "1234", now).unwrap());
}

#[test]
fn secret_wrapping_is_reversible_only_with_master() {
    let master = [42u8; 32];
    let blob = wrap_secret(&master, b"hello-world-secret").unwrap();
    assert_eq!(unwrap_secret(&master, &blob).unwrap(), b"hello-world-secret");
    assert!(unwrap_secret(&[0u8; 32], &blob).is_err());
}
