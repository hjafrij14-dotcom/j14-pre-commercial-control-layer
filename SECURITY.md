# SECURITY.md — J14 Pre-Commercial Control Layer

## Threat model

**In scope:** a locally authenticated user attempting to exceed their role; a local
unauthenticated attacker with read access to the app data directory; a misconfigured
module trying to call privileged commands; replay/expired session reuse; tampering with
the on-disk audit log.

**Out of scope:** an attacker with root/Administrator access at the OS level; screen
capture / photographing the screen. Watermarks deter casual leaks but do not prevent
copying. The primary mitigation is **minimising what is delivered to restricted roles**.

## Enforced guarantees

### Deny-by-default RBAC
`rbac::Engine::authorize(role, entitlement)` requires the role to hold a matching
entitlement entry. No wildcard inheritance. Empty entitlement set denies all actions.

### Backend-enforced launch control
Launching a module goes through `launcher::launch_module`, which validates the session
(existence, expiry, idle timeout, window binding), resolves the caller's role and
entitlements, looks up module policy (required entitlement, allowed roles, restricted
flag), opens a new webview with the `module` capability file and an injected watermark
for User role, and writes an audit entry (success or denial). Frontend-side checks are
decorative only.

### Capability isolation
Four capability files live in `src-tauri/capabilities/`, each scoped to specific window
labels:
- `default.json` — login window; auth commands only. No filesystem, no shell, no
  window-create.
- `shell.json` — post-auth shell. Adds window-close for the shell and module-* labels.
- `admin.json` — admin console window only (label=admin).
- `publish.json` — Super User publish window only (label=publish).

### Password storage
Argon2id with parameters `m_cost = 65536 KiB, t_cost = 3, p_cost = 4`, encoded in PHC
format. Plaintext passwords are zeroised immediately after hash/verify.
`subtle::ConstantTimeEq` is used for short fixed-length secret comparisons (TOTP codes).

### TOTP MFA
RFC 6238 with SHA-1, 30-second period, 6 digits, ±1 step tolerance. Secrets are
160-bit, generated from the OS CSPRNG. Seeds are AES-256-GCM encrypted at rest using a
master key stored in the OS keychain. MFA is required for Root Admin by default.

### Master key and secrets
A 256-bit random master key is created at bootstrap (never regenerated silently; the
load path errors with `MasterKeyMissing` if the keychain entry is absent) and stored
via the `keyring` crate (Keychain on macOS, Credential Manager on Windows, libsecret on
Linux). Long-lived app secrets are AES-256-GCM wrapped with a per-record nonce. No
plaintext secrets are written to disk by the app.

### Sessions
256-bit random session ID, bound to the creating window label. Idle timeout: 15
minutes. Absolute TTL: 8 hours. Privileged actions (user/role/destination/publish/audit
write) require a `privileged_reauth` within the last 5 minutes.

### Audit log
Append-only JSONL at `$APP_DATA/audit.log`. Each entry contains `prev_hash` (hex-SHA-256
of the previous canonical line). Integrity is verified on every startup. Genesis entry
has `prev_hash = 0…0`. Events logged: login success/failure, MFA challenge, session
expired, privileged reauth, module launch (allowed/denied), publish request/approval,
user create/delete, role change.

### Preview-only Restricted mode (User role)
The User role's launcher lists only modules with `user_preview: true`. For those
modules the backend serves the `preview_entry` path, not the full `entry`. A
non-removable DOM watermark is injected on page load. Export/save/print are absent
from the module capability for User role; drag-out and contextual copy are disabled
via an `on_page_load` hook.

## What this app deliberately does NOT do

Does not prevent screen capture / photography / filming. Does not protect against an
OS-level privileged attacker. Does not ship an auto-updater wired to a real server —
updater stub is included but disabled by default; enabling requires signed update
infrastructure (see `RELEASE-HARDENING.md`). Does not ship persistent offline crypto
keys with the binary.

## Vulnerability reporting

Report to `security@` (configure in your distribution). Please include reproduction
steps and do not disclose publicly before a fix is available.
