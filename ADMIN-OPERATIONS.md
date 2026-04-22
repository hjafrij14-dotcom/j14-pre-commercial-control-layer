# ADMIN-OPERATIONS.md

Day-2 runbook for Root Admins.

## 1. First-run bootstrap
Launch the app → bootstrap wizard detects empty user store. Wizard creates the master
key in the OS keychain (`service=j14-pccl, account=master-key`), prompts for the
initial Root Admin username + password (Argon2id-hashed), offers TOTP enrolment
(strongly recommended; enforced by default for Root Admin — shows a provisioning URI
once; scan or manually enter into an authenticator), and writes the genesis audit
entry. Aborting the wizard persists nothing; the next launch re-enters bootstrap.

## 2. Users and roles
**Admin → Users.** Create / reset password / change role / delete user. Every action
requires a privileged re-auth within the last 5 minutes and is audited. The backend
refuses to remove the last Root Admin (enforced in `rbac.rs`).

## 3. Destinations
**Admin → Destinations.** HTTPS endpoints only. Credentials are AES-256-GCM encrypted
with the master key before storage. Changes are privileged + audited.

## 4. Password policy
Enforced backend-side on every create/change:
- Minimum 12 characters
- At least one lower, upper, digit, symbol
- Must not contain the username

## 5. Session hygiene
- Idle timeout: 15 min (tunable via `config.json → session.idle_timeout_secs`, 60–1800)
- Absolute TTL: 8 hrs (`session.absolute_ttl_secs`)
- Privileged re-auth: 5 min (`session.privileged_reauth_secs`, 60–900)

## 6. TOTP recovery
A second Root Admin can reset via **Admin → Users → Reset MFA** (privileged). With no
second Root Admin: run `j14-pccl-cli recover --root-admin <username>` from the install
directory. Prompts for the OS user password (proof of OS-level authority), writes a
one-time reset token to `$APP_DATA/recovery.json`. The login window detects the token,
prompts for new credentials + fresh TOTP, and clears the token. The whole recovery is
audit-logged. Recovery requires OS-level login — it is not a backdoor around OS
protection.

## 7. Audit log
Location: `$APP_DATA/audit.log`. Do not edit — any modification breaks the hash chain
and triggers an integrity warning on next start. Export: **Admin → Audit → Export**
produces a signed bundle (HMAC-SHA-256 with the master key). The backend does not
delete audit entries; archive externally if the file grows.

## 8. Module registry
Approved modules live under `modules/<id>/` with a `module.json`:
```json
{
  "id": "demo-a",
  "display_name": "Demo A",
  "entry": "modules/demo-a/index.html",
  "preview_entry": "modules/demo-a/preview.html",
  "required_entitlement": "module.launch.approved",
  "roles": ["User", "SuperUser", "RootAdmin"],
  "user_preview": true,
  "restricted": false
}
```
Add a module: place files, add `module.json`, add an entitlement in `rbac.rs`, rebuild.
There is no runtime install-from-URL path.

## 9. Controlled publish (Super User)
Root Admin places approved artefacts under `staging/<publish_id>/` with an
`approval.json` signed by the master key (`j14-pccl-cli approve --id …`). Super User
opens the Publish window, sees approved items, clicks Publish → privileged re-auth →
backend verifies the approval signature, atomic-copies to `published/`, writes an
audit entry. Super User cannot approve; Root Admin cannot accidentally publish by
clicking Publish (the two steps are held by different roles by design).

## 10. Key rotation
`j14-pccl-cli rotate-master-key` re-encrypts all wrapped secrets (privileged).
Update-signing key rotation follows your update pipeline.

## 11. Diagnostics
**Admin → Diagnostics.** Tauri/Rust/OS versions, DB path + size, audit size, session
count, last integrity-check result. Logs at `$APP_DATA/logs/` (rolling daily, 14-day
retention). To reset all local state (development only): quit app → delete
`$APP_DATA/j14-pccl/` → remove `j14-pccl` from OS keychain.
