# J14 Pre-Commercial Control Layer (J14-PCCL)

A Tauri 2 desktop launcher shell that wraps the J14 HTML service catalogue and packaged
pre-commercial applications/demos behind a hardened, role-aware, auditable control layer.

The HTML catalogue is treated **only as a launcher surface**. Every privileged action —
launching a module, viewing restricted content, publishing, managing users — is authorised
in the Rust backend after session, entitlement, and capability checks all pass.

## Design principles

1. **Deny-by-default RBAC.** No role inherits permissions it was not explicitly granted.
2. **Backend-enforced launches.** The frontend can only *request* a launch; the Rust core
   validates session freshness, role, entitlements, and module policy before opening the
   module webview.
3. **Capability-scoped windows.** Each window label (`login`, `shell`, `admin`, `publish`,
   `module`) has its own Tauri 2 capability file listing the exact commands and
   permissions allowed inside it.
4. **No trust in frontend-only controls.** Watermarks, disabled buttons, hidden tabs are
   UX; the backend independently enforces the same restrictions.
5. **Minimise delivered sensitive content.** For `User` role, previews are the *only*
   artefacts shipped to the webview — there is no "full version" hidden client-side.
6. **No plaintext secrets.** Passwords are Argon2id-hashed. TOTP seeds and any other
   long-lived secrets are encrypted with a master key held in the OS keychain.
7. **SSO-ready.** `AuthProvider` is a trait so a future enterprise SSO/OIDC provider can
   replace `LocalAuthProvider` without changing RBAC, audit, or launcher code.

## Role matrix

| Capability                       | User | Super User | Root Admin |
|----------------------------------|:----:|:----------:|:----------:|
| View catalogue                   |  PR  |    Yes     |    Yes     |
| Launch approved demos            |  PR  |    Yes     |    Yes     |
| Launch protected modules         |      |    Yes     |    Yes     |
| Publish approved content         |      |    Yes     |    Yes     |
| Export (full)                    |      |    Yes     |    Yes     |
| Export (watermarked preview)     | Yes  |    Yes     |    Yes     |
| Manage users / roles             |      |            |    Yes     |
| Manage destinations              |      |            |    Yes     |
| Manage module entitlements       |      |            |    Yes     |
| View audit logs                  |      |            |    Yes     |
| Require MFA                      |      |            |    Yes*    |

`PR` = Preview-only Restricted mode. `*` = TOTP MFA is enforced for Root Admin by default;
optional for other roles.

## Build and run

Prerequisites: Rust stable ≥ 1.77 via `rustup`, Node ≥ 18, and
[Tauri's OS prerequisites](https://v2.tauri.app/start/prerequisites/).

```bash
npm install
npm run tauri:dev
```

On first run the app detects there are no users and opens a one-time **bootstrap** flow
to create the initial Root Admin with Argon2id password and optional TOTP enrolment.

### Release build (unsigned, for local test only)

```bash
npm run tauri:build
```

**Do not distribute an unsigned release build** — see `RELEASE-HARDENING.md`.

### Tests

```bash
cd src-tauri
cargo test
```

## Further reading

- `SECURITY.md` — what the app promises, what it does not, threat model.
- `RELEASE-HARDENING.md` — signing, notarisation, updater, distribution hardening.
- `ADMIN-OPERATIONS.md` — bootstrap, user/role ops, key rotation, break-glass recovery.
# j14-pre-commercial-control-layer
