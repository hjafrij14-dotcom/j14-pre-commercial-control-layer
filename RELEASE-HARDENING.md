# RELEASE-HARDENING.md

Checklist to harden a J14-PCCL build before distribution.

## 1. Code signing

### macOS
- Apple Developer ID Application certificate in the login keychain.
- Set `APPLE_SIGNING_IDENTITY` to enable Tauri's bundler codesign with
  `--options runtime --timestamp`.
- Enable hardened-runtime entitlements via `src-tauri/entitlements.plist` — restore
  this file and reference it in `tauri.conf.json` before signing.
- Notarise:
  ```bash
  xcrun notarytool submit J14-PCCL.dmg \
    --apple-id "$APPLE_ID" --team-id "$TEAM_ID" --password "$APP_PW" --wait
  xcrun stapler staple J14-PCCL.dmg
  ```

### Windows
- Code-signing cert (EV preferred). Set `WINDOWS_CERTIFICATE` and
  `WINDOWS_CERTIFICATE_PASSWORD` in CI.
- Verify: `signtool verify /pa /v target/release/bundle/*.msi`.

### Linux
- Ship a detached GPG signature alongside the `.AppImage` / `.deb` / `.rpm` and publish
  the public key fingerprint via HTTPS.

## 2. Updater
Disabled by default (`bundle.createUpdaterArtifacts = false`). Do not enable unless you
have a signed update server URL, an Ed25519 signing keypair (private key held offline,
public key injected at build time via `TAURI_SIGNING_PUBLIC_KEY`), and a CI pipeline
that signs every update manifest with `tauri signer sign`.

## 3. Capability audit
Re-review every file in `src-tauri/capabilities/`. Principle: each capability file
lists exactly the commands its window label needs, no more. Run
`cargo tauri permissions check` in CI.

## 4. Entitlement review
`src-tauri/src/rbac.rs` contains the built-in role → entitlement map. Any change must
be reviewed by two people and reflected in `SECURITY.md`.

## 5. Secret hygiene
No CI variables echoed (`set +x`). Signing-key passphrases in CI secret store, not
committed env files. Sanity check: `strings J14-PCCL | grep -Ei
'api[_-]?key|secret|bearer|password'`.

## 6. Binary posture
Release profile strips symbols, enables LTO, `panic = "abort"`, `codegen-units = 1`.
On Windows: ASLR/DEP (default) + CFG (`/guard:cf`). On macOS: hardened runtime.

## 7. Supply chain
`cargo deny check advisories` and `cargo deny check licenses` in CI. `npm audit
--omit=dev` must produce no high/critical findings. Pin `Cargo.lock` and
`package-lock.json`.

## 8. Install posture
App directory created with user-only ACLs. App data at `$APP_DATA/j14-pccl/` with mode
`0o700` on Unix. SQLite opened with `journal_mode = WAL`, `secure_delete = ON`. Audit
log mode `0o600` on Unix.

## 9. Distribution
Publish release SHA-256 on an HTTPS page independent of the download host. Include
`SECURITY.md` and `CHANGELOG.md` in the payload. Sign the git tag (`git tag -s`).

## 10. Post-release
Crash reporting opt-in only; never include user IDs, session tokens, or context that
could contain secrets. Monitor CVEs in `argon2`, `rusqlite`, `libsqlite`, `keyring`,
and Tauri core via a weekly `cargo audit` CI job.
