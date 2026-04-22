import { invoke, BackendError, session, type LoginOk } from "./api";

const root = document.getElementById("content")!;

type View = "bootstrap" | "login" | "mfa";
let viewState: { view: View; username?: string; password?: string } = { view: "login" };
let bootstrapInfo: { provisioningUri?: string; note: string } | null = null;

async function init() {
  try {
    const needs = await invoke<boolean>("bootstrap_required");
    viewState = { view: needs ? "bootstrap" : "login" };
  } catch (e) {
    showBanner("error", e instanceof Error ? e.message : String(e));
    return;
  }
  render();
}

function render() {
  clearBanners();
  if (viewState.view === "bootstrap") {
    root.innerHTML = `
      <div class="banner warn">First-run bootstrap: create the initial Root Admin. This is a one-time action.</div>
      <div class="stack" style="margin-top:12px">
        <label>Username<input id="f_username" autocomplete="off" /></label>
        <label>Password
          <input type="password" id="f_password" autocomplete="new-password" />
          <div class="muted">≥12 chars, mixed classes, must not contain the username.</div>
        </label>
        <label class="row"><input type="checkbox" id="f_mfa" checked style="width:auto"/> Enrol TOTP MFA (strongly recommended)</label>
        <button class="btn" id="f_submit">Create Root Admin</button>
      </div>`;
    byId<HTMLButtonElement>("f_submit").onclick = onBootstrap;
  } else if (viewState.view === "login") {
    root.innerHTML = `
      <div class="stack">
        <label>Username<input id="f_username" autocomplete="username" value="${esc(viewState.username ?? "")}" /></label>
        <label>Password<input type="password" id="f_password" autocomplete="current-password" /></label>
        <button class="btn" id="f_submit">Sign in</button>
      </div>`;
    byId<HTMLButtonElement>("f_submit").onclick = onLogin;
    byId<HTMLInputElement>("f_password").addEventListener("keydown", (e) => {
      if (e.key === "Enter") onLogin();
    });
  } else {
    root.innerHTML = `
      <div class="stack">
        <div class="muted">Multi-factor required for <strong>${esc(viewState.username ?? "")}</strong>.</div>
        <label>6-digit code<input id="f_totp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" /></label>
        <button class="btn" id="f_submit">Verify</button>
        <button class="btn secondary" id="f_cancel">Back</button>
      </div>`;
    byId<HTMLButtonElement>("f_submit").onclick = onLoginWithTotp;
    byId<HTMLButtonElement>("f_cancel").onclick = () => {
      viewState = { view: "login", username: viewState.username };
      render();
    };
    byId<HTMLInputElement>("f_totp").focus();
    byId<HTMLInputElement>("f_totp").addEventListener("keydown", (e) => {
      if (e.key === "Enter") onLoginWithTotp();
    });
  }

  if (bootstrapInfo) {
    const div = document.createElement("div");
    div.className = "banner ok";
    div.innerHTML =
      `<strong>Bootstrap complete.</strong><br/>` +
      (bootstrapInfo.provisioningUri
        ? `Add this URI to your authenticator app (write it down; it will not be shown again):<br/><code style="word-break:break-all">${esc(bootstrapInfo.provisioningUri)}</code><br/>`
        : "") +
      `<small>${esc(bootstrapInfo.note)}</small>`;
    document.getElementById("root")!.appendChild(div);
  }
}

async function onBootstrap() {
  const username = byId<HTMLInputElement>("f_username").value.trim();
  const password = byId<HTMLInputElement>("f_password").value;
  const enable_mfa = byId<HTMLInputElement>("f_mfa").checked;
  if (!username || !password) { showBanner("error", "username and password required"); return; }
  const btn = byId<HTMLButtonElement>("f_submit");
  btn.disabled = true;
  try {
    const res = await invoke<{ user_id: string; totp_provisioning_uri: string | null; totp_recovery_note: string }>(
      "bootstrap_create_root_admin",
      { req: { username, password, enable_mfa } }
    );
    bootstrapInfo = {
      provisioningUri: res.totp_provisioning_uri ?? undefined,
      note: res.totp_recovery_note,
    };
    viewState = { view: "login", username };
    render();
  } catch (e) {
    showBanner("error", backendMsg(e));
    btn.disabled = false;
  }
}

async function onLogin() {
  const username = byId<HTMLInputElement>("f_username").value.trim();
  const password = byId<HTMLInputElement>("f_password").value;
  if (!username || !password) { showBanner("error", "username and password required"); return; }
  const btn = byId<HTMLButtonElement>("f_submit");
  btn.disabled = true;
  try {
    const res = await invoke<LoginOk>("login", { req: { username, password } });
    session.set(res.session_id);
  } catch (e) {
    if (e instanceof BackendError && e.code === "mfa_required") {
      viewState = { view: "mfa", username, password };
      render();
      return;
    }
    showBanner("error", backendMsg(e));
    btn.disabled = false;
  }
}

async function onLoginWithTotp() {
  const totp = byId<HTMLInputElement>("f_totp").value.trim();
  const { username, password } = viewState;
  if (!username || !password || !totp) { showBanner("error", "all fields required"); return; }
  const btn = byId<HTMLButtonElement>("f_submit");
  btn.disabled = true;
  try {
    const res = await invoke<LoginOk>("login", { req: { username, password, totp } });
    session.set(res.session_id);
  } catch (e) {
    showBanner("error", backendMsg(e));
    btn.disabled = false;
  }
}

function byId<T extends HTMLElement>(id: string): T { return document.getElementById(id) as T; }
function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string);
}
function backendMsg(e: unknown): string {
  if (e instanceof BackendError) return `${e.code}: ${e.message}`;
  return e instanceof Error ? e.message : String(e);
}
function clearBanners() { document.querySelectorAll(".banner").forEach((n) => n.remove()); }
function showBanner(kind: "warn" | "error" | "ok", text: string) {
  const d = document.createElement("div");
  d.className = `banner ${kind}`;
  d.textContent = text;
  document.getElementById("root")!.appendChild(d);
}

init();
