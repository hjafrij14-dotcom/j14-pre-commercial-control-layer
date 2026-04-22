import {
  invoke,
  BackendError,
  session,
  type LoginOk,
  type LauncherItem,
  type UserDto,
  type AuditEvent,
  type PendingItem,
  type Role,
} from "./api";

type View = "launcher" | "admin" | "publish" | "account";

let me: LoginOk | null = null;

const main = document.getElementById("main") as HTMLElement;
const who = document.getElementById("who") as HTMLElement;
const navAdmin = document.getElementById("nav_admin") as HTMLButtonElement;
const navPublish = document.getElementById("nav_publish") as HTMLButtonElement;

document.getElementById("logout")!.addEventListener("click", async () => {
  const id = session.get();
  session.clear();
  if (id) {
    try { await invoke("logout", { sessionId: id }); } catch { /* ignore */ }
  }
});

document.querySelectorAll<HTMLButtonElement>(".nav-btn").forEach((b) => {
  b.addEventListener("click", () => navTo(b.dataset.view as View));
});

async function init() {
  const id = session.adoptFromUrl();
  if (!id) {
    try { await invoke("logout", { sessionId: "" }); } catch { /* ignore */ }
    return;
  }
  try {
    me = await invoke<LoginOk>("who_am_i", { sessionId: id });
  } catch {
    session.clear();
    try { await invoke("logout", { sessionId: id }); } catch { /* ignore */ }
    return;
  }
  who.innerHTML = `${esc(me.username)} <span class="badge role-${me.role}">${me.role}</span>`;
  navAdmin.disabled = me.role !== "RootAdmin";
  navPublish.disabled = me.role === "User";

  if (me.must_change_password) {
    navTo("account");
    showBanner("warn", "Password change required before using other features.");
    return;
  }

  const hash = location.hash.replace("#", "") as View;
  if (hash === "admin" || hash === "publish" || hash === "launcher" || hash === "account") {
    navTo(hash);
  } else {
    navTo("launcher");
  }
}

function navTo(v: View) {
  if (!me) return;
  if (v === "admin" && me.role !== "RootAdmin") return;
  if (v === "publish" && me.role === "User") return;
  document.querySelectorAll<HTMLButtonElement>(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === v);
  });
  switch (v) {
    case "launcher": return renderLauncher();
    case "admin":    return renderAdmin();
    case "publish":  return renderPublish();
    case "account":  return renderAccount();
  }
}

// ---------- Launcher ----------
async function renderLauncher() {
  main.innerHTML = `<h1 class="h-title">Launcher</h1><p class="h-sub">Approved modules for your role.</p><div id="grid" class="module-grid"></div>`;
  const grid = document.getElementById("grid")!;
  try {
    const id = session.get()!;
    const items = await invoke<LauncherItem[]>("list_launchable_modules", { sessionId: id });
    if (!items.length) {
      grid.innerHTML = `<div class="banner warn">No modules are currently approved for your role.</div>`;
      return;
    }
    grid.innerHTML = items.map((i) => `
      <div class="card module-card" data-id="${esc(i.id)}">
        <div class="row between">
          <strong>${esc(i.display_name)}</strong>
          ${i.restricted ? '<span class="badge restricted">Restricted</span>' : ''}
          ${i.user_preview && me!.role === "User" ? '<span class="badge preview">Preview</span>' : ''}
        </div>
        <div class="muted" style="margin-top:8px">Module ID: ${esc(i.id)}</div>
        <div style="margin-top:12px"><button class="btn">Launch</button></div>
      </div>
    `).join("");
    grid.querySelectorAll<HTMLElement>(".module-card").forEach((card) => {
      card.querySelector("button")!.addEventListener("click", () => launch(card.dataset.id!));
    });
  } catch (e) {
    grid.innerHTML = `<div class="banner error">${esc(backendMsg(e))}</div>`;
  }
}

async function launch(moduleId: string) {
  try {
    const id = session.get()!;
    await invoke<string>("launch_module", { sessionId: id, moduleId: moduleId });
  } catch (e) {
    showBanner("error", backendMsg(e));
  }
}

// ---------- Admin ----------
async function renderAdmin() {
  if (!me || me.role !== "RootAdmin") return;
  main.innerHTML = `
    <h1 class="h-title">Admin console</h1>
    <p class="h-sub">Privileged actions require re-authentication within the last 5 minutes.</p>
    <div class="card stack" id="privbox">
      <strong>Privileged re-auth</strong>
      <div class="muted">Enter your password (and TOTP if required) to unlock privileged actions for 5 minutes.</div>
      <div class="row"><input type="password" id="p_pw" placeholder="Password" />
        <input id="p_totp" placeholder="TOTP (if required)" maxlength="6" style="max-width:160px" />
        <button class="btn" id="p_go">Re-auth</button>
      </div>
    </div>
    <div class="card stack" style="margin-top:16px">
      <div class="row between"><strong>Users</strong><button class="btn secondary" id="u_refresh">Refresh</button></div>
      <table class="users" id="utab"><thead><tr>
        <th>Username</th><th>Role</th><th>Must change PW</th><th>MFA</th><th></th>
      </tr></thead><tbody></tbody></table>
      <details style="margin-top:8px"><summary>Create user</summary>
        <div class="stack" style="margin-top:8px">
          <input id="c_u" placeholder="username" />
          <input id="c_pw" type="password" placeholder="temporary password (policy enforced)" />
          <select id="c_role">
            <option value="User">User</option>
            <option value="SuperUser">SuperUser</option>
            <option value="RootAdmin">RootAdmin</option>
          </select>
          <label class="row"><input type="checkbox" id="c_mfa" style="width:auto" /> Require MFA</label>
          <button class="btn" id="c_go">Create</button>
        </div>
      </details>
    </div>
    <div class="card stack" style="margin-top:16px">
      <div class="row between"><strong>Audit tail</strong>
        <div class="row">
          <button class="btn secondary" id="a_refresh">Refresh</button>
          <button class="btn secondary" id="a_verify">Verify chain</button>
        </div>
      </div>
      <pre class="audit" id="audit"></pre>
    </div>`;

  byId("p_go").onclick = async () => {
    try {
      await invoke("privileged_reauth", { req: {
        session_id: session.get(), password: (byId<HTMLInputElement>("p_pw")).value,
        totp: (byId<HTMLInputElement>("p_totp")).value || null,
      }});
      showBanner("ok", "Privileged re-auth active for 5 minutes.");
    } catch (e) { showBanner("error", backendMsg(e)); }
  };
  byId("u_refresh").onclick = loadUsers;
  byId("c_go").onclick = async () => {
    try {
      await invoke("admin_create_user", { req: {
        session_id: session.get(),
        username: (byId<HTMLInputElement>("c_u")).value.trim(),
        role: (byId<HTMLSelectElement>("c_role")).value as Role,
        temporary_password: (byId<HTMLInputElement>("c_pw")).value,
        require_mfa: (byId<HTMLInputElement>("c_mfa")).checked,
      }});
      showBanner("ok", "User created.");
      loadUsers();
    } catch (e) { showBanner("error", backendMsg(e)); }
  };
  byId("a_refresh").onclick = loadAudit;
  byId("a_verify").onclick = async () => {
    try { await invoke("admin_audit_verify", { sessionId: session.get(), n: 0 }); showBanner("ok", "Audit chain intact."); }
    catch (e) { showBanner("error", backendMsg(e)); }
  };
  loadUsers(); loadAudit();
}

async function loadUsers() {
  try {
    const users = await invoke<UserDto[]>("admin_list_users", { sessionId: session.get() });
    const tbody = document.querySelector("#utab tbody")!;
    tbody.innerHTML = users.map(u => `
      <tr>
        <td>${esc(u.username)}</td>
        <td><span class="badge role-${u.role}">${u.role}</span></td>
        <td>${u.must_change_password ? "yes" : "—"}</td>
        <td>${u.totp_required ? "required" : "—"}</td>
        <td style="text-align:right">
          <button class="btn secondary" data-act="reset" data-id="${esc(u.id)}" data-name="${esc(u.username)}">Reset PW</button>
          <button class="btn danger" data-act="delete" data-id="${esc(u.id)}" data-name="${esc(u.username)}">Delete</button>
        </td>
      </tr>`).join("");
    tbody.querySelectorAll<HTMLButtonElement>("button").forEach(b => b.onclick = () => handleUserAction(b));
  } catch (e) { showBanner("error", backendMsg(e)); }
}
async function handleUserAction(b: HTMLButtonElement) {
  const id = b.dataset.id!, name = b.dataset.name!;
  try {
    if (b.dataset.act === "reset") {
      const pw = prompt(`Temporary password for ${name} (policy enforced):`);
      if (!pw) return;
      await invoke("admin_reset_password", { req: { session_id: session.get(), target_user_id: id, temporary_password: pw }});
      showBanner("ok", `Password reset for ${name}.`);
    } else if (b.dataset.act === "delete") {
      if (prompt(`Type "${name}" to confirm deletion:`) !== name) return;
      await invoke("admin_delete_user", { req: { session_id: session.get(), target_user_id: id }});
      showBanner("ok", `Deleted ${name}.`);
      loadUsers();
    }
  } catch (e) { showBanner("error", backendMsg(e)); }
}
async function loadAudit() {
  try {
    const events = await invoke<AuditEvent[]>("admin_audit_tail", { sessionId: session.get(), n: 200 });
    const pre = document.getElementById("audit")!;
    pre.textContent = events.map(e => `[${e.ts}] ${e.kind.padEnd(22)} ${e.outcome.padEnd(8)} actor=${e.actor_username ?? "-"} subj=${e.subject ?? "-"} ${e.detail ?? ""}`).join("\n");
  } catch (e) { showBanner("error", backendMsg(e)); }
}

// ---------- Publish ----------
async function renderPublish() {
  main.innerHTML = `
    <h1 class="h-title">Publish</h1>
    <p class="h-sub">Pre-approved items from staging. Publishing requires a fresh privileged re-auth.</p>
    <div class="card stack" id="privbox2">
      <div class="row"><input type="password" id="p2_pw" placeholder="Password" />
        <input id="p2_totp" placeholder="TOTP (if required)" maxlength="6" style="max-width:160px" />
        <button class="btn" id="p2_go">Re-auth</button>
      </div>
    </div>
    <div class="card stack" style="margin-top:16px" id="plist"><em>loading…</em></div>`;
  byId("p2_go").onclick = async () => {
    try {
      await invoke("privileged_reauth", { req: {
        session_id: session.get(), password: (byId<HTMLInputElement>("p2_pw")).value,
        totp: (byId<HTMLInputElement>("p2_totp")).value || null,
      }});
      showBanner("ok", "Privileged re-auth active for 5 minutes.");
    } catch (e) { showBanner("error", backendMsg(e)); }
  };
  try {
    const items = await invoke<PendingItem[]>("publish_list_pending", { sessionId: session.get() });
    const el = document.getElementById("plist")!;
    if (!items.length) { el.innerHTML = `<div class="muted">Nothing awaiting publication.</div>`; return; }
    el.innerHTML = items.map(i => `
      <div class="row between" style="padding:8px 0; border-bottom:1px solid var(--border)">
        <div>
          <div><strong>${esc(i.title)}</strong></div>
          <div class="muted">id=${esc(i.id)} · approved by ${esc(i.approved_by)} at ${esc(i.approved_at)}</div>
        </div>
        <button class="btn" data-id="${esc(i.id)}">Publish</button>
      </div>`).join("");
    el.querySelectorAll<HTMLButtonElement>("button").forEach(b => b.onclick = () => doPublish(b.dataset.id!));
  } catch (e) { showBanner("error", backendMsg(e)); }
}
async function doPublish(id: string) {
  try {
    await invoke("publish_item", { req: { session_id: session.get(), item_id: id }});
    showBanner("ok", `Published ${id}.`);
    renderPublish();
  } catch (e) { showBanner("error", backendMsg(e)); }
}

// ---------- Account ----------
function renderAccount() {
  if (!me) return;
  main.innerHTML = `
    <h1 class="h-title">Account</h1>
    <p class="h-sub">Signed in as <strong>${esc(me.username)}</strong> (<span class="badge role-${me.role}">${me.role}</span>)</p>
    <div class="card stack">
      <strong>Change password</strong>
      <input type="password" id="cp_cur" placeholder="Current password" />
      <input type="password" id="cp_new" placeholder="New password (policy enforced)" />
      <button class="btn" id="cp_go">Change password</button>
    </div>`;
  byId("cp_go").onclick = async () => {
    try {
      await invoke("change_password", { req: {
        session_id: session.get(),
        current_password: (byId<HTMLInputElement>("cp_cur")).value,
        new_password: (byId<HTMLInputElement>("cp_new")).value,
      }});
      showBanner("ok", "Password changed. Please sign in again.");
      const id = session.get();
      session.clear();
      if (id) setTimeout(() => invoke("logout", { sessionId: id }).catch(() => {}), 1200);
    } catch (e) { showBanner("error", backendMsg(e)); }
  };
}

// ---------- helpers ----------
function byId<T extends HTMLElement = HTMLElement>(id: string): T { return document.getElementById(id) as T; }
function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string);
}
function backendMsg(e: unknown): string {
  if (e instanceof BackendError) return `${e.code}: ${e.message}`;
  return e instanceof Error ? e.message : String(e);
}
function showBanner(kind: "warn" | "error" | "ok", text: string) {
  const d = document.createElement("div");
  d.className = `banner ${kind}`; d.style.margin = "12px 0"; d.textContent = text;
  main.insertBefore(d, main.firstChild);
  setTimeout(() => d.remove(), 5000);
}

init();
