// Thin typed wrapper over Tauri's invoke() that normalises our backend error
// shape ({ code, message }) into a typed exception.

import { invoke as tauriInvoke } from "@tauri-apps/api/core";

export interface BackendErrorShape {
  code: string;
  message: string;
}

export class BackendError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

export async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await tauriInvoke<T>(cmd, args ?? {});
  } catch (e) {
    if (isBackendError(e)) {
      throw new BackendError(e.code, e.message);
    }
    throw new BackendError("unknown", String(e));
  }
}

function isBackendError(e: unknown): e is BackendErrorShape {
  return (
    typeof e === "object" &&
    e !== null &&
    "code" in e &&
    typeof (e as { code: unknown }).code === "string"
  );
}

// Session storage uses localStorage so it is shared across all Tauri webview
// windows of the same app origin (login → shell → admin → publish). On logout
// the backend invalidates the session on the server side; we clear here too.

const SESSION_KEY = "j14.sessionId";

export const session = {
  set(id: string) {
    try { localStorage.setItem(SESSION_KEY, id); } catch { /* ignore */ }
  },
  get(): string | null {
    try { return localStorage.getItem(SESSION_KEY); } catch { return null; }
  },
  clear() {
    try { localStorage.removeItem(SESSION_KEY); } catch { /* ignore */ }
  },
  adoptFromUrl(): string | null {
    const fromUrl = new URLSearchParams(location.search).get("session");
    if (fromUrl) {
      this.set(fromUrl);
      return fromUrl;
    }
    return this.get();
  },
};

// DTOs from the backend.
export type Role = "RootAdmin" | "SuperUser" | "User";

export interface LoginOk {
  session_id: string;
  username: string;
  role: Role;
  must_change_password: boolean;
}

export interface LauncherItem {
  id: string;
  display_name: string;
  user_preview: boolean;
  restricted: boolean;
}

export interface UserDto {
  id: string;
  username: string;
  role: Role;
  must_change_password: boolean;
  totp_required: boolean;
}

export interface AuditEvent {
  ts: string;
  actor_user_id: string | null;
  actor_username: string | null;
  kind: string;
  subject: string | null;
  outcome: string;
  detail: string | null;
  prev_hash: string;
}

export interface PendingItem {
  id: string;
  title: string;
  approved_by: string;
  approved_at: string;
}
