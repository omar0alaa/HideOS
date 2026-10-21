// Messages between the extension's own parts (content scripts, popup,
// background). These never leave the browser. Passwords appear only in
// `capture` (content -> background), the reply to `fill`, `do_fill`
// (background -> one content frame) and the reply to `generate`.

import type { LoginMatch, NativeError } from "./protocol";

export type Status =
  | { kind: "checking" }
  /** hostMissing: the browser couldn't start com.hideos.native at all. */
  | { kind: "app_not_running"; hostMissing: boolean }
  | { kind: "disabled" }
  | { kind: "unpaired"; lastError?: string }
  | { kind: "pairing"; code: string }
  | { kind: "locked" }
  | { kind: "unlocked"; appVersion: string };

export type StatusKind = Status["kind"];

export type Reply<T> = { ok: true; value: T } | { ok: false; error: NativeError & { detail?: string }; status: Status };

export interface SaveBarInfo {
  kind: "new" | "changed";
  username: string;
  host: string;
}

export type FormStep = "login" | "signup" | "change" | "password_only";

// content -> background
export type ContentMessage =
  | { type: "frame_state"; hasLogin: boolean; focused: boolean }
  | { type: "list" }
  | { type: "fill"; id: string }
  | { type: "capture"; username: string; password: string; step: FormStep }
  | { type: "remember_username"; username: string }
  | { type: "pending_save" }
  | { type: "save_bar"; action: "save" | "not_now" | "never" }
  | { type: "open_app" };

// popup -> background
export type PopupMessage =
  | { type: "status"; refresh: boolean }
  | { type: "start_pairing" }
  | { type: "cancel_pairing" }
  | { type: "popup_list"; tabId: number }
  | { type: "popup_fill"; tabId: number; id: string }
  | { type: "generate"; length: number }
  | { type: "open_app" }
  | { type: "unpair" };

// background -> content
export type TabMessage =
  /** origin: the page origin the login was fetched for; the frame refuses if it has navigated away. */
  | { type: "do_fill"; username: string; password: string; origin: string }
  | { type: "show_save_bar"; info: SaveBarInfo }
  | { type: "hide_save_bar" };

// background -> popup (broadcast)
export type BroadcastMessage = { type: "status_changed"; status: Status };

export interface ListValue {
  logins: LoginMatch[];
  host: string;
}

export interface FillValue {
  username: string;
  password: string;
}
