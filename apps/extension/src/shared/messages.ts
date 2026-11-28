// Messages between the extension's own parts (content scripts, popup,
// background). These never leave the browser. Passwords appear only in
// `capture` (content -> background), the reply to `fill`, `do_fill`
// (background -> one content frame) and the reply to `generate`; a 2FA code
// only in the reply to `totp_fill`, card values only in the reply to
// `card_fill`.

import type { CreateRequest, DomErrorName, GetRequest } from "./passkey";
import type { CardMatch, CardValues, IdentityMatch, IdentityValues, LoginMatch, NativeError, PasskeyMatch } from "./protocol";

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
  | { type: "open_app" }
  /** What the app fills besides logins, from its last `hello`. */
  | { type: "features" }
  /** "Use a strong password" in a sign-up form's menu. */
  | { type: "generate" }
  /** Logins of this site with a 2FA code, for a one-time-code field. */
  | { type: "totp_list" }
  | { type: "totp_fill"; id: string }
  | { type: "card_list" }
  | { type: "card_fill"; id: string }
  | { type: "identity_list" }
  | { type: "identity_fill"; id: string }
  /** A page asked for a passkey: may HideOS answer, and with which ones? */
  | { type: "passkey_begin"; kind: "create"; request: CreateRequest }
  | { type: "passkey_begin"; kind: "get"; request: GetRequest }
  /** The user clicked Save in the passkey prompt. */
  | { type: "passkey_create"; request: CreateRequest }
  /** The user picked passkey `id` in the prompt. */
  | { type: "passkey_get"; id: string; request: GetRequest };

/** What the passkey prompt should do with a request. */
export type PasskeyBegin =
  /** Leave it to the browser: not paired, app not running, an older app, no matching passkey. */
  | { state: "fallback" }
  | { state: "locked"; rpId: string }
  | { state: "ready"; rpId: string; passkeys: PasskeyMatch[] }
  | { state: "error"; name: DomErrorName; message: string };

/** How a create or get the user chose ended. `code` is HideOS's error code. */
export type PasskeyDone<T> = { ok: true; result: T } | { ok: false; code: string; name: DomErrorName; message: string };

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
  /**
   * origin: the page origin the login was fetched for; the frame refuses if it has navigated away.
   * notice: what to say by the filled field, e.g. "2FA code copied".
   */
  | { type: "do_fill"; username: string; password: string; origin: string; notice?: string }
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
  /** HideOS copied the login's 2FA code to the clipboard. */
  totpCopied?: boolean;
}

/** What the app fills besides logins. All false for an app before 0.10. */
export interface Features {
  totp: boolean;
  cards: boolean;
  identities: boolean;
}

export interface CardListValue {
  cards: CardMatch[];
  host: string;
}

export interface IdentityListValue {
  identities: IdentityMatch[];
  host: string;
}

export type { CardValues, IdentityValues };
