// The native messaging protocol, exactly as in docs/browser-extension.md
// ("Messages (extension -> host -> app)"). The extension sends a request, the
// host relays it to the app and writes the reply back with the same `id`.

export const NATIVE_HOST = "com.hideos.native";

export type ErrorCode =
  | "app_not_running"
  | "disabled"
  | "unpaired"
  | "locked"
  | "denied"
  | "timeout"
  | "not_found"
  | "mismatch"
  | "invalid"
  | "internal"
  /** Too many `pair` or `open_app` requests in a minute (app 0.9.1 and later). */
  | "rate_limited";

export const ERROR_CODES: readonly ErrorCode[] = [
  "app_not_running",
  "disabled",
  "unpaired",
  "locked",
  "denied",
  "timeout",
  "not_found",
  "mismatch",
  "invalid",
  "internal",
  "rate_limited",
];

export interface LoginMatch {
  id: string;
  title: string;
  username: string;
  hasTotp: boolean;
  /** Filling asks the user in HideOS first. Left out by apps before 0.9.1. */
  needsApproval?: boolean;
}

export type Op =
  | { type: "hello" }
  | { type: "pair"; browserName: string; code: string }
  /** Withdraws a waiting `pair` with this code; the app closes its dialog. */
  | { type: "pair_cancel"; code: string }
  | { type: "unpair" }
  | { type: "list"; url: string }
  | { type: "fill"; url: string; id: string }
  | { type: "check_save"; url: string; username: string; password: string }
  | { type: "save"; url: string; username: string; password: string; id?: string; title?: string }
  | { type: "generate"; length?: number }
  | { type: "open_app" };

export type OpType = Op["type"];

export interface Results {
  /** `problem`: why a token the app knows isn't accepted, e.g. "…Pair this browser again." (0.9.1 and later). */
  hello: { paired: boolean; unlocked: boolean; enabled: boolean; appVersion: string; problem?: string };
  pair: { token: string };
  pair_cancel: Record<string, never>;
  unpair: Record<string, never>;
  list: { logins: LoginMatch[] };
  fill: { username: string; password: string; totp: string | null };
  check_save: { status: "new" | "changed" | "same"; id?: string };
  save: { id: string; outcome: "created" | "updated" };
  generate: { password: string };
  open_app: Record<string, never>;
}

/** Ops that may wait for the user in HideOS (pairing, a first fill on a site). */
export const WAITING_OPS: ReadonlySet<OpType> = new Set(["pair", "fill"]);

/** The app's answer for a missing or unknown token. */
export const NOT_PAIRED_MESSAGE = "This browser isn't paired with HideOS.";

/** Ops the app accepts without a token. */
export const TOKENLESS_OPS: ReadonlySet<OpType> = new Set(["hello", "pair", "pair_cancel", "open_app"]);

export interface NativeRequest {
  id: number;
  token: string | null;
  op: Op;
}

export interface NativeError {
  code: ErrorCode | string;
  message: string;
}

export type NativeReply =
  | { id: number; result: unknown }
  | { id: number; error: NativeError };

/** A protocol error with its wire code. Messages never contain secrets. */
export class HideError extends Error {
  readonly code: ErrorCode | string;
  /** Extension-side detail, e.g. "host_missing" when the host isn't registered. */
  readonly detail?: string;
  constructor(code: ErrorCode | string, message: string, detail?: string) {
    super(message);
    this.name = "HideError";
    this.code = code;
    if (detail !== undefined) this.detail = detail;
  }
}

export function isHideError(e: unknown): e is HideError {
  return e instanceof HideError;
}

/** Normalise anything thrown into a {code, message} pair safe to pass around. */
export function toWireError(e: unknown): NativeError & { detail?: string } {
  if (e instanceof HideError) {
    return e.detail ? { code: e.code, message: e.message, detail: e.detail } : { code: e.code, message: e.message };
  }
  return { code: "internal", message: e instanceof Error ? e.message : String(e) };
}
