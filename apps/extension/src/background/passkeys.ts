// The background's side of passkeys. The content script asks whether HideOS
// should answer a page's request (`begin`), then, after the user's click in
// the prompt, for the registration or assertion. `origin` is always the
// sending frame's, from the browser's sender info; the request itself is the
// page's own data and is checked again by the app, which also decides which
// site ids a page may use. Private keys never come here.

import type { PasskeyBegin, PasskeyDone } from "../shared/messages";
import { effectiveRpId, passkeyOrigin, type CreateRequest, type DomErrorName, type GetRequest } from "../shared/passkey";
import { isHideError, type Op, type PasskeyCreated, type PasskeySigned } from "../shared/protocol";
import type { Controller } from "./controller";

export type PasskeyController = Pick<Controller, "call" | "refresh" | "supportsPasskeys" | "hasToken">;

const FALLBACK: PasskeyBegin = { state: "fallback" };

/** The DOMException a page gets for one of HideOS's error codes. */
export function domErrorName(code: string): DomErrorName {
  switch (code) {
    case "exists":
      return "InvalidStateError";
    case "mismatch":
      return "SecurityError";
    default:
      return "NotAllowedError";
  }
}

function failure(e: unknown): PasskeyDone<never> {
  const code = isHideError(e) ? String(e.code) : "internal";
  const message = isHideError(e) ? e.message : "HideOS couldn't finish this.";
  return { ok: false, code, name: domErrorName(code), message };
}

export class Passkeys {
  constructor(private readonly ctrl: PasskeyController) {}

  /**
   * Whether HideOS answers this request. Anything short of "paired, running,
   * new enough, and (for get) holding a matching passkey" leaves it to the
   * browser; a site id the page may not use is the page's SecurityError.
   */
  async begin(origin: string, kind: "create" | "get", request: CreateRequest | GetRequest): Promise<PasskeyBegin> {
    if (!passkeyOrigin(origin) || !(await this.ctrl.hasToken())) return FALLBACK;
    const rpId = kind === "create" ? (request as CreateRequest).rp.id : (request as GetRequest).rpId;
    const shown = effectiveRpId(rpId, origin);
    const status = await this.ctrl.refresh();
    if (!this.ctrl.supportsPasskeys) return FALLBACK;
    if (status.kind === "locked") return { state: "locked", rpId: shown };
    if (status.kind !== "unlocked") return FALLBACK;
    try {
      const op: Extract<Op, { type: "passkey_list" }> = { type: "passkey_list", origin };
      if (rpId !== undefined) op.rpId = rpId;
      if (kind === "get") op.allowCredentials = (request as GetRequest).allowCredentials;
      const { passkeys } = await this.ctrl.call(op);
      if (kind === "get" && passkeys.length === 0) return FALLBACK;
      return { state: "ready", rpId: shown, passkeys: kind === "get" ? passkeys : [] };
    } catch (e) {
      if (!isHideError(e)) return FALLBACK;
      if (e.code === "mismatch") return { state: "error", name: "SecurityError", message: e.message };
      if (e.code === "locked") return { state: "locked", rpId: shown };
      return FALLBACK;
    }
  }

  async create(origin: string, request: CreateRequest): Promise<PasskeyDone<PasskeyCreated>> {
    try {
      const op: Extract<Op, { type: "passkey_create" }> = {
        type: "passkey_create",
        origin,
        crossOrigin: false,
        rpName: request.rp.name,
        userId: request.user.id,
        userName: request.user.name,
        userDisplayName: request.user.displayName,
        challenge: request.challenge,
        excludeCredentials: request.excludeCredentials,
      };
      if (request.rp.id !== undefined) op.rpId = request.rp.id;
      return { ok: true, result: await this.ctrl.call(op) };
    } catch (e) {
      return failure(e);
    }
  }

  async get(origin: string, id: string, request: GetRequest): Promise<PasskeyDone<PasskeySigned>> {
    try {
      const op: Extract<Op, { type: "passkey_get" }> = {
        type: "passkey_get",
        origin,
        crossOrigin: false,
        id,
        challenge: request.challenge,
        allowCredentials: request.allowCredentials,
      };
      if (request.rpId !== undefined) op.rpId = request.rpId;
      return { ok: true, result: await this.ctrl.call(op) };
    } catch (e) {
      return failure(e);
    }
  }
}
