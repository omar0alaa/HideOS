// Passkeys between the page and HideOS: what the page-world script sends to
// the content script (and on to the background), the decision whether HideOS
// should handle a request at all, and the credential object the page gets
// back. Shared by the page script (src/page), the content script and the
// background, so it uses no extension APIs.
//
// Everything the page-world script sends is the page's own data: the page can
// post the same messages itself. The origin is never part of it; the
// background takes that from the browser's sender info.

import type { PasskeyCreated, PasskeySigned } from "./protocol";

/** Tags our window messages; namespacing, not security. */
export const CHANNEL = "hideos-passkey";

/** Limits checked before anything goes to HideOS (which checks them again). */
export const LIMITS = {
  challenge: 1024,
  userId: 64,
  credentialId: 1023,
  credentials: 256,
  rpId: 253,
  name: 256,
} as const;

/** ES256, the only algorithm HideOS makes keys for. */
export const ES256 = -7;

/** The DOMException names sites expect from WebAuthn. */
export type DomErrorName = "NotAllowedError" | "InvalidStateError" | "SecurityError" | "AbortError";

export interface CreateRequest {
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  excludeCredentials: string[];
  /** The page asked for the `credProps` extension. */
  credProps: boolean;
}

export interface GetRequest {
  rpId?: string;
  challenge: string;
  allowCredentials: string[];
}

export type Outcome =
  | { type: "fallback" }
  | { type: "error"; name: DomErrorName; message: string }
  | { type: "created"; result: PasskeyCreated }
  | { type: "signed"; result: PasskeySigned };

/** page -> content */
export type PageMessage =
  | { channel: typeof CHANNEL; dir: "request"; id: string; kind: "create"; request: CreateRequest }
  | { channel: typeof CHANNEL; dir: "request"; id: string; kind: "get"; request: GetRequest }
  /** The page's AbortSignal fired or its timeout ran out: close the prompt. */
  | { channel: typeof CHANNEL; dir: "cancel"; id: string };

/** content -> page */
export type BridgeMessage =
  | { channel: typeof CHANNEL; dir: "ack"; id: string }
  | { channel: typeof CHANNEL; dir: "outcome"; id: string; outcome: Outcome };

// ------------------------------------------------------------ base64url

const B64URL = /^[A-Za-z0-9_-]*$/;

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Throws on anything that isn't unpadded (or padded) base64url. */
export function b64urlDecode(text: string): Uint8Array<ArrayBuffer> {
  const t = text.replace(/=+$/, "");
  if (!B64URL.test(t) || t.length % 4 === 1) throw new Error("not base64url");
  const bin = atob(t.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((t.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Decoded length of a base64url string, or -1 if it isn't one. */
export function b64urlLength(text: unknown): number {
  if (typeof text !== "string" || !B64URL.test(text) || text.length % 4 === 1) return -1;
  return Math.floor((text.length * 3) / 4);
}

// ------------------------------------------------------------ page side: options -> request

/** The bytes of a BufferSource (ArrayBuffer or a view, from any frame), or null. */
export function bufferBytes(value: unknown): Uint8Array | null {
  if (value === null || typeof value !== "object") return null;
  const tag = Object.prototype.toString.call(value);
  if (tag === "[object ArrayBuffer]") return new Uint8Array(value as ArrayBuffer).slice();
  if (ArrayBuffer.isView(value)) {
    const v = value as ArrayBufferView;
    if (Object.prototype.toString.call(v.buffer) !== "[object ArrayBuffer]") return null; // SharedArrayBuffer
    return new Uint8Array(v.buffer, v.byteOffset, v.byteLength).slice();
  }
  return null;
}

function encoded(value: unknown, min: number, max: number): string | null {
  const bytes = bufferBytes(value);
  return bytes && bytes.length >= min && bytes.length <= max ? b64urlEncode(bytes) : null;
}

/** Ids of `public-key` descriptors; null if any is malformed or there are too many. */
function descriptorIds(list: unknown): string[] | null {
  if (list === undefined || list === null) return [];
  if (!Array.isArray(list) || list.length > LIMITS.credentials) return null;
  const ids: string[] = [];
  for (const d of list) {
    if (!d || typeof d !== "object") return null;
    const { type, id } = d as { type?: unknown; id?: unknown };
    if (type !== "public-key") continue; // unknown types are skipped, as browsers do
    const value = encoded(id, 1, LIMITS.credentialId);
    if (!value) return null;
    ids.push(value);
  }
  return ids;
}

function obj(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : null;
}

function rpIdOf(value: unknown): string | undefined | null {
  if (value === undefined) return undefined;
  return typeof value === "string" && value.length <= LIMITS.rpId ? value : null;
}

/** Whether `pubKeyCredParams` lets HideOS answer: it lists ES256, or is empty (the defaults include it). */
export function allowsEs256(params: unknown): boolean {
  if (!Array.isArray(params)) return false;
  if (params.length === 0) return true;
  return params.some((p) => obj(p)?.type === "public-key" && obj(p)?.alg === ES256);
}

/** `publicKey` of a create() call as HideOS would answer it, or null to leave it to the browser. */
export function serializeCreate(publicKey: unknown): CreateRequest | null {
  const pk = obj(publicKey);
  const rp = obj(pk?.rp);
  const user = obj(pk?.user);
  if (!pk || !rp || !user) return null;
  if (typeof rp.name !== "string" || typeof user.name !== "string" || typeof user.displayName !== "string") return null;
  if (!allowsEs256(pk.pubKeyCredParams)) return null;
  // The site wants a security key, not a passkey that lives with the user.
  if (obj(pk.authenticatorSelection)?.authenticatorAttachment === "cross-platform") return null;
  const rpId = rpIdOf(rp.id);
  const challenge = encoded(pk.challenge, 1, LIMITS.challenge);
  const userId = encoded(user.id, 1, LIMITS.userId);
  const excludeCredentials = descriptorIds(pk.excludeCredentials);
  if (rpId === null || !challenge || !userId || !excludeCredentials) return null;
  // Authenticators may shorten names; HideOS keeps 256 characters of each.
  const cut = (s: string) => s.slice(0, LIMITS.name);
  const request: CreateRequest = {
    rp: { name: cut(rp.name) },
    user: { id: userId, name: cut(user.name), displayName: cut(user.displayName) },
    challenge,
    excludeCredentials,
    credProps: obj(pk.extensions)?.credProps === true,
  };
  if (rpId !== undefined) request.rp.id = rpId;
  return request;
}

/** `publicKey` of a get() call as HideOS would answer it, or null to leave it to the browser. */
export function serializeGet(publicKey: unknown): GetRequest | null {
  const pk = obj(publicKey);
  if (!pk) return null;
  const rpId = rpIdOf(pk.rpId);
  const challenge = encoded(pk.challenge, 1, LIMITS.challenge);
  const allowCredentials = descriptorIds(pk.allowCredentials);
  if (rpId === null || !challenge || !allowCredentials) return null;
  // Only security keys of other kinds were allowed: nothing of ours can match.
  if (Array.isArray(pk.allowCredentials) && pk.allowCredentials.length > 0 && allowCredentials.length === 0) return null;
  const request: GetRequest = { challenge, allowCredentials };
  if (rpId !== undefined) request.rpId = rpId;
  return request;
}

/** Longest a request may wait for the user, and the default. */
export const MAX_WAIT_MS = 10 * 60_000;
export const DEFAULT_WAIT_MS = 5 * 60_000;
const MIN_WAIT_MS = 30_000;

export type PageDecision =
  | { handle: false; reason: string }
  | { handle: true; kind: "create"; request: CreateRequest; signal: AbortSignal | null; waitMs: number }
  | { handle: true; kind: "get"; request: GetRequest; signal: AbortSignal | null; waitMs: number };

/** Clamps the page's `timeout` the way browsers do. */
export function waitMs(timeout: unknown): number {
  if (typeof timeout !== "number" || !Number.isFinite(timeout) || timeout <= 0) return DEFAULT_WAIT_MS;
  return Math.min(MAX_WAIT_MS, Math.max(MIN_WAIT_MS, timeout));
}

/**
 * Whether HideOS should try a `navigator.credentials.create/get` call. Any
 * "no" hands the call, untouched, to the browser's own function.
 */
export function pageDecision(kind: "create" | "get", options: unknown): PageDecision {
  const o = obj(options);
  if (!o || !obj(o.publicKey)) return { handle: false, reason: "not a passkey request" };
  if (o.mediation === "conditional" || o.mediation === "silent") return { handle: false, reason: `mediation ${String(o.mediation)}` };
  for (const other of ["password", "federated", "identity", "otp"]) {
    if (o[other]) return { handle: false, reason: `also asks for ${other}` };
  }
  const signal = o.signal ?? null;
  if (signal !== null && !(typeof signal === "object" && "aborted" in signal)) return { handle: false, reason: "bad signal" };
  if ((signal as AbortSignal | null)?.aborted) return { handle: false, reason: "already aborted" };
  const timeout = waitMs(obj(o.publicKey)!.timeout);
  if (kind === "create") {
    const request = serializeCreate(o.publicKey);
    return request ? { handle: true, kind, request, signal: signal as AbortSignal | null, waitMs: timeout } : { handle: false, reason: "options HideOS can't answer" };
  }
  const request = serializeGet(o.publicKey);
  return request ? { handle: true, kind, request, signal: signal as AbortSignal | null, waitMs: timeout } : { handle: false, reason: "options HideOS can't answer" };
}

// ------------------------------------------------------------ content / background side: checking what came in

function str(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length <= max;
}

function b64Ok(value: unknown, min: number, max: number): value is string {
  const n = b64urlLength(value);
  return n >= min && n <= max;
}

function idList(value: unknown): value is string[] {
  return Array.isArray(value) && value.length <= LIMITS.credentials && value.every((id) => b64Ok(id, 1, LIMITS.credentialId));
}

/** A create request from the page, checked for shape and size; null if it isn't one. */
export function parseCreateRequest(value: unknown): CreateRequest | null {
  const v = obj(value);
  const rp = obj(v?.rp);
  const user = obj(v?.user);
  if (!v || !rp || !user) return null;
  if (rp.id !== undefined && !(typeof rp.id === "string" && rp.id.length <= LIMITS.rpId)) return null;
  if (!str(rp.name, LIMITS.name) || !str(user.name, LIMITS.name) || !str(user.displayName, LIMITS.name)) return null;
  if (!b64Ok(user.id, 1, LIMITS.userId) || !b64Ok(v.challenge, 1, LIMITS.challenge) || !idList(v.excludeCredentials)) return null;
  const out: CreateRequest = {
    rp: { name: rp.name },
    user: { id: user.id, name: user.name, displayName: user.displayName },
    challenge: v.challenge,
    excludeCredentials: [...v.excludeCredentials],
    credProps: v.credProps === true,
  };
  if (typeof rp.id === "string") out.rp.id = rp.id;
  return out;
}

/** A get request from the page, checked for shape and size; null if it isn't one. */
export function parseGetRequest(value: unknown): GetRequest | null {
  const v = obj(value);
  if (!v) return null;
  if (v.rpId !== undefined && !(typeof v.rpId === "string" && v.rpId.length <= LIMITS.rpId)) return null;
  if (!b64Ok(v.challenge, 1, LIMITS.challenge) || !idList(v.allowCredentials)) return null;
  const out: GetRequest = { challenge: v.challenge, allowCredentials: [...v.allowCredentials] };
  if (typeof v.rpId === "string") out.rpId = v.rpId;
  return out;
}

/** A page message, if `data` is one of ours. */
export function parsePageMessage(data: unknown): PageMessage | null {
  const d = obj(data);
  if (!d || d.channel !== CHANNEL || typeof d.id !== "string" || d.id.length > 64) return null;
  if (d.dir === "cancel") return { channel: CHANNEL, dir: "cancel", id: d.id };
  if (d.dir !== "request") return null;
  if (d.kind === "create") {
    const request = parseCreateRequest(d.request);
    return request ? { channel: CHANNEL, dir: "request", id: d.id, kind: "create", request } : null;
  }
  if (d.kind === "get") {
    const request = parseGetRequest(d.request);
    return request ? { channel: CHANNEL, dir: "request", id: d.id, kind: "get", request } : null;
  }
  return null;
}

/** The site a request is for, for the prompt: its rpId, else the page's host. */
export function effectiveRpId(rpId: string | undefined, origin: string): string {
  const id = rpId?.trim().toLowerCase();
  if (id) return id;
  try {
    return new URL(origin).hostname;
  } catch {
    return "";
  }
}

/** Whether browsers offer WebAuthn here: https, or http on localhost. */
export function passkeyOrigin(origin: string | null | undefined): boolean {
  if (!origin) return false;
  try {
    const u = new URL(origin);
    return u.protocol === "https:" || (u.protocol === "http:" && u.hostname === "localhost");
  } catch {
    return false;
  }
}

// ------------------------------------------------------------ page side: result -> credential

/** The page's WebAuthn interfaces, for prototypes and `instanceof`. */
export interface WebAuthnClasses {
  PublicKeyCredential: { prototype: object } | undefined;
  AuthenticatorAttestationResponse: { prototype: object } | undefined;
  AuthenticatorAssertionResponse: { prototype: object } | undefined;
}

function buffer(b64: string): ArrayBuffer {
  return b64urlDecode(b64).buffer;
}

function copy(b: ArrayBuffer): ArrayBuffer {
  return b.slice(0);
}

/**
 * An object shaped like the browser's own: own read-only properties shadow
 * the prototype's accessors (which only work on genuine objects), and the
 * prototype makes `instanceof` and `toString` come out right.
 */
function shaped<T extends object>(proto: object | undefined, props: Record<string, unknown>): T {
  const out = Object.create(proto ?? Object.prototype) as T;
  for (const [key, value] of Object.entries(props)) {
    Object.defineProperty(out, key, { value, enumerable: true, configurable: true, writable: false });
  }
  return out;
}

export interface RegistrationJSON {
  id: string;
  rawId: string;
  type: "public-key";
  authenticatorAttachment: "platform";
  clientExtensionResults: Record<string, unknown>;
  response: {
    clientDataJSON: string;
    attestationObject: string;
    authenticatorData: string;
    transports: string[];
    publicKey: string;
    publicKeyAlgorithm: number;
  };
}

export interface AuthenticationJSON {
  id: string;
  rawId: string;
  type: "public-key";
  authenticatorAttachment: "platform";
  clientExtensionResults: Record<string, unknown>;
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string };
}

/** The `PublicKeyCredential` create() resolves with. */
export function createdCredential(result: PasskeyCreated, request: CreateRequest, classes: WebAuthnClasses): PublicKeyCredential {
  // A fresh object each time, as the browser's are.
  const extensions = (): Record<string, unknown> => (request.credProps ? { credProps: { rk: true } } : {});
  const rawId = buffer(result.credentialId);
  const authData = buffer(result.authenticatorData);
  const publicKey = buffer(result.publicKey);
  const json = (): RegistrationJSON => ({
    id: result.credentialId,
    rawId: result.credentialId,
    type: "public-key",
    authenticatorAttachment: "platform",
    clientExtensionResults: extensions(),
    response: {
      clientDataJSON: result.clientDataJSON,
      attestationObject: result.attestationObject,
      authenticatorData: result.authenticatorData,
      transports: ["internal"],
      publicKey: result.publicKey,
      publicKeyAlgorithm: result.publicKeyAlgorithm,
    },
  });
  const response = shaped<AuthenticatorAttestationResponse>(classes.AuthenticatorAttestationResponse?.prototype, {
    clientDataJSON: buffer(result.clientDataJSON),
    attestationObject: buffer(result.attestationObject),
    getTransports: () => ["internal"],
    getAuthenticatorData: () => copy(authData),
    getPublicKey: () => copy(publicKey),
    getPublicKeyAlgorithm: () => result.publicKeyAlgorithm,
    toJSON: () => json().response,
  });
  return shaped<PublicKeyCredential>(classes.PublicKeyCredential?.prototype, {
    id: result.credentialId,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response,
    getClientExtensionResults: extensions,
    toJSON: json,
  });
}

/** The `PublicKeyCredential` get() resolves with. */
export function signedCredential(result: PasskeySigned, classes: WebAuthnClasses): PublicKeyCredential {
  const json = (): AuthenticationJSON => {
    const response: AuthenticationJSON["response"] = {
      clientDataJSON: result.clientDataJSON,
      authenticatorData: result.authenticatorData,
      signature: result.signature,
    };
    if (result.userHandle) response.userHandle = result.userHandle;
    return {
      id: result.credentialId,
      rawId: result.credentialId,
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response,
    };
  };
  const response = shaped<AuthenticatorAssertionResponse>(classes.AuthenticatorAssertionResponse?.prototype, {
    clientDataJSON: buffer(result.clientDataJSON),
    authenticatorData: buffer(result.authenticatorData),
    signature: buffer(result.signature),
    userHandle: result.userHandle ? buffer(result.userHandle) : null,
    toJSON: () => json().response,
  });
  return shaped<PublicKeyCredential>(classes.PublicKeyCredential?.prototype, {
    id: result.credentialId,
    rawId: buffer(result.credentialId),
    type: "public-key",
    authenticatorAttachment: "platform",
    response,
    getClientExtensionResults: () => ({}),
    toJSON: json,
  });
}

// ------------------------------------------------------------ page side: talking to the content script

export interface Messenger {
  post(message: PageMessage): void;
  /** Calls `handler` with each message posted to this window; returns an unsubscribe. */
  listen(handler: (data: unknown) => void): () => void;
}

/** How long the content script has to say it's there before the browser takes over. */
export const ACK_MS = 1500;

export interface AskOptions {
  signal: AbortSignal | null;
  waitMs: number;
  ackMs?: number;
  newId?: () => string;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

let counter = 0;

/**
 * Sends a request to the content script and waits for its outcome. No
 * answer in time (no content script in this frame, say) means "fallback";
 * the page's AbortSignal rejects with its reason, and running out of time
 * with NotAllowedError, as browsers do. Either closes the prompt.
 */
export function askContent(messenger: Messenger, decision: Extract<PageDecision, { handle: true }>, opts: AskOptions): Promise<Outcome> {
  const setTimer = opts.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
  const clearTimer = opts.clearTimer ?? ((h) => clearTimeout(h as ReturnType<typeof setTimeout>));
  const id = opts.newId?.() ?? `${Date.now().toString(36)}-${(counter++).toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  return new Promise<Outcome>((resolve, reject) => {
    let settled = false;
    const timers: unknown[] = [];
    const finish = (fn: () => void, cancel: boolean) => {
      if (settled) return;
      settled = true;
      for (const t of timers) clearTimer(t);
      unlisten();
      opts.signal?.removeEventListener("abort", onAbort);
      if (cancel) messenger.post({ channel: CHANNEL, dir: "cancel", id });
      fn();
    };
    const onAbort = () => finish(() => reject(opts.signal?.reason ?? new DOMException("The operation was aborted.", "AbortError")), true);
    const unlisten = messenger.listen((data) => {
      const d = obj(data);
      if (!d || d.channel !== CHANNEL || d.id !== id) return;
      if (d.dir === "ack") {
        clearTimer(timers[0]);
        return;
      }
      if (d.dir === "outcome" && obj(d.outcome)) finish(() => resolve(d.outcome as Outcome), false);
    });
    opts.signal?.addEventListener("abort", onAbort);
    timers.push(setTimer(() => finish(() => resolve({ type: "fallback" }), true), opts.ackMs ?? ACK_MS));
    timers.push(setTimer(() => finish(() => reject(new DOMException("The operation either timed out or was not allowed.", "NotAllowedError")), true), decision.waitMs));
    messenger.post(
      decision.kind === "create"
        ? { channel: CHANNEL, dir: "request", id, kind: "create", request: decision.request }
        : { channel: CHANNEL, dir: "request", id, kind: "get", request: decision.request },
    );
  });
}
