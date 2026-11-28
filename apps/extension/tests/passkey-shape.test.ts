import { describe, expect, it } from "vitest";
import {
  allowsEs256,
  b64urlDecode,
  b64urlEncode,
  createdCredential,
  effectiveRpId,
  pageDecision,
  parseCreateRequest,
  parseGetRequest,
  parsePageMessage,
  passkeyOrigin,
  serializeCreate,
  serializeGet,
  signedCredential,
  waitMs,
  type CreateRequest,
  type WebAuthnClasses,
} from "../src/shared/passkey";
import type { PasskeyCreated, PasskeySigned } from "../src/shared/protocol";

const bytes = (...b: number[]) => new Uint8Array(b);
const enc = (s: string) => new TextEncoder().encode(s);

function createOptions(over: Record<string, unknown> = {}) {
  return {
    rp: { id: "example.com", name: "Example" },
    user: { id: enc("user-1"), name: "ada@example.com", displayName: "Ada" },
    challenge: new Uint8Array(32).fill(7).buffer,
    pubKeyCredParams: [
      { type: "public-key", alg: -8 },
      { type: "public-key", alg: -7 },
    ],
    excludeCredentials: [{ type: "public-key", id: new DataView(bytes(1, 2, 3).buffer) }],
    extensions: { credProps: true },
    ...over,
  };
}

describe("base64url", () => {
  it("round-trips and refuses what isn't base64url", () => {
    for (const [b, t] of [
      [bytes(), ""],
      [enc("f"), "Zg"],
      [enc("fo"), "Zm8"],
      [enc("foo"), "Zm9v"],
      [bytes(0xfb, 0xff, 0xfe), "-__-"],
    ] as const) {
      expect(b64urlEncode(b)).toBe(t);
      expect([...b64urlDecode(t)]).toEqual([...b]);
    }
    expect([...b64urlDecode("Zm8=")]).toEqual([...enc("fo")]);
    for (const bad of ["Z", "Zm9v!", "Zm+v", "a/b"]) expect(() => b64urlDecode(bad)).toThrow();
  });
});

describe("serialising the page's options", () => {
  it("create: every BufferSource kind becomes base64url, and it reads back the same", () => {
    const req = serializeCreate(createOptions())!;
    expect(req).toEqual({
      rp: { id: "example.com", name: "Example" },
      user: { id: b64urlEncode(enc("user-1")), name: "ada@example.com", displayName: "Ada" },
      challenge: b64urlEncode(new Uint8Array(32).fill(7)),
      excludeCredentials: ["AQID"],
      credProps: true,
    });
    // What the content script and background accept is exactly what was sent.
    expect(parseCreateRequest(JSON.parse(JSON.stringify(req)))).toEqual(req);
    // No rp.id: the page's host is used, decided later.
    const noId = serializeCreate(createOptions({ rp: { name: "Example" } }))!;
    expect(noId.rp).toEqual({ name: "Example" });
    expect(parseCreateRequest(noId)).toEqual(noId);
  });

  it("create: requests HideOS can't answer are left to the browser", () => {
    const user = { id: enc("u"), name: "a", displayName: "A" };
    for (const [why, over] of [
      ["no ES256", { pubKeyCredParams: [{ type: "public-key", alg: -257 }] }],
      ["security key wanted", { authenticatorSelection: { authenticatorAttachment: "cross-platform" } }],
      ["user id over 64 bytes", { user: { ...user, id: new Uint8Array(65) } }],
      ["empty user id", { user: { ...user, id: new Uint8Array(0) } }],
      ["user id not a buffer", { user: { ...user, id: "user-1" } }],
      ["challenge too long", { challenge: new Uint8Array(1025) }],
      ["no challenge", { challenge: undefined }],
      ["name not a string", { rp: { name: 42 } }],
      ["bad exclude id", { excludeCredentials: [{ type: "public-key", id: "AQID" }] }],
      ["too many excluded", { excludeCredentials: Array.from({ length: 257 }, () => ({ type: "public-key", id: bytes(1) })) }],
    ] as const) {
      expect(serializeCreate(createOptions(over as Record<string, unknown>)), why).toBeNull();
    }
    expect(allowsEs256([])).toBe(true); // the defaults include ES256
    expect(allowsEs256(undefined)).toBe(false);
    // Unknown descriptor types are skipped, not fatal.
    expect(serializeCreate(createOptions({ excludeCredentials: [{ type: "future", id: "x" }] }))!.excludeCredentials).toEqual([]);
    // Long names are cut to what HideOS keeps.
    expect(serializeCreate(createOptions({ rp: { name: "n".repeat(900) } }))!.rp.name).toHaveLength(256);
  });

  it("get: allowCredentials and rpId carry over; only foreign ids means nothing of ours can match", () => {
    const req = serializeGet({ challenge: bytes(1, 2, 3), rpId: "example.com", allowCredentials: [{ type: "public-key", id: bytes(9) }] })!;
    expect(req).toEqual({ challenge: "AQID", rpId: "example.com", allowCredentials: ["CQ"] });
    expect(parseGetRequest(JSON.parse(JSON.stringify(req)))).toEqual(req);
    expect(serializeGet({ challenge: bytes(1) })).toEqual({ challenge: "AQ", allowCredentials: [] });
    expect(serializeGet({ challenge: bytes(1), allowCredentials: [{ type: "other", id: bytes(1) }] })).toBeNull();
    expect(serializeGet({ challenge: bytes(1), rpId: "x".repeat(254) })).toBeNull();
    expect(serializeGet({})).toBeNull();
  });

  it("checks what comes from the page again, by shape and size", () => {
    const good = serializeCreate(createOptions())!;
    for (const bad of [
      null,
      "x",
      { ...good, challenge: "not base64!" },
      { ...good, user: { ...good.user, id: b64urlEncode(new Uint8Array(65)) } },
      { ...good, user: { ...good.user, name: "n".repeat(257) } },
      { ...good, excludeCredentials: "AQID" },
      { ...good, rp: { name: "x", id: 5 } },
    ]) {
      expect(parseCreateRequest(bad)).toBeNull();
    }
    expect(parseGetRequest({ challenge: "", allowCredentials: [] })).toBeNull();
    expect(parseGetRequest({ challenge: "AQ", allowCredentials: ["*"] })).toBeNull();
    expect(parsePageMessage({ channel: "hideos-passkey", dir: "request", id: "1", kind: "create", request: good })).toMatchObject({ kind: "create" });
    expect(parsePageMessage({ channel: "hideos-passkey", dir: "request", id: "1", kind: "delete", request: good })).toBeNull();
    expect(parsePageMessage({ channel: "other", dir: "cancel", id: "1" })).toBeNull();
    expect(parsePageMessage({ channel: "hideos-passkey", dir: "cancel", id: "x".repeat(65) })).toBeNull();
  });
});

describe("when HideOS steps aside", () => {
  it("leaves everything but plain passkey requests to the browser", () => {
    const pk = createOptions();
    expect(pageDecision("create", undefined).handle).toBe(false);
    expect(pageDecision("create", { password: true }).handle).toBe(false);
    expect(pageDecision("get", { publicKey: { challenge: bytes(1) }, mediation: "conditional" }).handle).toBe(false);
    expect(pageDecision("get", { publicKey: { challenge: bytes(1) }, mediation: "silent" }).handle).toBe(false);
    expect(pageDecision("get", { publicKey: { challenge: bytes(1) }, password: true }).handle).toBe(false);
    const aborted = new AbortController();
    aborted.abort();
    expect(pageDecision("create", { publicKey: pk, signal: aborted.signal }).handle).toBe(false);
    expect(pageDecision("create", { publicKey: { ...pk, pubKeyCredParams: [{ type: "public-key", alg: -257 }] } }).handle).toBe(false);

    const yes = pageDecision("create", { publicKey: pk, mediation: "optional" });
    expect(yes).toMatchObject({ handle: true, kind: "create", signal: null, waitMs: 300_000 });
    const signal = new AbortController().signal;
    expect(pageDecision("get", { publicKey: { challenge: bytes(1), timeout: 60_000 }, signal })).toMatchObject({ handle: true, kind: "get", signal, waitMs: 60_000 });
  });

  it("clamps the page's timeout and knows which origins have WebAuthn", () => {
    expect(waitMs(undefined)).toBe(300_000);
    expect(waitMs(1)).toBe(30_000);
    expect(waitMs(10 ** 9)).toBe(600_000);
    expect(passkeyOrigin("https://a.com")).toBe(true);
    expect(passkeyOrigin("http://localhost:3000")).toBe(true);
    expect(passkeyOrigin("http://a.com")).toBe(false);
    expect(passkeyOrigin("chrome-extension://x")).toBe(false);
    expect(effectiveRpId(undefined, "https://login.example.com")).toBe("login.example.com");
    expect(effectiveRpId(" Example.COM ", "https://login.example.com")).toBe("example.com");
  });
});

// Stand-ins for the browser's interfaces: their accessors refuse objects the
// browser didn't make, as the real ones do.
function webauthnClasses(): WebAuthnClasses & { Credential: { prototype: object } } {
  class Credential {}
  class PublicKeyCredential extends Credential {}
  class AuthenticatorResponse {}
  class AuthenticatorAttestationResponse extends AuthenticatorResponse {}
  class AuthenticatorAssertionResponse extends AuthenticatorResponse {}
  const illegal = {
    get() {
      throw new TypeError("Illegal invocation");
    },
  };
  for (const name of ["id", "type"]) Object.defineProperty(Credential.prototype, name, illegal);
  for (const name of ["rawId", "response", "authenticatorAttachment"]) Object.defineProperty(PublicKeyCredential.prototype, name, illegal);
  Object.defineProperty(AuthenticatorResponse.prototype, "clientDataJSON", illegal);
  Object.defineProperty(PublicKeyCredential.prototype, Symbol.toStringTag, { value: "PublicKeyCredential" });
  return { Credential, PublicKeyCredential, AuthenticatorAttestationResponse, AuthenticatorAssertionResponse };
}

const created: PasskeyCreated = {
  credentialId: b64urlEncode(bytes(1, 2, 3, 4)),
  clientDataJSON: b64urlEncode(enc('{"type":"webauthn.create"}')),
  attestationObject: b64urlEncode(bytes(0xa3, 1)),
  authenticatorData: b64urlEncode(bytes(5, 6, 7)),
  publicKey: b64urlEncode(bytes(0x30, 0x59)),
  publicKeyAlgorithm: -7,
};

const signed: PasskeySigned = {
  credentialId: b64urlEncode(bytes(1, 2, 3, 4)),
  clientDataJSON: b64urlEncode(enc('{"type":"webauthn.get"}')),
  authenticatorData: b64urlEncode(bytes(5, 6)),
  signature: b64urlEncode(bytes(0x30, 0x44)),
  userHandle: b64urlEncode(enc("user-1")),
};

const req = (credProps: boolean): CreateRequest => ({
  rp: { name: "Example" },
  user: { id: "dQ", name: "u", displayName: "U" },
  challenge: "AQ",
  excludeCredentials: [],
  credProps,
});

const view = (b: ArrayBuffer) => [...new Uint8Array(b)];

describe("the credential the page gets", () => {
  it("create: a PublicKeyCredential with an attestation response, as the browser's", () => {
    const c = webauthnClasses();
    const cred = createdCredential(created, req(true), c) as PublicKeyCredential & { toJSON(): Record<string, unknown> };
    expect(cred).toBeInstanceOf(c.PublicKeyCredential as never);
    expect(cred).toBeInstanceOf(c.Credential as never);
    expect(Object.prototype.toString.call(cred)).toBe("[object PublicKeyCredential]");
    expect(cred.type).toBe("public-key");
    expect(cred.id).toBe("AQIDBA");
    expect(view(cred.rawId)).toEqual([1, 2, 3, 4]);
    expect(cred.rawId).toBe(cred.rawId); // the same object every time
    expect(cred.authenticatorAttachment).toBe("platform");
    expect(cred.getClientExtensionResults()).toEqual({ credProps: { rk: true } });

    const r = cred.response as AuthenticatorAttestationResponse;
    expect(r).toBeInstanceOf(c.AuthenticatorAttestationResponse as never);
    expect(JSON.parse(new TextDecoder().decode(r.clientDataJSON))).toEqual({ type: "webauthn.create" });
    expect(view(r.attestationObject)).toEqual([0xa3, 1]);
    expect(r.getTransports()).toEqual(["internal"]);
    expect(r.getPublicKeyAlgorithm()).toBe(-7);
    expect(view(r.getPublicKey()!)).toEqual([0x30, 0x59]);
    expect(view(r.getAuthenticatorData())).toEqual([5, 6, 7]);
    // A copy each time, so the page can't change what we hold.
    new Uint8Array(r.getAuthenticatorData())[0] = 99;
    expect(view(r.getAuthenticatorData())).toEqual([5, 6, 7]);

    expect(JSON.parse(JSON.stringify(cred))).toEqual({
      id: "AQIDBA",
      rawId: "AQIDBA",
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: { credProps: { rk: true } },
      response: {
        clientDataJSON: created.clientDataJSON,
        attestationObject: created.attestationObject,
        authenticatorData: created.authenticatorData,
        transports: ["internal"],
        publicKey: created.publicKey,
        publicKeyAlgorithm: -7,
      },
    });
    // Without credProps asked for, no extension results.
    expect(createdCredential(created, req(false), c).getClientExtensionResults()).toEqual({});
  });

  it("get: a PublicKeyCredential with an assertion response", () => {
    const c = webauthnClasses();
    const cred = signedCredential(signed, c) as PublicKeyCredential & { toJSON(): Record<string, unknown> };
    expect(cred).toBeInstanceOf(c.PublicKeyCredential as never);
    const r = cred.response as AuthenticatorAssertionResponse;
    expect(r).toBeInstanceOf(c.AuthenticatorAssertionResponse as never);
    expect(view(r.authenticatorData)).toEqual([5, 6]);
    expect(view(r.signature)).toEqual([0x30, 0x44]);
    expect(new TextDecoder().decode(r.userHandle!)).toBe("user-1");
    expect(cred.getClientExtensionResults()).toEqual({});
    expect(cred.toJSON()).toEqual({
      id: "AQIDBA",
      rawId: "AQIDBA",
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response: { clientDataJSON: signed.clientDataJSON, authenticatorData: signed.authenticatorData, signature: signed.signature, userHandle: signed.userHandle },
    });
    // No user handle: null, and left out of the JSON.
    const anonymous = signedCredential({ ...signed, userHandle: "" }, c);
    expect((anonymous.response as AuthenticatorAssertionResponse).userHandle).toBeNull();
    expect((anonymous.toJSON() as { response: object }).response).not.toHaveProperty("userHandle");
  });
});
