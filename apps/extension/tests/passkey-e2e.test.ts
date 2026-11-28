// @vitest-environment node
// End to end without a browser: what the app's passkey ops returned (written
// by the Rust test `passkey_vectors_for_the_extension`, see the fixture's
// header there), turned into the page's PublicKeyCredential by the same code
// the page-world script uses, then checked by SimpleWebAuthn's server
// library the way a site would.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { verifyAuthenticationResponse, verifyRegistrationResponse, type WebAuthnCredential } from "@simplewebauthn/server";
import { describe, expect, it } from "vitest";
import { createdCredential, signedCredential, type CreateRequest, type RegistrationJSON, type AuthenticationJSON } from "../src/shared/passkey";
import type { PasskeyCreated, PasskeySigned } from "../src/shared/protocol";

interface Vectors {
  rpId: string;
  origin: string;
  create: { op: { challenge: string; userId: string; userName: string; userDisplayName: string; rpName: string }; result: PasskeyCreated };
  get: { op: { challenge: string }; result: PasskeySigned };
}

const v = JSON.parse(readFileSync(join(__dirname, "fixtures", "passkey-ops.json"), "utf8")) as Vectors;
const none = { PublicKeyCredential: undefined, AuthenticatorAttestationResponse: undefined, AuthenticatorAssertionResponse: undefined };

const request: CreateRequest = {
  rp: { id: v.rpId, name: v.create.op.rpName },
  user: { id: v.create.op.userId, name: v.create.op.userName, displayName: v.create.op.userDisplayName },
  challenge: v.create.op.challenge,
  excludeCredentials: [],
  credProps: true,
};

const registration = createdCredential(v.create.result, request, none).toJSON() as unknown as RegistrationJSON;
const authentication = signedCredential(v.get.result, none).toJSON() as unknown as AuthenticationJSON;

async function register(overrides: { expectedOrigin?: string; expectedChallenge?: string; expectedRPID?: string } = {}) {
  return verifyRegistrationResponse({
    response: registration,
    expectedChallenge: v.create.op.challenge,
    expectedOrigin: v.origin,
    expectedRPID: v.rpId,
    requireUserVerification: true,
    ...overrides,
  });
}

async function credential(): Promise<WebAuthnCredential> {
  const r = await register();
  return r.registrationInfo!.credential;
}

async function signIn(overrides: { expectedOrigin?: string; expectedChallenge?: string; expectedRPID?: string } = {}) {
  return verifyAuthenticationResponse({
    response: authentication,
    expectedChallenge: v.get.op.challenge,
    expectedOrigin: v.origin,
    expectedRPID: v.rpId,
    credential: await credential(),
    requireUserVerification: true,
    ...overrides,
  });
}

describe("passkeys end to end (SimpleWebAuthn)", () => {
  it("a site accepts the registration", async () => {
    const r = await register();
    expect(r.verified).toBe(true);
    const info = r.registrationInfo!;
    expect(info.fmt).toBe("none");
    expect(info.credential.id).toBe(v.create.result.credentialId);
    expect(info.credentialDeviceType).toBe("multiDevice");
    expect(info.credentialBackedUp).toBe(true);
    expect(info.userVerified).toBe(true);
    expect(registration.clientExtensionResults).toEqual({ credProps: { rk: true } });
  });

  it("and the sign-in with that passkey", async () => {
    const r = await signIn();
    expect(r.verified).toBe(true);
    expect(r.authenticationInfo.credentialID).toBe(v.create.result.credentialId);
    expect(authentication.response.userHandle).toBe(v.create.op.userId);
  });

  it("a wrong origin fails both", async () => {
    await expect(register({ expectedOrigin: "https://login.examp1e.com" })).rejects.toThrow(/origin/i);
    await expect(signIn({ expectedOrigin: "https://evil.example.org" })).rejects.toThrow(/origin/i);
  });

  it("a wrong challenge fails both", async () => {
    const other = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    await expect(register({ expectedChallenge: other })).rejects.toThrow(/challenge/i);
    await expect(signIn({ expectedChallenge: other })).rejects.toThrow(/challenge/i);
  });

  it("another site id fails both", async () => {
    await expect(register({ expectedRPID: "other.com" })).rejects.toThrow(/rp ?id/i);
    await expect(signIn({ expectedRPID: "login.example.com" })).rejects.toThrow(/rp ?id/i);
  });

  it("a tampered signature fails", async () => {
    const sig = authentication.response.signature;
    const flipped = sig.slice(0, 20) + (sig[20] === "A" ? "B" : "A") + sig.slice(21);
    const r = await verifyAuthenticationResponse({
      response: { ...authentication, response: { ...authentication.response, signature: flipped } },
      expectedChallenge: v.get.op.challenge,
      expectedOrigin: v.origin,
      expectedRPID: v.rpId,
      credential: await credential(),
    }).catch(() => ({ verified: false }));
    expect(r.verified).toBe(false);
  });
});
