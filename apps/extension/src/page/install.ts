// The wrapper itself, with the window injected so tests can run it in jsdom.

import { askContent, CHANNEL, createdCredential, pageDecision, signedCredential, type Messenger, type Outcome, type PageMessage, type WebAuthnClasses } from "../shared/passkey";

type CredentialFn = (this: CredentialsContainer, ...args: unknown[]) => Promise<Credential | null>;

interface PageWindow {
  postMessage(message: unknown, targetOrigin: string): void;
  addEventListener(type: "message", fn: (e: MessageEvent) => void): void;
  removeEventListener(type: "message", fn: (e: MessageEvent) => void): void;
  location: { origin: string };
  CredentialsContainer?: { prototype: CredentialsContainer };
  PublicKeyCredential?: { prototype: object };
  AuthenticatorAttestationResponse?: { prototype: object };
  AuthenticatorAssertionResponse?: { prototype: object };
}

/** Our own window's messages, from our own window only. */
export function windowMessenger(win: PageWindow): Messenger {
  const post = win.postMessage.bind(win);
  const origin = win.location.origin;
  return {
    post: (message: PageMessage) => post(message, origin),
    listen(handler) {
      const fn = (e: MessageEvent) => {
        if (e.source === (win as unknown) && e.data?.channel === CHANNEL) handler(e.data);
      };
      win.addEventListener("message", fn);
      return () => win.removeEventListener("message", fn);
    },
  };
}

/** Replaces `create` and `get` on CredentialsContainer.prototype. Returns whether it did. */
export function installWebAuthn(win: PageWindow, messenger: Messenger = windowMessenger(win)): boolean {
  const proto = win.CredentialsContainer?.prototype;
  // No WebAuthn here (an insecure page), or an opaque origin we never handle.
  if (!proto || !win.PublicKeyCredential || win.location.origin === "null") return false;
  const classes: WebAuthnClasses = {
    PublicKeyCredential: win.PublicKeyCredential,
    AuthenticatorAttestationResponse: win.AuthenticatorAttestationResponse,
    AuthenticatorAssertionResponse: win.AuthenticatorAssertionResponse,
  };

  const wrap = (kind: "create" | "get"): boolean => {
    const descriptor = Object.getOwnPropertyDescriptor(proto, kind);
    const original = descriptor?.value as CredentialFn | undefined;
    if (typeof original !== "function") return false;
    const wrapped = {
      // A method with rest arguments, so `name` and `length` match the original's.
      [kind](this: CredentialsContainer, ...args: unknown[]): Promise<Credential | null> {
        const decision = pageDecision(kind, args[0]);
        if (!decision.handle) return Reflect.apply(original, this, args);
        return askContent(messenger, decision, { signal: decision.signal, waitMs: decision.waitMs }).then((outcome: Outcome) => {
          switch (outcome.type) {
            case "fallback":
              return Reflect.apply(original, this, args);
            case "error":
              throw new DOMException(outcome.message, outcome.name);
            case "created":
              if (decision.kind !== "create") break;
              return createdCredential(outcome.result, decision.request, classes);
            case "signed":
              return signedCredential(outcome.result, classes);
          }
          throw new DOMException("HideOS sent an unexpected answer.", "NotAllowedError");
        });
      },
    }[kind]!;
    Object.defineProperty(proto, kind, { ...descriptor, value: wrapped });
    return true;
  };
  const created = wrap("create");
  const got = wrap("get");
  return created || got;
}
