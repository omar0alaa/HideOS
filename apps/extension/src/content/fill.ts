// Setting field values so that page frameworks notice.
//
// React, Vue, Angular and friends keep their own copy of an input's value.
// React in particular overrides `value` on the element instance to track the
// last value it set, and only fires onChange when the DOM value differs from
// that copy. Assigning `input.value = x` from the page's world would update
// React's copy too, and the change would be swallowed. So we call the native
// setter from HTMLInputElement.prototype directly (bypassing any instance
// override), then dispatch `input` and `change` events, as a user's typing
// would. In a content script's isolated world the instance override is
// invisible anyway; using the prototype setter makes it work in both.

import type { LoginForm } from "./detect";
import { isVisible } from "./visibility";

export function setFieldValue(input: HTMLInputElement, value: string): void {
  const win = input.ownerDocument.defaultView ?? window;
  const proto = win.HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  if (input.ownerDocument.activeElement !== input) {
    try {
      input.focus({ preventScroll: true });
    } catch {
      // some pages make focus() throw; filling still works
    }
  }
  if (setter) setter.call(input, value);
  else input.value = value;
  const InputEventCtor = win.InputEvent ?? win.Event;
  input.dispatchEvent(new InputEventCtor("input", { bubbles: true, composed: true, inputType: "insertReplacementText" } as InputEventInit));
  input.dispatchEvent(new win.Event("change", { bubbles: true }));
}

export interface Credentials {
  username: string;
  password: string;
}

/**
 * Fills the visible fields of one form. Returns true if anything was filled.
 * Hidden fields are never filled, so honeypots stay empty.
 */
export function fillForm(form: LoginForm, creds: Credentials): boolean {
  let filled = false;
  const user = form.step === "signup" || form.step === "change" ? null : form.username;
  if (user && creds.username && isVisible(user) && !user.readOnly && !user.disabled) {
    setFieldValue(user, creds.username);
    filled = true;
  }
  const pw = form.step === "login" || form.step === "password_only" ? form.password : null;
  if (pw && creds.password && isVisible(pw) && !pw.readOnly && !pw.disabled) {
    setFieldValue(pw, creds.password);
    filled = true;
  }
  return filled;
}
