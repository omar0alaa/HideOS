// Save capture: when a login form is submitted, read the username and
// password and hand them to the background, which asks the app (`check_save`)
// whether to offer the save bar.
//
// Triggers, all in the capture phase so they run before page handlers can
// clear the fields or navigate away, and all ignoring synthetic events:
//   - the submit event of a <form>
//   - a click on the form's submit button (form-less SPA pages have no submit event)
//   - Enter in a field of the form
// Step 1 of a two-step login only remembers the username for step 2.
//
// The password is read at that moment and sent once; nothing is kept here
// apart from a 2-second signature to swallow the duplicate that a click
// followed by a submit event produces.

import type { FormStep } from "../shared/messages";
import { formFields, isSubmitTrigger, type LoginForm } from "./detect";

export interface CapturedLogin {
  username: string;
  password: string;
  step: FormStep;
}

export type CaptureEvent = { kind: "capture"; login: CapturedLogin } | { kind: "username"; username: string };

/** Reads what a submit of this form would save, or null if there's nothing to save. */
export function readForm(form: LoginForm): CaptureEvent | null {
  if (form.step === "username_only") {
    const username = form.username?.value.trim() ?? "";
    return username ? { kind: "username", username } : null;
  }
  const password = form.password?.value ?? "";
  if (!password) return null;
  if (form.confirm && form.confirm.value && form.confirm.value !== password) return null; // mismatched new passwords
  const username = (form.username?.value || form.hiddenUsername?.value || "").trim();
  const step: FormStep = form.step === "password_only" ? "password_only" : form.step;
  return { kind: "capture", login: { username, password, step } };
}

const DEDUPE_MS = 2000;

export interface CaptureOptions {
  /** Current forms; called at event time so it reflects SPA re-renders. */
  forms: () => LoginForm[];
  emit: (event: CaptureEvent) => void;
  now?: () => number;
  /** Ignore events the page synthesised (default true; jsdom tests turn it off). */
  requireTrusted?: boolean;
}

/** Installs the listeners; returns a function that removes them. */
export function installCapture(doc: Document, opts: CaptureOptions): () => void {
  const now = opts.now ?? (() => Date.now());
  const trusted = (e: Event) => e.isTrusted || opts.requireTrusted === false;
  let last: { sig: string; at: number } | null = null;

  const fire = (form: LoginForm) => {
    const event = readForm(form);
    if (!event) return;
    const sig = event.kind === "capture" ? `c\u0000${event.login.username}\u0000${event.login.password}` : `u\u0000${event.username}`;
    const t = now();
    if (last && last.sig === sig && t - last.at < DEDUPE_MS) return;
    last = { sig, at: t };
    // Don't keep the password around longer than the dedupe window.
    setTimeout(() => {
      if (last?.sig === sig) last = null;
    }, DEDUPE_MS);
    opts.emit(event);
  };

  const formFor = (target: EventTarget | null): LoginForm | undefined => {
    if (!(target instanceof Element)) return undefined;
    return opts.forms().find((f) => f.container === target || f.container.contains(target) || (f.formElement !== null && (target as HTMLInputElement).form === f.formElement));
  };

  const onSubmit = (e: Event) => {
    if (!trusted(e)) return;
    const form = formFor(e.target);
    if (form) fire(form);
  };

  const onClick = (e: Event) => {
    if (!trusted(e)) return;
    const target = e.target instanceof Element ? e.target : null;
    if (!target) return;
    for (const form of opts.forms()) {
      if (isSubmitTrigger(target, form)) {
        fire(form);
        return;
      }
    }
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (!trusted(e) || e.key !== "Enter" || e.isComposing) return;
    const target = e.target;
    if (!(target instanceof HTMLInputElement)) return;
    const form = opts.forms().find((f) => formFields(f).includes(target));
    if (form) fire(form);
  };

  doc.addEventListener("submit", onSubmit, true);
  doc.addEventListener("click", onClick, true);
  doc.addEventListener("keydown", onKeyDown, true);
  return () => {
    doc.removeEventListener("submit", onSubmit, true);
    doc.removeEventListener("click", onClick, true);
    doc.removeEventListener("keydown", onKeyDown, true);
    last = null;
  };
}
