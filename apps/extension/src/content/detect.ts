// Login form detection. Pure DOM logic, no extension APIs, so it runs in tests.
//
// A "form" here is a group of fields that belong together: a real <form>
// (via input.form, which also honours the form= attribute), or, for pages that
// render fields without one, the nearest ancestor that holds the password, the
// field before it and a button. Each group is classified:
//
//   login          username + current password
//   password_only  a password with no visible username (step 2 of a two-step login)
//   username_only  a lone username/email field with a continue button (step 1)
//   signup         a new password (+ confirm); saved as one login, not two
//   change         current + new (+ confirm); the new one is saved
//
// Only visible fields count, so hidden honeypots are ignored.

import { isVisible } from "./visibility";

export type DetectedStep = "login" | "password_only" | "username_only" | "signup" | "change";

export interface LoginForm {
  /** The <form>, or the synthetic container for form-less pages. */
  container: Element;
  formElement: HTMLFormElement | null;
  step: DetectedStep;
  username: HTMLInputElement | null;
  /** The password to fill (login) or to save (signup/change: the new one). */
  password: HTMLInputElement | null;
  currentPassword: HTMLInputElement | null;
  confirm: HTMLInputElement | null;
  /** A non-visible field holding the username on step 2 (e.g. autocomplete=username, type=hidden). */
  hiddenUsername: HTMLInputElement | null;
  submit: HTMLElement | null;
}

const TEXTLIKE = new Set(["", "text", "email", "tel", "number", "url"]);
const USER_RE = /user|login|e-?mail|mail|account|identifier|ident|nick|uid|member|signin|log_?on|alias|phone|mobile|benutzer|usuario|utilisateur|courriel/i;
const STRONG_USER_RE = /^(user(_?name)?|login(_?id|_?name)?|e-?mail(_?address)?|identifier|account(_?name)?|signin|username_or_email|login_?field|session\[(login|email|username)\]|user\[(login|email|username)\])$/i;
const NOT_USER_RE = /search|query|captcha|otp|one.?time|2fa|totp|token|coupon|promo|voucher|zip|postal|city|street|first.?name|last.?name|given.?name|family.?name|surname|company|birth|\bage\b|amount|qty|quantity|price|card.?number|cvv|cvc|iban|subject|message|comment|website|honeypot|hp_|\btrap\b/i;
const NEW_PW_RE = /new|neu|nouveau|nuevo|create|choose|set_?pass|signup|register|reg_/i;
const CONFIRM_RE = /confirm|repeat|retype|re-?enter|reenter|verify|verif|again|wiederhol|password_?2|pass_?2|pwd_?2|re_?pass|re_?pw|password_?confirmation|cpass|conf/i;
const CURRENT_PW_RE = /current|existing|\bold\b|old_?pass|old_?pw|oldpwd|_old\b|\bold_/i;
const SUBMIT_RE = /log\s*-?\s*in|sign\s*-?\s*in|sign\s*-?\s*on|continue|next|submit|proceed|enter|go\b|weiter|anmelden|connexion|se connecter|iniciar|entrar|accedi|login|sign\s*-?\s*up|register|create|join|save|change|update|reset|done|ok\b/i;
const NOT_SUBMIT_RE = /show|hide|reveal|toggle|forgot|cancel|back|clear|eye|visib|google|apple|facebook|microsoft|github|sso|passkey|qr/i;
const LOGIN_CONTEXT_RE = /log\s*-?\s*in|sign\s*-?\s*in|sign\s*-?\s*on|continue|next|anmelden|connexion|iniciar|accedi|login/i;
const NEWSLETTER_RE = /subscribe|newsletter|updates|notify|waitlist|waiting list|join (the|our) list/i;

const MAX_CONTAINER_DEPTH = 7;
const MAX_INPUTS_FOR_STEP1 = 400;

function attrText(input: Element): string {
  const a = (n: string) => input.getAttribute(n) ?? "";
  return [a("name"), a("id"), a("placeholder"), a("aria-label"), a("data-testid"), a("autocomplete"), labelText(input)]
    .join(" ")
    .trim();
}

function labelText(input: Element): string {
  const parts: string[] = [];
  const id = input.getAttribute("id");
  if (id) {
    const escaped = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(id) : id.replace(/["\\]/g, "\\$&");
    try {
      const label = input.ownerDocument.querySelector(`label[for="${escaped}"]`);
      if (label?.textContent) parts.push(label.textContent);
    } catch {
      // unusual id that still isn't a valid selector: skip labels
    }
  }
  const wrapping = input.closest("label");
  if (wrapping?.textContent) parts.push(wrapping.textContent);
  const labelledBy = input.getAttribute("aria-labelledby");
  if (labelledBy) {
    for (const ref of labelledBy.split(/\s+/)) {
      const t = input.ownerDocument.getElementById(ref)?.textContent;
      if (t) parts.push(t);
    }
  }
  return parts.join(" ").slice(0, 200);
}

function autocompleteTokens(input: Element): string[] {
  return (input.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter(Boolean);
}

export function isPasswordInput(el: Element): el is HTMLInputElement {
  return el instanceof el.ownerDocument.defaultView!.HTMLInputElement && (el as HTMLInputElement).type === "password";
}

function isTextLike(el: Element): el is HTMLInputElement {
  if (!(el instanceof el.ownerDocument.defaultView!.HTMLInputElement)) return false;
  const type = (el.getAttribute("type") ?? "").toLowerCase();
  return TEXTLIKE.has(type) && !el.readOnly && !el.disabled;
}

function precedes(a: Node, b: Node): boolean {
  return (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
}

function buttonText(el: Element): string {
  if (el instanceof el.ownerDocument.defaultView!.HTMLInputElement) return `${el.value} ${el.getAttribute("aria-label") ?? ""}`;
  return `${el.textContent ?? ""} ${el.getAttribute("aria-label") ?? ""} ${el.getAttribute("title") ?? ""} ${el.getAttribute("name") ?? ""} ${el.id}`;
}

const BUTTON_SELECTOR = 'button, input[type="submit"], input[type="button"], input[type="image"], [role="button"]';

/** The scoring used to pick the username field. Negative: not a username. */
export function usernameScore(input: HTMLInputElement): number {
  const tokens = autocompleteTokens(input);
  const text = attrText(input);
  let score = 0;
  if (tokens.includes("username")) score += 100;
  if (tokens.includes("email")) score += 80;
  if (tokens.includes("tel")) score += 20;
  if (input.type === "email") score += 60;
  const nameOrId = `${input.getAttribute("name") ?? ""} ${input.id}`.trim();
  if (nameOrId.split(/\s+/).some((t) => STRONG_USER_RE.test(t))) score += 50;
  if (USER_RE.test(text)) score += 40;
  if (NOT_USER_RE.test(text) && score < 100) score -= 80;
  if (tokens.some((t) => ["one-time-code", "off"].includes(t)) && score < 100) score -= 10;
  if (input.type === "number" || input.type === "url") score -= 30;
  return score;
}

function isSubmitLike(el: Element): boolean {
  const type = (el.getAttribute("type") ?? "").toLowerCase();
  if (el.tagName === "BUTTON" && (type === "submit" || (type === "" && (el as HTMLButtonElement).form))) {
    return !NOT_SUBMIT_RE.test(buttonText(el)) || SUBMIT_RE.test(buttonText(el));
  }
  if (el.tagName === "INPUT" && (type === "submit" || type === "image")) return true;
  const text = buttonText(el);
  return SUBMIT_RE.test(text) && !NOT_SUBMIT_RE.test(text);
}

function findSubmit(container: Element): HTMLElement | null {
  const buttons = [...container.querySelectorAll<HTMLElement>(BUTTON_SELECTOR)].filter((b) => isVisible(b));
  return (
    buttons.find((b) => (b.getAttribute("type") ?? "").toLowerCase() === "submit") ??
    buttons.find((b) => isSubmitLike(b)) ??
    null
  );
}

/** For a field outside any <form>: the nearest ancestor that looks like its form. */
export function findContainer(field: HTMLInputElement): Element {
  const doc = field.ownerDocument;
  const stop = doc.body ?? doc.documentElement;
  let withButton: Element | null = null;
  let node: Element | null = field.parentElement;
  for (let depth = 0; node && depth < MAX_CONTAINER_DEPTH; depth++) {
    const hasButton = [...node.querySelectorAll(BUTTON_SELECTOR)].some((b) => isVisible(b) && isSubmitLike(b));
    if (hasButton) {
      withButton ??= node;
      const precedingText = [...node.querySelectorAll("input")].some(
        (i) => i !== field && isTextLike(i) && precedes(i, field) && isVisible(i) && usernameScore(i) >= 0,
      );
      if (precedingText || field.type !== "password") return node;
    }
    if (node === stop) break;
    node = node.parentElement;
  }
  return withButton ?? field.parentElement ?? stop;
}

function containerOf(field: HTMLInputElement): Element {
  return field.form ?? findContainer(field);
}

function fieldsIn(container: Element, all: HTMLInputElement[]): HTMLInputElement[] {
  return all.filter((i) => (container instanceof HTMLFormElement ? i.form === container : !i.form && container.contains(i)));
}

function pickUsername(candidates: HTMLInputElement[], before: HTMLInputElement | null, minScore: number): HTMLInputElement | null {
  const pool = before ? candidates.filter((c) => precedes(c, before)) : candidates;
  let best: HTMLInputElement | null = null;
  let bestScore = -Infinity;
  for (const c of pool) {
    const s = usernameScore(c);
    if (s < minScore) continue;
    // >= so that, on equal scores, the field nearest the password wins.
    if (s >= bestScore) {
      best = c;
      bestScore = s;
    }
  }
  return best;
}

function findHiddenUsername(container: Element, all: HTMLInputElement[]): HTMLInputElement | null {
  for (const i of fieldsIn(container, all)) {
    if (isVisible(i) || !i.value) continue;
    const tokens = autocompleteTokens(i);
    const nameOrId = `${i.getAttribute("name") ?? ""} ${i.id}`;
    if (tokens.includes("username") || tokens.includes("email") || STRONG_USER_RE.test(i.getAttribute("name") ?? "") || /^(user(name)?|email|login|identifier)$/i.test(i.id) || /username/i.test(nameOrId)) {
      return i;
    }
  }
  return null;
}

interface Classified {
  step: DetectedStep;
  password: HTMLInputElement;
  currentPassword: HTMLInputElement | null;
  confirm: HTMLInputElement | null;
}

function pwKind(p: HTMLInputElement): "new" | "current" | "confirm" | "unknown" {
  const tokens = autocompleteTokens(p);
  const text = attrText(p);
  if (CONFIRM_RE.test(`${p.getAttribute("name") ?? ""} ${p.id} ${p.getAttribute("placeholder") ?? ""} ${p.getAttribute("aria-label") ?? ""}`)) return "confirm";
  if (tokens.includes("current-password")) return "current";
  if (tokens.includes("new-password")) return "new";
  if (CURRENT_PW_RE.test(text)) return "current";
  if (NEW_PW_RE.test(text)) return "new";
  return "unknown";
}

function classify(passwords: HTMLInputElement[]): Classified {
  const kinds = passwords.map(pwKind);
  const [p0, p1, p2] = passwords as [HTMLInputElement, HTMLInputElement | undefined, HTMLInputElement | undefined];
  if (passwords.length === 1) {
    return { step: kinds[0] === "new" ? "signup" : "login", password: p0, currentPassword: null, confirm: null };
  }
  if (passwords.length === 2) {
    if (kinds[0] === "current" && kinds[1] !== "confirm") {
      return { step: "change", password: p1!, currentPassword: p0, confirm: null };
    }
    // new + confirm, or two unlabelled fields: a sign-up form. One login, not two.
    return { step: "signup", password: p0, currentPassword: null, confirm: p1! };
  }
  // Three or more: current, new, confirm (extra fields are ignored).
  return { step: "change", password: p1!, currentPassword: p0, confirm: p2! };
}

function looksLikeIdentifierStep(input: HTMLInputElement, container: Element, all: HTMLInputElement[]): boolean {
  if (input.type === "search" || input.closest('[role="search"]')) return false;
  const score = usernameScore(input);
  if (score < 40) return false;
  const visibleText = fieldsIn(container, all).filter((i) => isTextLike(i) && isVisible(i));
  if (visibleText.length > 2) return false;
  const submit = findSubmit(container);
  if (!submit) return false;
  const context = `${buttonText(submit)} ${container.getAttribute("action") ?? ""} ${container.getAttribute("aria-label") ?? ""} ${container.id} ${(container.getAttribute("class") ?? "")}`;
  if (NEWSLETTER_RE.test(context) || NEWSLETTER_RE.test(container.textContent?.slice(0, 500) ?? "")) return false;
  const tokens = autocompleteTokens(input);
  // autocomplete=username or a field named like one is a strong enough signal;
  // a bare email field also needs a login-ish button or form.
  if (tokens.includes("username")) return true;
  const nameOrId = `${input.getAttribute("name") ?? ""} ${input.id}`;
  if (/user|login|identifier|signin|account/i.test(nameOrId)) return true;
  return LOGIN_CONTEXT_RE.test(context);
}

/** Every login-related form on the page, in document order. */
export function findLoginForms(doc: Document): LoginForm[] {
  const all = [...doc.querySelectorAll("input")];
  const passwords = all.filter((i) => isPasswordInput(i) && isVisible(i) && !i.disabled);

  const groups = new Map<Element, HTMLInputElement[]>();
  for (const p of passwords) {
    const c = containerOf(p);
    const list = groups.get(c);
    if (list) list.push(p);
    else groups.set(c, [p]);
  }

  const forms: LoginForm[] = [];
  for (const [container, pws] of groups) {
    const cls = classify(pws);
    const first = pws[0]!;
    const candidates = fieldsIn(container, all).filter((i) => isTextLike(i) && isVisible(i));
    const minScore = cls.step === "login" ? -20 : 0;
    const username = pickUsername(candidates, first, minScore);
    const step: DetectedStep = cls.step === "login" && !username ? "password_only" : cls.step;
    forms.push({
      container,
      formElement: container instanceof HTMLFormElement ? container : null,
      step,
      username,
      password: cls.password,
      currentPassword: cls.currentPassword,
      confirm: cls.confirm,
      hiddenUsername: username ? null : findHiddenUsername(container, all),
      submit: findSubmit(container),
    });
  }

  // Step 1 of a two-step login: a username field with no password next to it.
  // Skipped on huge pages (data grids, admin tables), where it would be costly
  // and a login step is unlikely.
  const seen = new Set(groups.keys());
  for (const input of all.length > MAX_INPUTS_FOR_STEP1 ? [] : all) {
    if (!isTextLike(input) || usernameScore(input) < 40 || !isVisible(input)) continue;
    if ([...seen].some((c) => c.contains(input))) continue;
    const container = containerOf(input);
    if (seen.has(container) || [...groups.keys()].some((c) => container.contains(c))) continue;
    if (!looksLikeIdentifierStep(input, container, all)) continue;
    seen.add(container);
    forms.push({
      container,
      formElement: container instanceof HTMLFormElement ? container : null,
      step: "username_only",
      username: input,
      password: null,
      currentPassword: null,
      confirm: null,
      hiddenUsername: null,
      submit: findSubmit(container),
    });
  }

  forms.sort((a, b) => (precedes(a.container, b.container) ? -1 : 1));
  return forms;
}

/** Fields that get the inline HideOS icon: logins only, not sign-up or change forms. */
export function iconFields(form: LoginForm): HTMLInputElement[] {
  if (form.step === "login") return [form.username, form.password].filter((f): f is HTMLInputElement => !!f);
  if (form.step === "password_only") return form.password ? [form.password] : [];
  if (form.step === "username_only") return form.username ? [form.username] : [];
  return [];
}

/** True when `el` is a button that would submit this form. */
export function isSubmitTrigger(el: Element, form: LoginForm): boolean {
  const button = el.closest(BUTTON_SELECTOR + ", a");
  if (!button || !form.container.contains(button)) {
    // A button outside the container but tied to the form via form=.
    if (button && form.formElement && (button as HTMLButtonElement).form === form.formElement) return isSubmitLike(button);
    return false;
  }
  if (form.submit && (button === form.submit || form.submit.contains(button))) return true;
  return isSubmitLike(button);
}

/** Login fields are also any field we identified, so focus tracking can use it. */
export function formFields(form: LoginForm): HTMLInputElement[] {
  return [form.username, form.currentPassword, form.password, form.confirm].filter((f): f is HTMLInputElement => !!f);
}
