// Filling cards, identities, one-time codes and generated passwords. Every
// field is checked again right before it's filled (`isFillable`): visible,
// enabled, not cut off. A field the user can't see is never filled, so a
// page can't collect a card or an address through hidden fields.

import type { CardValues, IdentityValues } from "../shared/protocol";
import type { LoginForm } from "./detect";
import { setFieldValue } from "./fill";
import { fieldText, type CardForm, type FormField, type IdentityForm, type IdentityPart, type OtpField } from "./forms";
import {
  brandMatches,
  combinedExpiry,
  countryInfo,
  countryMatches,
  monthMatches,
  parseExpiry,
  regionMatches,
  splitName,
  yearForField,
  yearMatches,
  type FieldHints,
} from "./split";
import { isFillable } from "./visibility";

/** Sets a text field, text area or <select> so page frameworks notice. */
export function setValue(el: FormField, value: string): void {
  const win = el.ownerDocument.defaultView ?? window;
  if (el instanceof win.HTMLInputElement) {
    setFieldValue(el, value);
    return;
  }
  const proto = el instanceof win.HTMLSelectElement ? win.HTMLSelectElement.prototype : win.HTMLTextAreaElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  try {
    el.focus({ preventScroll: true });
  } catch {
    // focus() can throw on odd pages; filling still works
  }
  if (setter) setter.call(el, value);
  else el.value = value;
  el.dispatchEvent(new win.Event("input", { bubbles: true, composed: true }));
  el.dispatchEvent(new win.Event("change", { bubbles: true }));
}

/** Picks the first option `matches` accepts; false if none does. */
function choose(select: HTMLSelectElement, matches: (value: string, text: string) => boolean): boolean {
  const option = [...select.options].find((o) => !o.disabled && matches(o.value, o.text));
  if (!option) return false;
  setValue(select, option.value);
  return true;
}

function hints(el: FormField): FieldHints {
  const input = el as HTMLInputElement;
  return { text: fieldText(el), maxLength: typeof input.maxLength === "number" ? input.maxLength : -1, type: input.type };
}

/** Fills one field with `value` if it may be filled; true if it was. */
function put(el: FormField, value: string): boolean {
  if (!value || !isFillable(el)) return false;
  if (el instanceof (el.ownerDocument.defaultView ?? window).HTMLSelectElement) {
    const v = value.trim().toLowerCase();
    return choose(el, (ov, ot) => ov.trim().toLowerCase() === v || ot.trim().toLowerCase() === v);
  }
  setValue(el, value);
  return true;
}

/**
 * Fills a payment form: holder (split for given / family fields), number,
 * expiry in whatever shape each field wants, security code and card type.
 * Returns how many fields were filled.
 */
export function fillCard(form: CardForm, card: CardValues): number {
  const exp = parseExpiry(card.expiry);
  const name = splitName(card.holder);
  let filled = 0;
  for (const { el, part } of form.fields) {
    if (!isFillable(el)) continue;
    const select = el instanceof (el.ownerDocument.defaultView ?? window).HTMLSelectElement ? el : null;
    let done = false;
    switch (part) {
      case "name":
        done = put(el, card.holder);
        break;
      case "given":
        done = put(el, [name.given, name.additional].filter(Boolean).join(" "));
        break;
      case "family":
        done = put(el, name.family);
        break;
      case "number":
        done = put(el, card.number);
        break;
      case "csc":
        done = put(el, card.cvv);
        break;
      case "type":
        done = select ? choose(select, (v, t) => brandMatches(v, t, card.brand)) : put(el, card.brand);
        break;
      case "exp":
        if (exp) done = select ? choose(select, (v, t) => [v, t].some((s) => parseSame(s, exp))) : put(el, combinedExpiry(exp, hints(el)));
        break;
      case "exp_month":
        if (exp) done = select ? choose(select, (v, t) => monthMatches(v, exp.month) || monthMatches(t, exp.month)) : put(el, String(exp.month).padStart(2, "0"));
        break;
      case "exp_year":
        if (exp) done = select ? choose(select, (v, t) => yearMatches(v, exp.year) || yearMatches(t, exp.year)) : put(el, yearForField(exp, hints(el)));
        break;
    }
    if (done) filled++;
  }
  return filled;
}

/** For a combined-expiry <select> (rare): an option naming the same month and year. */
function parseSame(option: string, exp: { month: number; year: number }): boolean {
  const p = parseExpiry(option);
  return p !== null && p.month === exp.month && p.year === exp.year;
}

/** Fills an address / contact form; returns how many fields were filled. */
export function fillIdentity(form: IdentityForm, id: IdentityValues): number {
  const parts = new Set(form.fields.map((f) => f.part));
  const name = splitName(id.fullName);
  const country = countryInfo(id.country);
  // Without a middle-name field the middle names go with the given name.
  const given = parts.has("additional") ? name.given : [name.given, name.additional].filter(Boolean).join(" ");
  const value = (part: IdentityPart, el: FormField): string => {
    switch (part) {
      case "name":
        return id.fullName;
      case "given":
        return given;
      case "additional":
        return name.additional;
      case "family":
        return name.family;
      case "email":
        return id.email;
      case "tel":
        return id.phone;
      case "organization":
        return id.company;
      case "street":
        // A text area takes both lines; a single field gets one line.
        return [id.address1, id.address2].filter(Boolean).join(el.tagName === "TEXTAREA" ? "\n" : ", ");
      case "line1":
        return id.address1;
      case "line2":
        return id.address2;
      case "line3":
        return "";
      case "city":
        return id.city;
      case "region":
        return id.region;
      case "postal":
        return id.postalCode;
      case "country":
      case "country_name":
        return country.name || id.country;
    }
  };
  let filled = 0;
  for (const { el, part } of form.fields) {
    if (!isFillable(el)) continue;
    const win = el.ownerDocument.defaultView ?? window;
    if (el instanceof win.HTMLSelectElement && (part === "country" || part === "country_name")) {
      if (id.country && choose(el, (v, t) => countryMatches(v, t, id.country))) filled++;
      continue;
    }
    if (el instanceof win.HTMLSelectElement && part === "region") {
      if (id.region && choose(el, (v, t) => regionMatches(v, t, id.region))) filled++;
      continue;
    }
    if (put(el, value(part, el))) filled++;
  }
  return filled;
}

/** Fills a 2FA code: into the field, or one digit per box. */
export function fillOtp(target: OtpField, code: string): boolean {
  if (!code || !target.boxes.every((b) => isFillable(b))) return false;
  if (target.boxes.length === 1) {
    setValue(target.boxes[0]!, code);
    return true;
  }
  if (code.length !== target.boxes.length) return false;
  target.boxes.forEach((box, i) => setValue(box, code[i]!));
  return true;
}

/** "Use a strong password": the new password and its confirmation, never the current one. */
export function fillNewPassword(form: LoginForm, password: string): boolean {
  if (!password || !form.password || !isFillable(form.password)) return false;
  setValue(form.password, password);
  if (form.confirm && isFillable(form.confirm)) setValue(form.confirm, password);
  return true;
}
