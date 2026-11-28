// Detection of the forms HideOS fills besides logins: one-time-code fields
// (2FA), payment forms and address / contact forms. Pure DOM logic, no
// extension APIs, so it runs in tests.
//
// The `autocomplete` tokens a page sets come first; names, ids and labels
// only count where they are unmistakable, and for cards only next to a card
// number. Only visible fields count, so a page can't plant invisible fields
// for HideOS to fill.

import { isPasswordInput, type LoginForm } from "./detect";
import { isVisible } from "./visibility";

export type FormField = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

/** A one-time-code field, or a row of one-digit boxes. */
export interface OtpField {
  /** The field the icon sits in (the last box of a row). */
  field: HTMLInputElement;
  /** Where the digits go: the field itself, or each box in order. */
  boxes: HTMLInputElement[];
}

export type CardPart = "name" | "given" | "family" | "number" | "exp" | "exp_month" | "exp_year" | "csc" | "type";

export type IdentityPart =
  | "name"
  | "given"
  | "additional"
  | "family"
  | "email"
  | "tel"
  | "organization"
  | "street"
  | "line1"
  | "line2"
  | "line3"
  | "city"
  | "region"
  | "postal"
  | "country"
  | "country_name";

export interface Part<P> {
  el: FormField;
  part: P;
}

export interface CardForm {
  container: Element;
  fields: Part<CardPart>[];
}

export interface IdentityForm {
  container: Element;
  fields: Part<IdentityPart>[];
}

const TEXTLIKE = new Set(["", "text", "email", "tel", "number", "url", "search", "month"]);
const MAX_GROUP_DEPTH = 7;
/** Huge pages (data grids, admin tables) aren't checkout or address forms. */
const MAX_FIELDS = 400;

const CARD_TOKENS: Record<string, CardPart> = {
  "cc-name": "name",
  "cc-given-name": "given",
  "cc-family-name": "family",
  "cc-number": "number",
  "cc-exp": "exp",
  "cc-exp-month": "exp_month",
  "cc-exp-year": "exp_year",
  "cc-csc": "csc",
  "cc-type": "type",
};

const IDENTITY_TOKENS: Record<string, IdentityPart> = {
  name: "name",
  "given-name": "given",
  "additional-name": "additional",
  "family-name": "family",
  email: "email",
  tel: "tel",
  "tel-national": "tel",
  organization: "organization",
  "street-address": "street",
  "address-line1": "line1",
  "address-line2": "line2",
  "address-line3": "line3",
  "address-level2": "city",
  "address-level1": "region",
  "postal-code": "postal",
  country: "country",
  "country-name": "country_name",
};

// Card fallbacks: only inside a group that has a card number.
const CARD_NUMBER_RE = /\b(card|cc|credit)[\s_-]?(number|num|no|nr)\b|cardnumber|cardnum|ccnumber|ccnum|creditcardnumber|card_?no\b|numero[\s_-]?(de[\s_-]?)?(la[\s_-]?)?tarjeta|kartennummer|num[eé]ro[\s_-]?de[\s_-]?(la[\s_-]?)?carte/i;
const CARD_NAME_RE = /card[\s_-]?holder|holder[\s_-]?name|name[\s_-]?on[\s_-]?(the[\s_-]?)?card|nameoncard|cc[\s_-]?name|card[\s_-]?name|karteninhaber|titular/i;
const CARD_CSC_RE = /cvv|cvc|\bcsc\b|\bcvn\b|\bcid\b|security[\s_-]?code|card[\s_-]?(verification|code)|kartenprüfnummer|pr[uü]fnummer/i;
const CARD_TYPE_RE = /card[\s_-]?(type|brand)|cc[\s_-]?type/i;
const EXP_RE = /\bexp\b|exp[\s_-]?(date|month|year|mm|yy)|expir(y|ation|es)|valid[\s_-]?(thru|through|until)|ablauf|g[uü]ltig|caducidad|vencimiento|mm\s*\/\s*(yy|aa|jj)/i;
const MONTH_RE = /month|\bmm\b|\bmon\b|monat|\bmes\b|\bmois\b/i;
const YEAR_RE = /year|\byy(yy)?\b|\bjahr\b|\ba[nñ]o\b|ann[eé]e/i;

// Identity fallbacks: field names and labels that can't be much else.
const ID_FALLBACKS: [IdentityPart, RegExp][] = [
  ["given", /first[\s_-]?name|given[\s_-]?name|\bfname\b|forename|vorname|pr[eé]nom/i],
  ["family", /last[\s_-]?name|family[\s_-]?name|surname|\blname\b|nachname/i],
  ["name", /full[\s_-]?name|your[\s_-]?name/i],
  ["organization", /company|organi[sz]ation|business[\s_-]?name|firma/i],
  ["line2", /address[\s_-]?(line)?[\s_-]?2|addr2|apartment|\bapt\b|suite|unit\b/i],
  ["line1", /address[\s_-]?(line)?[\s_-]?1|addr1|street|stra(ss|ß)e/i],
  ["city", /\bcity\b|\btown\b|locality|\bort\b|ville|ciudad/i],
  ["region", /\bstate\b|province|region|county|bundesland/i],
  ["postal", /\bzip|postal|post[\s_-]?code|postcode|\bplz\b/i],
  ["country", /country|\bland\b|pa[ií]s/i],
  ["email", /e-?mail/i],
  ["tel", /phone|mobile|telephone|\btel\b/i],
];
const ADDRESS_PARTS = new Set<IdentityPart>(["street", "line1", "city", "postal", "country", "country_name", "region"]);

// One-time codes.
const OTP_STRONG_RE = /\botp\b|one[\s_-]?time|\b2fa\b|two[\s_-]?factor|\btotp\b|\bmfa\b|authenticator|verification[\s_-]?code|auth(entication)?[\s_-]?code|passcode|login[\s_-]?code|6[\s_-]?digit/i;
const OTP_WEAK_RE = /\bcode\b|\btoken\b|\bpin\b/i;
const NOT_OTP_RE = /coupon|promo|voucher|discount|gift|referral|invite|zip|postal|country|area[\s_-]?code|\bdial|captcha|card|cvv|cvc|search/i;

/** The field's own autocomplete detail token, skipping section-*, shipping, billing, home… */
export function autocompleteField(el: Element): string | null {
  const tokens = (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  return tokens.at(-1) ?? null;
}

function labelText(el: Element): string {
  const parts: string[] = [];
  const id = el.getAttribute("id");
  if (id) {
    try {
      const escaped = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(id) : id.replace(/["\\]/g, "\\$&");
      const label = el.ownerDocument.querySelector(`label[for="${escaped}"]`);
      if (label?.textContent) parts.push(label.textContent);
    } catch {
      // an id that isn't a valid selector: skip labels
    }
  }
  const wrapping = el.closest("label");
  if (wrapping?.textContent) parts.push(wrapping.textContent);
  const labelledBy = el.getAttribute("aria-labelledby");
  if (labelledBy) for (const ref of labelledBy.split(/\s+/)) parts.push(el.ownerDocument.getElementById(ref)?.textContent ?? "");
  return parts.join(" ").replace(/\s+/g, " ").slice(0, 200);
}

/** Name, id, placeholder, aria-label, data-testid and label text. */
export function fieldText(el: Element): string {
  const a = (n: string) => el.getAttribute(n) ?? "";
  return [a("name"), a("id"), a("placeholder"), a("aria-label"), a("data-testid"), labelText(el)].join(" ").trim();
}

/** Name and id only, split camelCase so `\b` works: `billingFirstName` -> `billing First Name`. */
function nameAndId(el: Element): string {
  return `${el.getAttribute("name") ?? ""} ${el.id}`.replace(/([a-z])([A-Z])/g, "$1 $2").trim();
}

function isTextField(el: Element): el is HTMLInputElement {
  const win = el.ownerDocument.defaultView!;
  if (!(el instanceof win.HTMLInputElement)) return false;
  return TEXTLIKE.has((el.getAttribute("type") ?? "").toLowerCase()) && !el.disabled && !el.readOnly;
}

function isFormField(el: Element): el is FormField {
  const win = el.ownerDocument.defaultView!;
  if (el instanceof win.HTMLSelectElement || el instanceof win.HTMLTextAreaElement) return !el.disabled;
  return isTextField(el);
}

function precedes(a: Node, b: Node): boolean {
  return (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
}

/**
 * The group a field belongs to: its <form>, or for form-less pages the
 * smallest ancestor (up to a few levels) holding as many related fields as
 * the furthest one does.
 */
function groupOf(field: Element, related: (el: Element) => boolean): Element {
  const win = field.ownerDocument.defaultView!;
  const form = (field as HTMLInputElement).form;
  if (form instanceof win.HTMLFormElement) return form;
  const stop = field.ownerDocument.body ?? field.ownerDocument.documentElement;
  const levels: { node: Element; count: number }[] = [];
  let node = field.parentElement;
  for (let depth = 0; node && depth < MAX_GROUP_DEPTH; depth++) {
    levels.push({ node, count: [...node.querySelectorAll("input, select, textarea")].filter(related).length });
    if (node === stop) break;
    node = node.parentElement;
  }
  const most = Math.max(...levels.map((l) => l.count), 0);
  return levels.find((l) => l.count === most)?.node ?? field.parentElement ?? stop;
}

function visibleFields(doc: Document): FormField[] {
  const all = [...doc.querySelectorAll("input, select, textarea")];
  if (all.length > MAX_FIELDS) return [];
  return all.filter((el): el is FormField => isFormField(el) && isVisible(el));
}

// ------------------------------------------------------------------ cards

function cardTokenPart(el: Element): CardPart | null {
  const t = autocompleteField(el);
  return t ? (CARD_TOKENS[t] ?? null) : null;
}

/** A card part from names and labels; only asked inside a group with a card number. */
function cardFallbackPart(el: FormField): CardPart | null {
  const text = fieldText(el);
  if (CARD_NUMBER_RE.test(text)) return "number";
  if (CARD_CSC_RE.test(text)) return "csc";
  if (CARD_NAME_RE.test(text)) return "name";
  if (CARD_TYPE_RE.test(text)) return "type";
  const exp = EXP_RE.test(text);
  const month = MONTH_RE.test(text);
  const year = YEAR_RE.test(text);
  if (month && !year) return exp || el instanceof HTMLSelectElement ? "exp_month" : null;
  if (year && !month) return exp || el instanceof HTMLSelectElement ? "exp_year" : null;
  if (exp) return "exp";
  return null;
}

function isCardNumber(el: FormField): boolean {
  const token = cardTokenPart(el);
  if (token) return token === "number";
  return !(el instanceof HTMLSelectElement) && CARD_NUMBER_RE.test(fieldText(el)) && !/\b(gift|loyalty|member|reward)/i.test(fieldText(el));
}

/** Payment forms: a card number and the card fields grouped with it. */
export function findCardForms(doc: Document): CardForm[] {
  const fields = visibleFields(doc);
  const cardish = (el: Element) => fields.includes(el as FormField) && (cardTokenPart(el) !== null || cardFallbackPart(el as FormField) !== null);
  const forms: CardForm[] = [];
  const seen = new Set<Element>();
  for (const number of fields.filter(isCardNumber)) {
    const container = groupOf(number, cardish);
    if (seen.has(container)) continue;
    seen.add(container);
    const parts: Part<CardPart>[] = [];
    for (const el of fields) {
      if (!container.contains(el)) continue;
      const part = cardTokenPart(el) ?? cardFallbackPart(el);
      if (part) parts.push({ el, part });
    }
    forms.push({ container, fields: parts });
  }
  return forms;
}

// ------------------------------------------------------------------ identities

function identityTokenPart(el: Element): IdentityPart | null {
  const t = autocompleteField(el);
  return t ? (IDENTITY_TOKENS[t] ?? null) : null;
}

function identityFallbackPart(el: FormField): IdentityPart | null {
  if (el instanceof HTMLInputElement && el.type === "email") return "email";
  if (el instanceof HTMLInputElement && el.type === "tel") return "tel";
  const own = (el.getAttribute("name") ?? "").trim();
  const text = `${nameAndId(el)} ${el.getAttribute("placeholder") ?? ""} ${labelText(el)}`;
  for (const [part, re] of ID_FALLBACKS) if (re.test(text)) return part;
  // Bare "name" or "address" only from the field's own name.
  if (/^(name|fullname)$/i.test(own)) return "name";
  if (/^address$/i.test(own)) return "line1";
  return null;
}

/**
 * Address and contact forms. A group counts with an autocomplete token and
 * a second kind of field, or, from names and labels alone, three kinds with
 * one of them an address. Fields of login forms, card forms and one-time
 * codes in `exclude` are left out, so a login's email field isn't one.
 */
export function findIdentityForms(doc: Document, exclude: ReadonlySet<Element>): IdentityForm[] {
  const fields = visibleFields(doc).filter((el) => !exclude.has(el) && !(el instanceof HTMLInputElement && (el.type === "search" || isPasswordInput(el))) && !el.closest('[role="search"]'));
  const partOf = new Map<FormField, { part: IdentityPart; token: boolean }>();
  for (const el of fields) {
    if (cardTokenPart(el)) continue;
    const token = identityTokenPart(el);
    const part = token ?? identityFallbackPart(el);
    if (part) partOf.set(el, { part, token: token !== null });
  }
  const related = (el: Element) => partOf.has(el as FormField);
  const groups = new Map<Element, Part<IdentityPart>[]>();
  const tokens = new Map<Element, boolean>();
  for (const [el, { part, token }] of partOf) {
    const container = groupOf(el, related);
    const list = groups.get(container) ?? [];
    list.push({ el, part });
    groups.set(container, list);
    if (token) tokens.set(container, true);
  }
  const forms: IdentityForm[] = [];
  for (const [container, list] of groups) {
    const kinds = new Set(list.map((f) => f.part));
    const byToken = tokens.get(container) === true && kinds.size >= 2;
    const byName = kinds.size >= 3 && [...kinds].some((k) => ADDRESS_PARTS.has(k));
    if (byToken || byName) forms.push({ container, fields: list });
  }
  forms.sort((a, b) => (precedes(a.container, b.container) ? -1 : 1));
  return forms;
}

// ------------------------------------------------------------------ one-time codes

function looksLikeOtp(el: HTMLInputElement): boolean {
  if (autocompleteField(el) === "one-time-code") return true;
  if (el.type === "email" || el.type === "url" || el.type === "search") return false;
  const text = fieldText(el);
  if (NOT_OTP_RE.test(text)) return false;
  const max = el.maxLength;
  if (max > 0 && max < 4) return false;
  if (OTP_STRONG_RE.test(text)) return true;
  const pattern = el.getAttribute("pattern") ?? "";
  const sixDigits = max === 6 || /\\d\{6\}|\[0-9\]\{6\}/.test(pattern);
  return OTP_WEAK_RE.test(text) && (sixDigits || el.getAttribute("inputmode") === "numeric");
}

/** A row of 4 to 8 one-character boxes side by side: a split code field. */
function boxRows(fields: HTMLInputElement[]): HTMLInputElement[][] {
  const boxes = fields.filter((f) => f.maxLength === 1 && !NOT_OTP_RE.test(fieldText(f)));
  const rows: HTMLInputElement[][] = [];
  let row: HTMLInputElement[] = [];
  const near = (a: HTMLInputElement, b: HTMLInputElement) => a.parentElement === b.parentElement || a.parentElement?.parentElement === b.parentElement?.parentElement;
  for (const box of boxes) {
    const last = row.at(-1);
    if (last && near(last, box) && last.form === box.form) row.push(box);
    else {
      if (row.length >= 4 && row.length <= 8) rows.push(row);
      row = [box];
    }
  }
  if (row.length >= 4 && row.length <= 8) rows.push(row);
  return rows;
}

/** One-time-code fields, minus anything in `exclude` (login and card fields). */
export function findOtpFields(doc: Document, exclude: ReadonlySet<Element>): OtpField[] {
  const inputs = visibleFields(doc).filter((el): el is HTMLInputElement => el instanceof HTMLInputElement && !exclude.has(el) && el.type !== "password");
  const found: OtpField[] = [];
  const rows = boxRows(inputs);
  const inRow = new Set(rows.flat());
  for (const row of rows) found.push({ field: row.at(-1)!, boxes: row });
  for (const el of inputs) if (!inRow.has(el) && looksLikeOtp(el)) found.push({ field: el, boxes: [el] });
  return found;
}

// ------------------------------------------------------------------ everything

/** What one scan of a page found to fill, beside the login forms. */
export interface PageForms {
  otp: OtpField[];
  cards: CardForm[];
  identities: IdentityForm[];
}

/** Login, sign-up and change-password fields: never cards, codes or identities. */
function loginFields(logins: LoginForm[]): Set<Element> {
  const out = new Set<Element>();
  for (const f of logins) for (const el of [f.username, f.password, f.currentPassword, f.confirm]) if (el) out.add(el);
  return out;
}

export function findPageForms(doc: Document, logins: LoginForm[]): PageForms {
  const exclude = loginFields(logins);
  const cards = findCardForms(doc).map((c) => ({ ...c, fields: c.fields.filter((f) => !exclude.has(f.el)) }));
  for (const c of cards) for (const f of c.fields) exclude.add(f.el);
  const otp = findOtpFields(doc, exclude);
  for (const o of otp) for (const b of o.boxes) exclude.add(b);
  return { otp, cards, identities: findIdentityForms(doc, exclude) };
}
