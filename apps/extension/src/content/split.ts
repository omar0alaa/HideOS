// Turning one stored value into what a form field wants: a card's `MM/YY`
// expiry into one field or month + year (2 or 4 digits, or <select>s), a full
// name into given / middle / family names, a country into the option a
// <select> lists. Pure functions, so they run in tests.

export interface Expiry {
  month: number;
  /** Four digits. */
  year: number;
}

/** `{ month: 4, year: 2029 }` from `04/29` (also `4/2029`, `04-29`, `0429`); null if unreadable. */
export function parseExpiry(expiry: string): Expiry | null {
  const compact = expiry.replace(/\s+/g, "");
  const m = /^(\d{1,2})[/.-]?(\d{2}|\d{4})$/.exec(compact);
  if (!m) return null;
  if (!/[/.-]/.test(compact) && compact.length !== 4) return null;
  const month = Number(m[1]);
  const year = m[2]!.length === 2 ? 2000 + Number(m[2]) : Number(m[2]);
  return month >= 1 && month <= 12 ? { month, year } : null;
}

const pad2 = (n: number) => String(n).padStart(2, "0");

/** What a field tells us about the shape it wants: placeholder, label, maxlength, type. */
export interface FieldHints {
  /** Placeholder, aria-label and label text, joined. */
  text: string;
  /** -1 or missing: no limit. */
  maxLength?: number;
  /** The input's type, e.g. "text" or "month". */
  type?: string;
}

/**
 * An expiry for a single field. Follows the format the field shows
 * (`MM/YY`, `MM / YYYY`, `MMYY`, …), else its maxlength (4: `MMYY`,
 * 5: `MM/YY`, 7: `MM/YYYY`), else `MM/YY`. `<input type=month>` gets `YYYY-MM`.
 */
export function combinedExpiry(exp: Expiry, hints: FieldHints): string {
  const mm = pad2(exp.month);
  const yyyy = String(exp.year);
  const yy = yyyy.slice(-2);
  if (hints.type === "month") return `${yyyy}-${mm}`;
  // MM/YY, MM / YYYY, MM-YY, MMYY, and AA/JJ for "année"/"Jahr".
  const shown = /\b(mm|m)(\s*[/.-]\s*|\s+|)(yyyy|yy|aaaa|aa|jjjj|jj)\b/i.exec(hints.text);
  if (shown) {
    const sep = shown[2] ?? "";
    return `${mm}${sep}${shown[3]!.length === 4 ? yyyy : yy}`;
  }
  switch (hints.maxLength) {
    case 4:
      return `${mm}${yy}`;
    case 7:
      return `${mm}/${yyyy}`;
    default:
      return `${mm}/${yy}`;
  }
}

/** The year for a year-only text field: 2 digits if it says so (maxlength 2, `YY`), else 4. */
export function yearForField(exp: Expiry, hints: FieldHints): string {
  const yyyy = String(exp.year);
  if (hints.maxLength === 2 || (/\byy\b|\baa\b|\bjj\b/i.test(hints.text) && !/yyyy|aaaa|jjjj/i.test(hints.text))) return yyyy.slice(-2);
  return yyyy;
}

const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];

/** What a month <option> may say: `04`, `4`, `April`, `Apr`, `04 - April`. */
export function monthMatches(option: string, month: number): boolean {
  const o = option.trim().toLowerCase();
  if (!o) return false;
  const digits = /^0?(\d{1,2})\b/.exec(o);
  if (digits) return Number(digits[1]) === month;
  const name = MONTHS[month - 1]!;
  return o === name || o === name.slice(0, 3) || o.startsWith(`${name.slice(0, 3)}.`) || (o.startsWith(name.slice(0, 3)) && o.length <= name.length && name.startsWith(o));
}

/** What a year <option> may say: `2029` or `29`. */
export function yearMatches(option: string, year: number): boolean {
  const o = option.trim();
  return o === String(year) || o === String(year).slice(-2);
}

export interface NameParts {
  given: string;
  /** Middle names, for forms with an additional-name field. */
  additional: string;
  family: string;
}

/** Lower-case words that belong to the family name that follows them. */
const PARTICLES = new Set(["van", "von", "der", "den", "de", "del", "della", "di", "da", "dos", "das", "du", "la", "le", "ter", "ten", "bin", "ibn", "al", "el", "abu", "st", "st.", "mac"]);
const SUFFIXES = /^(jr\.?|sr\.?|ii|iii|iv|v|phd|md|esq\.?)$/i;

/**
 * Splits a full name: the last word is the family name, with any particles
 * before it (`van`, `de`, `al`…) and a suffix after it (`Jr.`); the first
 * word is the given name, the rest middle names. `Last, First` is read as
 * written. One word is a given name only.
 */
export function splitName(full: string): NameParts {
  const name = full.trim().replace(/\s+/g, " ");
  if (!name) return { given: "", additional: "", family: "" };
  const comma = /^([^,]+),\s*(.+)$/.exec(name);
  if (comma) {
    const rest = splitName(comma[2]!);
    return { given: rest.given, additional: [rest.additional, rest.family].filter(Boolean).join(" "), family: comma[1]!.trim() };
  }
  const words = name.split(" ");
  if (words.length === 1) return { given: name, additional: "", family: "" };
  let end = words.length;
  const suffix: string[] = [];
  while (end > 2 && SUFFIXES.test(words[end - 1]!)) suffix.unshift(words[--end]!);
  let start = end - 1;
  while (start > 1 && PARTICLES.has(words[start - 1]!.toLowerCase()) && words[start - 1] === words[start - 1]!.toLowerCase()) start--;
  return {
    given: words[0]!,
    additional: words.slice(1, start).join(" "),
    family: [...words.slice(start, end), ...suffix].join(" "),
  };
}

/** Lower case, no accents, letters and digits only: "Côte d'Ivoire" -> "cotedivoire". */
export function normalize(s: string): string {
  return s
    .normalize("NFD")
    .replace(/[̀-ͯ]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
}

const COUNTRY_ALIASES: Record<string, string> = {
  usa: "US",
  unitedstatesofamerica: "US",
  america: "US",
  uk: "GB",
  greatbritain: "GB",
  britain: "GB",
  england: "GB",
  scotland: "GB",
  wales: "GB",
  uae: "AE",
  ksa: "SA",
  southkorea: "KR",
  northkorea: "KP",
  russia: "RU",
  holland: "NL",
  czechia: "CZ",
  czechrepublic: "CZ",
  turkey: "TR",
  turkiye: "TR",
  vietnam: "VN",
  ivorycoast: "CI",
};

let byName: Map<string, string> | null = null;

/** English country name -> ISO code, from the browser's own list. */
function codesByName(): Map<string, string> {
  if (byName) return byName;
  byName = new Map();
  let names: Intl.DisplayNames | null = null;
  try {
    names = new Intl.DisplayNames(["en"], { type: "region", fallback: "none" });
  } catch {
    return byName;
  }
  for (let a = 65; a <= 90; a++) {
    for (let b = 65; b <= 90; b++) {
      const code = String.fromCharCode(a, b);
      let name: string | undefined;
      try {
        name = names.of(code);
      } catch {
        name = undefined;
      }
      if (name && name !== code && !/unknown/i.test(name)) byName.set(normalize(name), code);
    }
  }
  return byName;
}

function englishName(code: string): string | null {
  try {
    const name = new Intl.DisplayNames(["en"], { type: "region", fallback: "none" }).of(code);
    return name && name !== code ? name : null;
  } catch {
    return null;
  }
}

/** The ISO code and English name for a stored country (`SA`, `Saudi Arabia`, `USA`…). */
export function countryInfo(country: string): { code: string | null; name: string } {
  const raw = country.trim();
  if (!raw) return { code: null, name: "" };
  const n = normalize(raw);
  if (/^[a-z]{2}$/i.test(raw) && !COUNTRY_ALIASES[n]) {
    const code = raw.toUpperCase();
    return { code, name: englishName(code) ?? raw };
  }
  const code = COUNTRY_ALIASES[n] ?? codesByName().get(n) ?? null;
  return { code, name: code ? (englishName(code) ?? raw) : raw };
}

/** Whether a country <option> (its value or text) is this country. */
export function countryMatches(optionValue: string, optionText: string, country: string): boolean {
  const { code, name } = countryInfo(country);
  const values = [normalize(optionValue), normalize(optionText)];
  const wanted = [normalize(country), normalize(name), code ? normalize(code) : ""].filter((w) => w.length > 0);
  if (values.some((v) => v && wanted.includes(v))) return true;
  // "United States (US)", "Saudi Arabia - SA": the name, then something else.
  const text = optionText.trim().toLowerCase();
  return name.length > 3 && text.startsWith(name.toLowerCase()) && !/^[a-z]/.test(text.slice(name.length));
}

const US_STATES =
  "AL:Alabama,AK:Alaska,AZ:Arizona,AR:Arkansas,CA:California,CO:Colorado,CT:Connecticut,DE:Delaware,DC:District of Columbia,FL:Florida,GA:Georgia,HI:Hawaii,ID:Idaho,IL:Illinois,IN:Indiana,IA:Iowa,KS:Kansas,KY:Kentucky,LA:Louisiana,ME:Maine,MD:Maryland,MA:Massachusetts,MI:Michigan,MN:Minnesota,MS:Mississippi,MO:Missouri,MT:Montana,NE:Nebraska,NV:Nevada,NH:New Hampshire,NJ:New Jersey,NM:New Mexico,NY:New York,NC:North Carolina,ND:North Dakota,OH:Ohio,OK:Oklahoma,OR:Oregon,PA:Pennsylvania,RI:Rhode Island,SC:South Carolina,SD:South Dakota,TN:Tennessee,TX:Texas,UT:Utah,VT:Vermont,VA:Virginia,WA:Washington,WV:West Virginia,WI:Wisconsin,WY:Wyoming";
const STATES = new Map<string, string>();
for (const pair of US_STATES.split(",")) {
  const [code, name] = pair.split(":") as [string, string];
  STATES.set(normalize(code), normalize(name));
  STATES.set(normalize(name), normalize(code));
}

/** Whether a region <option> is this region, by name or (US states) code. */
export function regionMatches(optionValue: string, optionText: string, region: string): boolean {
  const want = normalize(region);
  if (!want) return false;
  const alt = STATES.get(want);
  return [normalize(optionValue), normalize(optionText)].some((v) => v !== "" && (v === want || v === alt));
}

/** Card networks as payment forms name them in a card-type <select>. */
const BRAND_WORDS: Record<string, string[]> = {
  visa: ["visa"],
  mastercard: ["mastercard", "master card", "mc"],
  amex: ["amex", "american express", "americanexpress"],
  discover: ["discover"],
  jcb: ["jcb"],
  diners: ["diners", "diners club", "dinersclub"],
  unionpay: ["unionpay", "union pay", "cup"],
  maestro: ["maestro"],
  mir: ["mir"],
};

/** Whether a card-type <option> is this brand. */
export function brandMatches(optionValue: string, optionText: string, brand: string): boolean {
  const words = BRAND_WORDS[brand]?.map(normalize) ?? [];
  return [normalize(optionValue), normalize(optionText)].some((v) => v !== "" && words.includes(v));
}

/** The display name of a stored brand, for the menu. */
export function brandName(brand: string): string {
  const names: Record<string, string> = {
    visa: "Visa",
    mastercard: "Mastercard",
    amex: "American Express",
    discover: "Discover",
    jcb: "JCB",
    diners: "Diners Club",
    unionpay: "UnionPay",
    maestro: "Maestro",
    mir: "Mir",
  };
  return names[brand] ?? "Card";
}
