import { invoke } from "@tauri-apps/api/core";

export type Kind = "password" | "api_key" | "token" | "totp" | "note";
/** A copyable piece of an entry. `{ custom }` addresses an extra named field. */
export type SecretField =
  | "primary"
  | "notes"
  | "username"
  | "url"
  | "totp"
  | "code"
  | { custom: string };

/** An extra named value, e.g. an OAuth client ID beside its client secret. */
export interface CustomField {
  name: string;
  /** Masked until revealed. Client IDs and account SIDs are usually false. */
  secret: boolean;
  /** Carried for non-secret fields only; secret ones need `revealSecret`. */
  value: string | null;
}

/** One field as submitted by the form. A null `value` keeps what's stored. */
export interface CustomFieldInput {
  name: string;
  secret: boolean;
  value: string | null;
}

export const MAX_CUSTOM_FIELDS = 32;

export const fieldKey = (f: SecretField) => (typeof f === "string" ? f : `custom:${f.custom}`);

export interface Status {
  path: string;
  exists: boolean;
  unlocked: boolean;
  autoLockSecs: number;
  /** How long a copied secret stays on the clipboard. */
  clipboardClearSecs: number;
}

export interface EntrySummary {
  id: string;
  title: string;
  kind: Kind;
  subtitle: string;
  envVar: string | null;
  provider: string | null;
  hasTotp: boolean;
  /** A login's website host (e.g. "github.com"), for grouping by site. */
  site: string | null;
  /** Names only, for pickers; values never ride along with a summary. */
  fieldNames: string[];
  tags: string[];
  favorite: boolean;
  expiresAt: string | null;
  updated: string;
}

export interface EntryDetail {
  id: string;
  title: string;
  kind: Kind;
  tags: string[];
  favorite: boolean;
  hasNotes: boolean;
  created: string;
  updated: string;
  lastUsed: string | null;
  expiresAt: string | null;
  historyCount: number;
  username: string | null;
  urls: string[];
  hasTotp: boolean;
  fields: CustomField[];
  provider: string | null;
  envVar: string | null;
  scopes: string[];
  issuer: string | null;
  account: string | null;
  digits: number | null;
  period: number | null;
}

/** `secret`/`notes` left null keep the stored value when updating. */
export interface EntryInput {
  id: string | null;
  kind: Kind;
  title: string;
  tags: string[];
  favorite: boolean;
  expiresAt: string | null;
  secret: string | null;
  notes: string | null;
  username: string | null;
  urls: string[];
  provider: string | null;
  envVar: string | null;
  scopes: string[];
  issuer: string | null;
  account: string | null;
  /** A login's 2FA secret or otpauth:// URI: null keeps it, "" removes it. */
  totp: string | null;
  /** The complete list; anything left out is removed from the entry. */
  fields: CustomFieldInput[];
}

export interface TotpCode {
  code: string;
  remaining: number;
  period: number;
}

export interface TemplateField {
  name: string;
  secret: boolean;
}

export interface KeyTemplate {
  id: string;
  name: string;
  prefixes: string[];
  envVar: string;
  kind: "api_key" | "token";
  manageUrl: string;
  /** Companion values this provider issues, e.g. an OAuth client ID. */
  extraFields: TemplateField[];
}

export interface ScannedTotp {
  uri: string;
  issuer: string;
  account: string;
}

export interface HotkeyStatus {
  hotkey: string;
  error: string | null;
}

export interface HelloStatus {
  available: boolean;
  enrolled: boolean;
  expiresAt: string | null;
  expired: boolean;
}

export interface EntryRef {
  id: string;
  title: string;
  kind: Kind;
}

export interface HealthReport {
  generated: string;
  score: number;
  weak: { entry: EntryRef; score: number; warning: string | null }[];
  reused: EntryRef[][];
  oldPasswords: { entry: EntryRef; ageDays: number }[];
  keysToRotate: { entry: EntryRef; ageDays: number }[];
  expired: { entry: EntryRef; expiresAt: string; daysLeft: number }[];
  expiring: { entry: EntryRef; expiresAt: string; daysLeft: number }[];
}

export interface BreachResult {
  checked: number;
  breached: { entryId: string; title: string; count: number }[];
}

export type KeyStatus =
  | { status: "valid"; detail: string | null; expiresAt: string | null; scopes: string[] | null }
  | { status: "invalid"; httpStatus: number }
  | { status: "unknown"; reason: string };

export type KeyCheck = KeyStatus & { updated: boolean };

export type ImportFormat = "browser_csv" | "bitwarden" | "keepass_csv" | "keepass_xml" | "dotenv" | "hide";

export const IMPORT_FORMATS: { id: ImportFormat; label: string }[] = [
  { id: "browser_csv", label: "Browser passwords (Chrome, Edge, Firefox CSV)" },
  { id: "bitwarden", label: "Bitwarden (unencrypted JSON)" },
  { id: "keepass_csv", label: "KeePass / KeePassXC (CSV)" },
  { id: "keepass_xml", label: "KeePass (XML)" },
  { id: "dotenv", label: ".env file" },
  { id: "hide", label: "HideOS backup" },
];

export interface PickedFile {
  path: string;
  name: string;
  format: ImportFormat | null;
}

export interface ImportPreview {
  format: ImportFormat;
  items: { title: string; kind: Kind; status: "new" | "duplicate" | "renamed" }[];
  profiles: string[];
  skipped: string[];
}

export interface ImportSummary {
  added: number;
  duplicates: number;
  renamed: number;
  profiles: number;
  skipped: string[];
}

// Field names match hide-core's serde structs.
export interface PasswordOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  avoid_ambiguous: boolean;
}

export interface PassphraseOptions {
  words: number;
  separator: string;
  capitalize: boolean;
  include_number: boolean;
}

export interface Generated {
  value: string;
  entropyBits: number;
}

export interface ProfileVar {
  envVar: string;
  entryId: string;
  /** Null for the entry's main secret, else the custom field's name. */
  field: string | null;
  /** Null when the entry was deleted. */
  entryTitle: string | null;
  entryKind: Kind | null;
  /** True when `field` names a field the entry no longer has. */
  missingField: boolean;
}

export interface Profile {
  id: string;
  name: string;
  description: string;
  vars: ProfileVar[];
  updated: string;
}

export interface ProfileInput {
  id: string | null;
  name: string;
  description: string;
  vars: { envVar: string; entryId: string; field: string | null }[];
}

export interface TrustedProject {
  path: string;
  trustedAt: string;
}

export interface AgentStatus {
  running: boolean;
  pipe: string;
  error: string | null;
}

/** A CLI request waiting for the user's decision. */
export interface ApprovalRequest {
  id: number;
  clientExe: string | null;
  clientPid: number | null;
  cwd: string | null;
  command: string | null;
  source: string;
  items: { name: string; entry: string }[];
}

export type Decision = "deny" | "once" | "session";

export type ErrorKind = "locked" | "wrongPassword" | "invalid" | "failed";

export class ApiError extends Error {
  constructor(
    readonly kind: ErrorKind,
    message: string,
  ) {
    super(message);
  }
}

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    if (!inTauri && import.meta.env.DEV) {
      const { mockInvoke } = await import("./mock");
      return (await mockInvoke(cmd, args)) as T;
    }
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw toApiError(e);
  }
}

function toApiError(e: unknown): ApiError {
  if (e instanceof ApiError) return e;
  if (e && typeof e === "object" && "kind" in e) {
    const { kind, message } = e as { kind: ErrorKind; message?: string };
    const fallback: Record<ErrorKind, string> = {
      locked: "The vault is locked.",
      wrongPassword: "Wrong master password.",
      invalid: "That didn't work.",
      failed: "Something went wrong.",
    };
    return new ApiError(kind, message ?? fallback[kind] ?? "Something went wrong.");
  }
  return new ApiError("failed", String(e));
}

export const api = {
  status: () => call<Status>("status"),
  createVault: (password: string) => call<void>("create_vault", { password }),
  unlock: (password: string) => call<void>("unlock", { password }),
  lock: () => call<void>("lock"),
  touch: () => call<boolean>("touch"),
  setTiming: (autoLockSecs: number, clipboardClearSecs: number) =>
    call<void>("set_timing", { autoLockSecs, clipboardClearSecs }),
  changeMasterPassword: (current: string, next: string) =>
    call<void>("change_master_password", { current, new: next }),
  listEntries: () => call<EntrySummary[]>("list_entries"),
  getEntry: (id: string) => call<EntryDetail>("get_entry", { id }),
  revealSecret: (id: string, field: SecretField) => call<string>("reveal_secret", { id, field }),
  copySecret: (id: string, field: SecretField) => call<void>("copy_secret", { id, field }),
  copyText: (value: string) => call<void>("copy_text", { value }),
  saveEntry: (input: EntryInput) => call<string>("save_entry", { input }),
  deleteEntry: (id: string) => call<void>("delete_entry", { id }),
  generatePassword: (options: PasswordOptions) =>
    call<Generated>("generate_password", { options }),
  generatePassphrase: (options: PassphraseOptions) =>
    call<Generated>("generate_passphrase", { options }),

  listProfiles: () => call<Profile[]>("list_profiles"),
  saveProfile: (input: ProfileInput) => call<string>("save_profile", { input }),
  deleteProfile: (id: string) => call<void>("delete_profile", { id }),
  listTrustedProjects: () => call<TrustedProject[]>("list_trusted_projects"),
  untrustProject: (path: string) => call<void>("untrust_project", { path }),
  agentStatus: () => call<AgentStatus>("agent_status"),
  agentRequests: () => call<ApprovalRequest[]>("agent_requests"),
  answerAgentRequest: (id: number, decision: Decision) =>
    call<void>("answer_agent_request", { id, decision }),

  totpCode: (id: string) => call<TotpCode>("totp_code", { id }),
  keyTemplates: () => call<KeyTemplate[]>("key_templates"),
  openManagePage: (provider: string) => call<void>("open_manage_page", { provider }),
  scanQrFromClipboard: () => call<ScannedTotp>("scan_qr_from_clipboard"),
  paletteHide: () => call<void>("palette_hide"),
  showMain: () => call<void>("show_main"),
  getHotkey: () => call<HotkeyStatus>("get_hotkey"),
  setHotkey: (hotkey: string) => call<HotkeyStatus>("set_hotkey", { hotkey }),
  helloStatus: () => call<HelloStatus>("hello_status"),
  helloEnable: () => call<void>("hello_enable"),
  helloDisable: () => call<void>("hello_disable"),
  helloUnlock: () => call<void>("hello_unlock"),

  // --- PIN unlock and close-to-tray (types: PinStatus below) ---
  pinStatus: () => call<PinStatus>("pin_status"),
  /** Sets or replaces the PIN. Needs an unlocked vault; turns Windows Hello off. */
  pinEnable: (pin: string) => call<void>("pin_enable", { pin }),
  pinDisable: () => call<void>("pin_disable"),
  pinUnlock: (pin: string) => call<void>("pin_unlock", { pin }),
  getCloseToTray: () => call<boolean>("get_close_to_tray"),
  setCloseToTray: (enabled: boolean) => call<boolean>("set_close_to_tray", { enabled }),
  // --- end PIN unlock and close-to-tray ---

  healthReport: () => call<HealthReport>("health_report"),
  breachCheck: () => call<BreachResult>("breach_check"),
  keyCheckSupported: (provider: string) => call<boolean>("key_check_supported", { provider }),
  checkKey: (id: string) => call<KeyCheck>("check_key", { id }),

  pickImportFile: () => call<PickedFile | null>("pick_import_file"),
  importPreview: (path: string, format: ImportFormat | null, password: string | null, profile: string | null) =>
    call<{ token: number; preview: ImportPreview }>("import_preview", { path, format, password, profile }),
  importApply: (token: number) => call<ImportSummary>("import_apply", { token }),
  importCancel: () => call<void>("import_cancel"),
  shredImportSource: () => call<void>("shred_import_source"),
  exportBackup: (password: string) => call<string | null>("export_backup", { password }),

  /** Fires when the backend auto-locks. Returns an unsubscribe function. */
  onLocked: (handler: (reason: string) => void) => subscribe<string>("vault-locked", handler),
  onAgentRequest: (handler: (r: ApprovalRequest) => void) =>
    subscribe<ApprovalRequest>("agent-request", handler),
  onAgentRequestDone: (handler: (id: number) => void) =>
    subscribe<number>("agent-request-done", handler),
  onPaletteShown: (handler: () => void) => subscribe<null>("palette-shown", handler),
};

// --- PIN unlock ---
/** A 6-digit PIN unlock. The master password is needed every 3 days; 5 wrong PINs remove it. */
export interface PinStatus {
  enrolled: boolean;
  /** When the PIN stops working until the master password is entered again. */
  passwordDueAt: string | null;
  passwordDue: boolean;
  attemptsLeft: number;
}

/** Remembers that the "unlock faster with a PIN" offer was dismissed. */
export const PIN_OFFER_DISMISSED_KEY = "hideos.pinOfferDismissed";
// --- end PIN unlock ---

/** Which window this page is running in. In a plain browser, `?palette` previews the palette. */
export async function windowLabel(): Promise<string> {
  if (inTauri) {
    const { getCurrentWindow } = await import("@tauri-apps/api/window");
    return getCurrentWindow().label;
  }
  return new URLSearchParams(location.search).has("palette") ? "palette" : "main";
}

/** Matches a pasted key against the catalog; the longest prefix wins. */
export function detectTemplate(templates: KeyTemplate[], secret: string): KeyTemplate | null {
  const s = secret.trim();
  let best: KeyTemplate | null = null;
  let bestLen = 0;
  for (const t of templates)
    for (const p of t.prefixes)
      if (s.startsWith(p) && s.length > p.length && p.length > bestLen) {
        best = t;
        bestLen = p.length;
      }
  return best;
}

export function templateFor(templates: KeyTemplate[], provider: string | null): KeyTemplate | null {
  const p = (provider ?? "").trim().toLowerCase();
  return templates.find((t) => t.id === p || t.name.toLowerCase() === p) ?? null;
}

function subscribe<T>(event: string, handler: (payload: T) => void): () => void {
  if (!inTauri) {
    if (!import.meta.env.DEV) return () => {};
    let off: (() => void) | undefined;
    let cancelled = false;
    import("./mock").then(({ mockListen }) => {
      if (!cancelled) off = mockListen(event, handler as (p: unknown) => void);
    });
    return () => {
      cancelled = true;
      off?.();
    };
  }
  let unlisten: (() => void) | undefined;
  let cancelled = false;
  import("@tauri-apps/api/event").then(({ listen }) =>
    listen<T>(event, (e) => handler(e.payload)).then((fn) => {
      if (cancelled) fn();
      else unlisten = fn;
    }),
  );
  return () => {
    cancelled = true;
    unlisten?.();
  };
}

export const KINDS: { kind: Kind; label: string; plural: string; icon: IconName }[] = [
  { kind: "password", label: "Login", plural: "Logins", icon: "globe" },
  { kind: "api_key", label: "API key", plural: "API keys", icon: "key" },
  { kind: "token", label: "Token", plural: "Tokens", icon: "ticket" },
  { kind: "totp", label: "2FA secret", plural: "2FA secrets", icon: "smartphone" },
  { kind: "note", label: "Secure note", plural: "Secure notes", icon: "file" },
];

export function kindInfo(kind: Kind) {
  return KINDS.find((k) => k.kind === kind)!;
}

export type IconName =
  | "search" | "plus" | "x" | "copy" | "eye" | "eye-off" | "lock" | "key" | "user"
  | "star" | "trash" | "pencil" | "shield" | "dice" | "settings" | "clock" | "file"
  | "terminal" | "globe" | "smartphone" | "tag" | "layers" | "ticket" | "alert"
  | "check" | "refresh" | "fingerprint" | "qr" | "external" | "keyboard" | "grid" | "bell"
  | "help" | "chevron-right" | "chevron-down" | "more" | "arrow-up" | "arrow-right" | "trending"
  | "download" | "archive" | "sparkles" | "crown" | "activity";

/** Days until `iso` (negative when past), or null. */
export function daysUntil(iso: string | null): number | null {
  if (!iso) return null;
  return Math.floor((new Date(iso).getTime() - Date.now()) / 86_400_000);
}

export const EXPIRING_SOON_DAYS = 14;

const fmtShortDate = (iso: string) =>
  new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

/** "5 minutes ago", "in 3 days", or a date once it's a month or more away. */
export function relativeTime(iso: string): string {
  const minutes = Math.round((new Date(iso).getTime() - Date.now()) / 60_000);
  if (Math.abs(minutes) < 60) return rtf.format(minutes, "minute");
  const hours = Math.round(minutes / 60);
  if (Math.abs(hours) < 24) return rtf.format(hours, "hour");
  const d = Math.round(hours / 24);
  if (Math.abs(d) < 30) return rtf.format(d, "day");
  return fmtShortDate(iso);
}

/** What "copy" means for a kind of entry, for row menus and shortcuts. */
export function primaryCopy(kind: Kind): { field: SecretField; label: string } {
  switch (kind) {
    case "password":
      return { field: "primary", label: "Password" };
    case "api_key":
      return { field: "primary", label: "API key" };
    case "token":
      return { field: "primary", label: "Token" };
    case "totp":
      return { field: "code", label: "Code" };
    case "note":
      return { field: "primary", label: "Note" };
  }
}

/** Where an entry stands on expiry, for status badges. */
export function expiryStatus(expiresAt: string | null): { label: string; tone: "ok" | "warn" | "danger" } {
  const d = daysUntil(expiresAt);
  if (d === null || d > EXPIRING_SOON_DAYS) return { label: "Active", tone: "ok" };
  if (d < 0) return { label: "Expired", tone: "danger" };
  if (d === 0) return { label: "Due today", tone: "warn" };
  return { label: `${d}d left`, tone: "warn" };
}

/** Lower-cases a label for use mid-sentence, keeping acronyms: "API key", "2FA secret". */
export const inSentence = (label: string) =>
  label
    .split(" ")
    .map((w) => (/^[A-Z0-9]{2,}$/.test(w) ? w : w.toLowerCase()))
    .join(" ");
