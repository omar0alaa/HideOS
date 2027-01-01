import { invoke } from "@tauri-apps/api/core";

export type Kind =
  | "password"
  | "api_key"
  | "token"
  | "totp"
  | "note"
  | "card"
  | "identity"
  | "ssh_key"
  | "passkey"
  | "file_key";
/** A copyable piece of an entry. `{ custom }` addresses an extra named field. */
export type SecretField =
  | "primary"
  | "notes"
  | "username"
  | "url"
  | "totp"
  | "code"
  | "cvv"
  | "pin"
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
  /** Days a vault set aside by "start over" is still kept, if there is one. */
  oldVaultDays: number | null;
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
  /** The expiry date, or a card's expiry month if that comes first. */
  expiresAt: string | null;
  updated: string;
  /** A card's network, e.g. "visa". */
  brand?: string | null;
  attachmentCount?: number;
}

/** A card without its secrets: the number, CVV and PIN need `revealSecret`. */
export interface CardInfo {
  holder: string;
  /** "MM/YY", or empty. */
  expiry: string;
  brand: string;
  last4: string;
  hasCvv: boolean;
  hasPin: boolean;
}

/** Nothing in an identity is secret. */
export interface IdentityInfo {
  fullName: string;
  email: string;
  phone: string;
  company: string;
  address1: string;
  address2: string;
  city: string;
  region: string;
  postalCode: string;
  country: string;
}

export interface SshKeyInfo {
  publicKey: string;
  /** "SHA256:…" */
  fingerprint: string;
  /** "ssh-ed25519", "ssh-rsa", … */
  keyType: string;
}

/** What a passkey shows; its keys stay in Rust. */
export interface PasskeyInfo {
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName: string;
  signCount: number;
}

export interface FileKeyInfo {
  fileName: string;
  fileSize: number;
}

/** An attachment's name and size; its bytes never reach the webview. */
export interface Attachment {
  id: string;
  name: string;
  size: number;
  added: string;
}

/** Per-file and per-entry limits, as hide-core enforces them. */
export const MAX_ATTACHMENT_SIZE = 1024 * 1024;
export const MAX_ATTACHMENTS_PER_ENTRY = 10;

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
  /** What the expiry badge shows: `expiresAt`, or a card's expiry month if sooner. */
  validUntil?: string | null;
  card?: CardInfo | null;
  identity?: IdentityInfo | null;
  sshKey?: SshKeyInfo | null;
  passkey?: PasskeyInfo | null;
  fileKey?: FileKeyInfo | null;
  attachments?: Attachment[];
  /** Worth a second look, e.g. a card number that fails its checksum. */
  warnings?: string[];
}

/** For `cvv` and `pin`, null keeps the stored value when updating and "" clears it. */
export interface CardInput {
  holder: string;
  expiry: string;
  cvv: string | null;
  pin: string | null;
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
  /** A card's other parts (its number is `secret`). Left out keeps them. */
  card?: CardInput | null;
  /** Left out keeps what's stored. */
  identity?: IdentityInfo | null;
  /** An SSH key's public key (its private key is `secret`). "" works it out from an OpenSSH private key. */
  publicKey?: string | null;
  /** A new SSH key: HideOS makes an Ed25519 key with this comment instead of taking `secret`. */
  sshGenerate?: string | null;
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
  /** API keys and tokens holding the same secret, grouped. */
  duplicateKeys: EntryRef[][];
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

export type ImportFormat =
  | "browser_csv"
  | "apple_csv"
  | "bitwarden"
  | "keepass_csv"
  | "keepass_xml"
  | "dotenv"
  | "hide";

export const IMPORT_FORMATS: { id: ImportFormat; label: string }[] = [
  { id: "browser_csv", label: "Browser or Google passwords (Chrome, Edge, Firefox, Google CSV)" },
  { id: "apple_csv", label: "Apple Passwords / iCloud Keychain (CSV)" },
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
  /** Set for an SSH agent signature: the key entry's title and fingerprint. */
  ssh?: { key: string; fingerprint: string };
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

  // --- Attachments (types: Attachment above) ---
  /** Opens the file picker and attaches the file (1 MB at most). `null` if cancelled. */
  attachmentAdd: (id: string) => call<Attachment | null>("attachment_add", { id }),
  /** Opens a save dialog and writes a copy there. Returns the file's name, `null` if cancelled. */
  attachmentSave: (id: string, attachment: string) => call<string | null>("attachment_save", { id, attachment }),
  attachmentRemove: (id: string, attachment: string) => call<void>("attachment_remove", { id, attachment }),
  // --- end Attachments ---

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

  // --- USB key unlock, PC only (types: UsbKeyStatus below) ---
  usbKeyStatus: () => call<UsbKeyStatus>("usbkey_status"),
  /** Drives a key can go on: removable ones, then other drives that aren't the Windows drive. */
  usbKeyDrives: () => call<UsbDrive[]>("usbkey_drives"),
  /** Makes `drive` (a `path` from `usbKeyDrives`) the key. Needs an unlocked vault; turns the PIN and Windows Hello off. */
  usbKeyEnable: (drive: string) => call<void>("usbkey_enable", { drive }),
  /** Also removes the key's file from the stick, if it's plugged in. */
  usbKeyDisable: () => call<void>("usbkey_disable"),
  usbKeySetLockOnRemove: (enabled: boolean) => call<boolean>("usbkey_set_lock_on_remove", { enabled }),
  usbKeyUnlock: () => call<void>("usbkey_unlock"),
  /** The key was plugged in or pulled out; also sent after turning it on or off. */
  onUsbKeyChanged: (handler: (present: boolean) => void) => subscribe<boolean>("usbkey-changed", handler),
  // --- end USB key unlock ---

  healthReport: () => call<HealthReport>("health_report"),
  /** Other keys/tokens already holding this secret (titles only), to warn before saving a copy. */
  findDuplicateKey: (secret: string, exclude: string | null) =>
    call<EntryRef[]>("find_duplicate_key", { secret, exclude }),
  breachCheck: () => call<BreachResult>("breach_check"),
  keyCheckSupported: (provider: string) => call<boolean>("key_check_supported", { provider }),
  checkKey: (id: string) => call<KeyCheck>("check_key", { id }),

  pickImportFile: () => call<PickedFile | null>("pick_import_file"),
  importPreview: (path: string, format: ImportFormat | null, password: string | null, profile: string | null) =>
    call<{ token: number; preview: ImportPreview }>("import_preview", { path, format, password, profile }),
  importApply: (token: number) => call<ImportSummary>("import_apply", { token }),
  importCancel: () => call<void>("import_cancel"),
  shredImportSource: () => call<void>("shred_import_source"),
  exportBackup: (password: string, master: string) => call<string | null>("export_backup", { password, master }),

  // --- Apple & Google passwords (types: PasswordCsvFormat below) ---
  /** Save dialog, then writes the logins as a plaintext CSV. `null` if cancelled. */
  /** Asks for the master password: the file holds every login in plain text. */
  exportPasswordCsv: (format: PasswordCsvFormat, password: string) =>
    call<PasswordCsvExport | null>("export_password_csv", { format, password }),
  /** Overwrites and deletes the CSV just exported (and only that file). */
  shredPasswordCsv: () => call<void>("shred_password_csv"),
  // --- end Apple & Google passwords ---

  // --- Browser extension (types: BrowserStatus below) ---
  /** Native host registration per browser, the Allow setting and the bundled extension folder. */
  browserStatus: () => call<BrowserStatus>("browser_status"),
  /** Rewrites the native host manifests and registry keys. */
  browserRepair: () => call<BrowserStatus>("browser_repair"),
  browserPaired: () => call<PairedBrowser[]>("browser_paired"),
  browserRevoke: (id: string) => call<void>("browser_revoke", { id }),
  /** "Allow the browser extension". Off answers every browser request with `disabled`. */
  browserSetEnabled: (enabled: boolean) => call<boolean>("browser_set_enabled", { enabled }),
  /** The pairing request waiting for an answer, if any (for a page that reloads mid-request). */
  browserPairPending: () => call<PairRequest | null>("browser_pair_pending"),
  browserPairDecision: (requestId: number, approve: boolean) =>
    call<void>("browser_pair_decision", { requestId, approve }),
  onBrowserPairRequest: (handler: (r: PairRequest) => void) =>
    subscribe<PairRequest>("browser-pair-request", handler),
  /** Answered, timed out or cancelled. */
  onBrowserPairDone: (handler: (requestId: number) => void) =>
    subscribe<number>("browser-pair-done", handler),
  /** A paired browser's first fill on a site waits for these, oldest first. */
  browserFillPending: () => call<FillRequest[]>("browser_fill_pending"),
  browserFillDecision: (requestId: number, decision: FillDecision) =>
    call<void>("browser_fill_decision", { requestId, decision }),
  onBrowserFillRequest: (handler: (r: FillRequest) => void) =>
    subscribe<FillRequest>("browser-fill-request", handler),
  /** Answered, timed out, or refused because HideOS locked. */
  onBrowserFillDone: (handler: (requestId: number) => void) =>
    subscribe<number>("browser-fill-done", handler),
  /** The browser asks again before filling on any site. Needs the vault unlocked. */
  browserForgetSites: (id: string) => call<void>("browser_forget_sites", { id }),
  /** "Copy the 2FA code after filling a login": the app copies it, the extension never gets it. */
  browserSetCopyTotp: (enabled: boolean) => call<boolean>("browser_set_copy_totp", { enabled }),
  // --- end Browser extension ---

  // --- Sync with phones (types: SyncStatus below) ---
  syncStatus: () => call<SyncStatus>("sync_status"),
  /** "Sync with phones". The listener only runs while this is on. */
  syncSetEnabled: (enabled: boolean) => call<SyncStatus>("sync_set_enabled", { enabled }),
  syncSetPort: (port: number) => call<SyncStatus>("sync_set_port", { port }),
  /** Needs the vault unlocked. Turns sync on if it's off. Valid 5 minutes, for one phone. */
  syncPairStart: () => call<PairingCode>("sync_pair_start"),
  /** The QR code was closed: it stops working. */
  syncPairCancel: () => call<void>("sync_pair_cancel"),
  /** The phone waiting for an answer, if any (for a page that reloads mid-request). */
  syncPairPending: () => call<DevicePairRequest | null>("sync_pair_pending"),
  syncPairDecision: (requestId: number, approve: boolean) =>
    call<void>("sync_pair_decision", { requestId, approve }),
  syncDevices: () => call<PairedDevice[]>("sync_devices"),
  syncDeviceRename: (id: string, name: string) => call<void>("sync_device_rename", { id, name }),
  /** Forgets the phone's key; it can't connect again until paired anew. */
  syncDeviceRevoke: (id: string) => call<void>("sync_device_revoke", { id }),
  onDevicePairRequest: (handler: (r: DevicePairRequest) => void) =>
    subscribe<DevicePairRequest>("device-pair-request", handler),
  /** Answered, timed out, or the phone gave up. */
  onDevicePairDone: (handler: (requestId: number) => void) => subscribe<number>("device-pair-done", handler),
  /** A phone connected with the QR code on screen; it no longer works. */
  onDevicePairCodeUsed: (handler: () => void) => subscribe<null>("device-pair-code-used", handler),
  /** A sync changed the vault (on the PC: any phone's sync); reload anything showing vault contents. */
  onVaultSynced: (handler: (e: VaultSynced) => void) => subscribe<VaultSynced>("vault-synced", handler),
  // --- end Sync with phones ---

  // --- Sync through a cloud folder, PC only (types: CloudStatus below) ---
  cloudStatus: () => call<CloudStatus>("cloud_status"),
  /** The folder picker. `hasFile`: the folder already has a sync file, so join it rather than set one up. */
  cloudPickFolder: () => call<PickedFolder | null>("cloud_pick_folder"),
  /** Seven random words. */
  cloudGeneratePassphrase: () => call<string>("cloud_generate_passphrase"),
  /** Makes the sync file in `folder` from this PC's vault. */
  cloudSetup: (folder: string, passphrase: string) => call<CloudStatus>("cloud_setup", { folder, passphrase }),
  /** Joins the sync file another PC made; both sides' entries are kept. */
  cloudJoin: (folder: string, passphrase: string) => call<CloudStatus>("cloud_join", { folder, passphrase }),
  /** After `wrong_passphrase`: the passphrase was changed on another PC. */
  cloudSetPassphrase: (passphrase: string) => call<CloudStatus>("cloud_set_passphrase", { passphrase }),
  /** After `file_missing`: makes the sync file again from this PC. */
  cloudRecreate: () => call<CloudStatus>("cloud_recreate"),
  /** How it went is in the returned status. */
  cloudSyncNow: () => call<CloudStatus>("cloud_sync_now"),
  /** Asks for the master password. */
  cloudShowPassphrase: (password: string) => call<string>("cloud_show_passphrase", { password }),
  /** Forgets the folder and passphrase on this PC; the file stays in the folder. */
  cloudStop: () => call<CloudStatus>("cloud_stop"),
  /** A run started or finished (automatic ones too). One that changed the vault also sends `vault-synced`. */
  onCloudSyncStatus: (handler: (s: CloudStatus) => void) => subscribe<CloudStatus>("cloud-sync-status", handler),
  // --- end Cloud folder ---

  // --- Android: platform, fingerprint unlock, sync with the PC (types: PlatformInfo below) ---
  /** Which build this is. In the browser dev server, `?android` pretends to be the phone. */
  platformInfo: () => call<PlatformInfo>("platform_info"),
  /** Android only. Same rules as Windows Hello: master password every 14 days. */
  fingerprintStatus: () => call<FingerprintStatus>("fingerprint_status"),
  /** Shows the fingerprint prompt. Needs an unlocked vault; turns the PIN off. */
  fingerprintEnable: () => call<void>("fingerprint_enable"),
  fingerprintDisable: () => call<void>("fingerprint_disable"),
  /** Shows the fingerprint prompt. */
  fingerprintUnlock: () => call<void>("fingerprint_unlock"),
  /** Android only: whether HideOS is the phone's autofill service. */
  autofillStatus: () => call<AutofillStatus>("autofill_status"),
  /** Opens Android's "use HideOS for autofill?" screen; check `autofillStatus` when the app is back. */
  autofillEnable: () => call<void>("autofill_enable"),
  /** Stops HideOS being the autofill service. */
  autofillDisable: () => call<void>("autofill_disable"),
  /** A scanned QR code's text (e.g. from the camera) as a 2FA secret, like `scanQrFromClipboard`. */
  parseTotpQr: (content: string) => call<ScannedTotp>("parse_totp_qr", { content }),
  phoneSyncStatus: () => call<PhoneSyncStatus>("phone_sync_status"),
  /** Reads a scanned `hideos-pair:` code without connecting, to show both fingerprints first. */
  phonePairPreview: (uri: string) => call<PairPreview>("phone_pair_preview", { uri }),
  /**
   * Connects and waits (up to ~2.5 minutes) for "Pair" on the PC, then receives its vault.
   * Works locked (no vault yet: then `needsPassword`) or unlocked (the phone's items are kept and sent to the PC).
   */
  phonePair: (uri: string) => call<PairResult>("phone_pair", { uri }),
  /** After `phonePair` said `needsPassword`: creates this phone's vault from what the PC sent and unlocks it. */
  phonePairFinish: (password: string) => call<void>("phone_pair_finish", { password }),
  /** Drops a received vault that wasn't saved (the user backed out of choosing a password). */
  phonePairAbandon: () => call<void>("phone_pair_abandon"),
  phoneSyncNow: () => call<PhoneSyncStatus>("phone_sync_now"),
  /** Forgets the PC on this phone (the vault stays). Remove the phone on the PC too. */
  phoneUnpair: () => call<void>("phone_unpair"),
  /** Last resort when the PC can't be found: "192.168.1.23:48217". */
  phoneSetAddress: (address: string) => call<PhoneSyncStatus>("phone_set_address", { address }),
  /** Sync started or finished (automatic syncs too). A sync that changed the vault also sends `vault-synced`. */
  onPhoneSyncStatus: (handler: (s: PhoneSyncStatus) => void) => subscribe<PhoneSyncStatus>("phone-sync-status", handler),
  // --- end Android ---

  // --- Trash and restoring from backups (types: TrashItem below) ---
  /** Entries deleted here or removed by a sync, newest first. Kept 30 days, on this device only. */
  trashList: () => call<TrashItem[]>("trash_list"),
  /** Brings an entry back under its own id; returns its title (changed if another entry took it). */
  trashRestore: (id: string) => call<string>("trash_restore", { id }),
  trashDelete: (id: string) => call<void>("trash_delete", { id }),
  /** Returns how many were deleted for good. */
  trashEmpty: () => call<number>("trash_empty"),
  /** The copies kept next to the vault, newest first. */
  backupsList: () => call<BackupInfo[]>("backups_list"),
  /** `replace` goes back to the copy; otherwise only missing entries come back. Asks for the master password. */
  backupsRestore: (fileName: string, replace: boolean, password: string) =>
    call<RestoreSummary>("backups_restore", { fileName, replace, password }),
  // --- end Trash ---
  // --- Auto-type (types: AutoTypeTarget below) ---
  /** Windows only: quick search can type a login into the window you were in. */
  autotypeStatus: () => call<AutoTypeStatus>("autotype_status"),
  autotypeSetEnabled: (enabled: boolean) => call<boolean>("autotype_set_enabled", { enabled }),
  /** The window that had the focus when quick search opened, or null (off, locked, or it was HideOS). */
  autotypeTarget: () => call<AutoTypeTarget | null>("autotype_target"),
  /**
   * Hides the palette and types the login into that window. The values never reach the webview.
   * Rejects (palette still open) for anything known up front; later problems become a notification.
   */
  autotype: (id: string, handle: number) => call<void>("autotype_type", { id, handle }),
  // --- end Auto-type ---
  // --- SSH agent (types: SshAgentStatus below) ---
  /** Windows only: ssh and git sign with the vault's SSH keys over a named pipe. */
  sshAgentStatus: () => call<SshAgentStatus>("ssh_agent_status"),
  sshAgentSetEnabled: (enabled: boolean) => call<SshAgentStatus>("ssh_agent_set_enabled", { enabled }),
  // --- end SSH agent ---
  // --- Activity log (types: ActivityEvent below) ---
  /** Newest first. Needs the vault unlocked. No kinds means all kinds. */
  activityList: (filter: ActivityFilter = {}) => call<ActivityEvent[]>("activity_list", { filter }),
  /** Asks for the master password; the new log starts with a "cleared" event. */
  activityClear: (password: string) => call<void>("activity_clear", { password }),
  // --- end Activity log ---
  // --- Recovery code, key file, encrypted files (types: UnlockOptions below) ---
  /** Works locked: whether the vault has a recovery code and needs a key file. */
  unlockOptions: () => call<UnlockOptions>("unlock_options"),
  unlockWithKeyFile: (password: string, keyFile: string) =>
    call<void>("unlock_with_key_file", { password, keyFile }),
  recoveryStatus: () => call<boolean>("recovery_status"),
  /** Makes a new code (replacing any earlier one) and returns it. Asks for the master password. */
  recoveryEnable: (password: string) => call<string>("recovery_enable", { password }),
  recoveryShow: (password: string) => call<string>("recovery_show", { password }),
  recoveryDisable: (password: string) => call<void>("recovery_disable", { password }),
  /** Locked: whether the code opens the vault. Changes nothing. */
  recoveryCheck: (code: string) => call<void>("recovery_check", { code }),
  /** Locked: sets a new master password with the code and unlocks. */
  recoveryUnlock: (code: string, password: string) => call<void>("recovery_unlock", { code, password }),
  /**
   * Forgot the master password: sets the vault aside (kept 30 days, still encrypted) so a new, empty one can be
   * created. PIN, Windows Hello, fingerprint and USB key unlock and every pairing are forgotten.
   */
  startOver: () => call<void>("start_over"),
  /** Brings the vault that was set aside back, locked as it was. Only while no new vault was created. */
  startOverUndo: () => call<void>("start_over_undo"),
  /** Opens a file picker; returns the key file's path, or null. */
  keyFilePick: () => call<string | null>("keyfile_pick"),
  /** Unlocked: hands the vault its key file (for a PIN or Hello unlock) and remembers where it is. */
  keyFileUse: (keyFile: string) => call<void>("keyfile_use", { keyFile }),
  keyFileStatus: () => call<KeyFileStatus>("keyfile_status"),
  /** Asks for the master password, then where to save. null if cancelled. */
  keyFileAdd: (password: string) => call<AddedKeyFile | null>("keyfile_add", { password }),
  keyFileRemove: (password: string) => call<void>("keyfile_remove", { password }),
  /** Something that checks the master password needs the key file and it isn't where it was. */
  onKeyFileNeeded: (handler: () => void) => subscribe<null>("key-file-needed", handler),
  filePickSource: (folder: boolean) => call<PickedFile | null>("file_pick_source", { folder }),
  filePickEncrypted: () => call<PickedFile | null>("file_pick_encrypted"),
  /** Beside the source, under a name like encrypted-1a2b3c4d.bin. */
  fileDefaultTarget: (source: string) => call<string>("file_default_target", { source }),
  filePickTarget: (suggested: string) => call<string | null>("file_pick_target", { suggested }),
  filePickFolder: (start: string | null) => call<string | null>("file_pick_folder", { start }),
  /** No password: a new key kept in the vault as a file key. null if cancelled. */
  fileEncrypt: (source: string, dest: string, password: string | null) =>
    call<EncryptedFile | null>("file_encrypt", { source, dest, password }),
  /** The vault's file key that opens it, trying `prefer` first; null if none does. */
  fileMatchKey: (source: string, prefer: string | null) => call<FileKeyMatch | null>("file_match_key", { source, prefer }),
  fileCheckPassword: (source: string, password: string) => call<void>("file_check_password", { source, password }),
  fileDecrypt: (source: string, destDir: string, key: string | null, password: string | null) =>
    call<DecryptedFile | null>("file_decrypt", { source, destDir, key, password }),
  fileCancel: () => call<void>("file_cancel"),
  fileReveal: (path: string) => call<void>("file_reveal", { path }),
  onFileProgress: (handler: (p: FileProgress) => void) => subscribe<FileProgress>("file-progress", handler),
  // --- end Recovery code, key file, encrypted files ---

  /** Fires when the backend auto-locks. Returns an unsubscribe function. */
  onLocked: (handler: (reason: string) => void) => subscribe<string>("vault-locked", handler),
  /** Fires after any unlock, including one in Android's autofill screen while the app sat locked. */
  onUnlocked: (handler: () => void) => subscribe<null>("vault-unlocked", handler),
  onAgentRequest: (handler: (r: ApprovalRequest) => void) =>
    subscribe<ApprovalRequest>("agent-request", handler),
  onAgentRequestDone: (handler: (id: number) => void) =>
    subscribe<number>("agent-request-done", handler),
  onPaletteShown: (handler: () => void) => subscribe<null>("palette-shown", handler),
};

// --- Recovery code, key file, encrypted files ---
export interface UnlockOptions {
  recovery: boolean;
  keyFile: boolean;
  /** Where the key file was last found, if it's there now. */
  keyFilePath: string | null;
}
export interface KeyFileStatus {
  on: boolean;
  path: string | null;
  found: boolean;
}
export interface AddedKeyFile {
  path: string;
  /** On the same drive as the vault. */
  sameDrive: boolean;
}
export interface PickedFile {
  path: string;
  name: string;
  size: number;
  folder: boolean;
  /** The folder it's in; the default place to open an encrypted file. */
  parent: string | null;
}
export interface EncryptedFile {
  path: string;
  fileBytes: number;
  entryId: string | null;
  entryTitle: string | null;
}
export interface FileKeyMatch {
  id: string;
  title: string;
}
export interface DecryptedFile {
  path: string;
  name: string;
  folder: boolean;
}
export interface FileProgress {
  done: number;
  total: number;
}
export const KEY_FILE_DEFAULT_NAME = "HideOS vault.hidekey";

/** A recovery code as typed: case, spaces, dashes and look-alikes forgiven, grouped in fives. */
export function formatRecoveryCode(input: string): string {
  const bare = input
    .toUpperCase()
    .replace(/[IL]/g, "1")
    .replace(/O/g, "0")
    .replace(/[^0-9A-Z]/g, "")
    .slice(0, 30);
  return bare.match(/.{1,5}/g)?.join("-") ?? "";
}
// --- end Recovery code, key file, encrypted files ---

// --- Trash ---
export interface TrashItem {
  id: string;
  title: string;
  kind: Kind;
  subtitle: string;
  trashedAt: string;
  reason: "deleted" | "removed_by_sync";
}

export interface BackupInfo {
  fileName: string;
  /** "rolling": before one of the last saves; "before_sync": before the first sync of a day. */
  kind: "rolling" | "before_sync";
  savedAt: string | null;
  revision: number;
  /** null: needs the master password it was saved with. */
  entries: number | null;
}

export interface RestoreSummary {
  restored: number;
  replaced: number;
  trashed: number;
}
// --- end Trash ---

// --- PIN unlock ---
/** A 6-digit PIN unlock. The master password is needed every 3 days; 5 wrong PINs remove it. */
export interface PinStatus {
  enrolled: boolean;
  /** When the PIN stops working until the master password is entered again. */
  passwordDueAt: string | null;
  passwordDue: boolean;
  attemptsLeft: number;
  /** The PIN is also held by this PC's security chip (TPM), which limits guessing. */
  hardware?: boolean;
}

/** Remembers that the "unlock faster with a PIN" offer was dismissed. */
export const PIN_OFFER_DISMISSED_KEY = "hideos.pinOfferDismissed";
/** Set once the user said "Not now" to a recovery code after unlocking. */
export const RECOVERY_OFFER_DISMISSED_KEY = "hideos.recoveryOfferDismissed";
// --- end PIN unlock ---

// --- USB key unlock ---
/** A USB stick as a physical key for this PC. The master password is needed every 14 days. */
export interface UsbKeyStatus {
  enrolled: boolean;
  /** Plugged in right now. */
  present: boolean;
  /** The stick's name when it was set up; "" for a stick without one. */
  label: string | null;
  /** When the master password is needed again. */
  passwordDueAt: string | null;
  passwordDue: boolean;
  /** Pulling the key out locks a vault that was opened with it. */
  lockOnRemove: boolean;
}

export interface UsbDrive {
  /** "E:\", to pass back to `usbKeyEnable`. */
  path: string;
  label: string;
  /** false for other drives that aren't the Windows drive, such as an external SSD. */
  removable: boolean;
}
// --- end USB key unlock ---

// --- Apple & Google passwords ---
/** The CSV layouts Google Password Manager and Apple Passwords import and export. */
export type PasswordCsvFormat = "google" | "apple";

/** What went into an exported CSV (no secrets). Mirrors hide-core's `PasswordCsvStats`. */
export interface PasswordCsvStats {
  logins: number;
  /** One row per website. */
  rows: number;
  /** Written anyway, but Google and Apple may skip them on import. */
  withoutUrl: number;
  /** Google only: its file has no column for 2FA secrets. */
  totpLeftOut: number;
  /** Logins whose custom fields couldn't go in the file. */
  fieldsLeftOut: number;
  /** API keys, tokens, notes and 2FA-only entries, which aren't exported. */
  notLogins: number;
}

export interface PasswordCsvExport {
  path: string;
  name: string;
  stats: PasswordCsvStats;
}
// --- end Apple & Google passwords ---

// --- Browser extension ---
/** A browser extension asking to pair; the extension shows the same `code`. */
export interface PairRequest {
  requestId: number;
  /** The name the extension gave, e.g. "Chrome". Claimed by the caller, not verified. */
  browser: string;
  /** 6 digits. */
  code: string;
  /** Reported by the native host, e.g. "chrome-extension://…/". Claimed, not verified. */
  origin: string;
  /** The program that started the native host, as Windows reports it: "chrome.exe in C:\…". */
  program: string;
}

export interface PairedBrowser {
  id: string;
  name: string;
  origin: string;
  pairedAt: string;
  lastUsedAt: string | null;
  /** The browser program it was paired with, e.g. "chrome.exe in C:\…"; null until first used (0.9.0 pairings). */
  program: string | null;
  /** Sites it may fill logins on without asking. */
  approvedSites: number;
  /** Sites it may fill cards on without asking. */
  approvedCardSites: number;
  /** The pairing failed HideOS's check and is ignored: pair the browser again. */
  needsRepair: boolean;
}

/** A paired browser asking to fill a login, a login's 2FA code or a card on a site for the first time. */
export interface FillRequest {
  requestId: number;
  kind: "login" | "code" | "card";
  /** The paired browser's name, e.g. "Chrome". */
  browser: string;
  /** The site the login is for, e.g. "github.com"; for a card, the page's site. */
  site: string;
  /** The page asking, e.g. "gist.github.com". */
  page: string;
  title: string;
  /** The login's username, or a card's "Visa ending in 4242". */
  username: string;
}

export type FillDecision = "deny" | "once" | "always";

export interface BrowserRegistration {
  id: "chrome" | "edge" | "chromium" | "firefox";
  /** "Chrome and Opera", "Microsoft Edge", … */
  name: string;
  registryKey: string;
  manifestPath: string;
  /** The registry key points at the manifest, and the manifest at this app's native host. */
  registered: boolean;
}

export interface BrowserStatus {
  enabled: boolean;
  /** "Copy the 2FA code after filling a login". */
  copyTotp: boolean;
  /** Where hideos-native-host.exe should be: next to the app. */
  hostPath: string;
  hostFound: boolean;
  manifestDir: string;
  browsers: BrowserRegistration[];
  /** The bundled unpacked extension for Chrome, Opera and Edge, if this build has one. */
  extensionDir: string | null;
  /** Why the last registration failed. */
  error: string | null;
}
// --- end Browser extension ---

// --- Sync with phones ---
export interface SyncStatus {
  enabled: boolean;
  port: number;
  defaultPort: number;
  /** The listener is running. */
  listening: boolean;
  /** Why it isn't, although sync is on (e.g. the port is taken). */
  error: string | null;
  /** "192.168.1.23:48217", while listening. */
  address: string | null;
  /** This PC's key as 4 words. */
  fingerprint: string | null;
}

/** A pairing QR code. */
export interface PairingCode {
  /** An SVG document; trusted, made by the app. */
  svg: string;
  expiresAt: string;
  secondsLeft: number;
  address: string;
  desktopName: string;
  fingerprint: string;
}

/** A phone that scanned the QR code, waiting for approval. */
export interface DevicePairRequest {
  requestId: number;
  name: string;
  /** The phone's key as 4 words; the phone shows the same. */
  fingerprint: string[];
  /** This PC's key as 4 words; the phone shows these too. */
  desktopFingerprint: string[];
  address: string;
}

export interface PairedDevice {
  id: string;
  name: string;
  fingerprint: string;
  pairedAt: string;
  lastSyncAt: string | null;
  lastAddress: string | null;
  /**
   * Its record checks out against the open vault. If not, it was added or changed outside HideOS:
   * it can't sync, and the user should remove it.
   */
  trusted: boolean;
}

export interface VaultSynced {
  device: string;
  /** This device's vault changed. */
  changed: boolean;
  received: number;
  deleted: number;
  /** Entries the sync removed here, and entries whose content it replaced with the other side's version. */
  removed: number;
  replaced: number;
  /** When it removed or replaced any: a sentence for a toast (the app also shows a system notification). */
  notice: string | null;
}
// --- end Sync with phones ---

// --- Cloud folder ---
export type CloudState =
  | "off"
  | "waiting"
  | "ok"
  | "folder_missing"
  | "file_missing"
  | "wrong_passphrase"
  | "different_vault"
  | "unreadable"
  | "refused"
  | "busy"
  | "error"
  | "locked";

export interface CloudStatus {
  configured: boolean;
  folder: string | null;
  /** "HideOS sync.hide" */
  fileName: string;
  state: CloudState;
  /** What's wrong, in words, for any state but off, waiting and ok. */
  message: string | null;
  lastSyncedAt: string | null;
  /** The last run that changed something, e.g. "Got 2 changes, sent this PC's changes.", and when. */
  lastChange: string | null;
  lastChangeAt: string | null;
  syncing: boolean;
  minPassphraseChars: number;
}

export interface PickedFolder {
  path: string;
  hasFile: boolean;
}
// --- end Cloud folder ---

// --- Android ---
export interface PlatformInfo {
  os: "windows" | "android" | "linux" | "macos" | "ios";
  /** Android (or iOS): no tray, quick search, CLI agent or browser extension; fingerprint instead of Windows Hello. */
  mobile: boolean;
}

export interface FingerprintStatus extends HelloStatus {
  /**
   * A fingerprint was added (or all removed) since it was set up, so Android
   * invalidated the key: unlock with the master password and turn it on again.
   */
  invalidated: boolean;
  /** Why it isn't available, for the hint: "noHardware" | "noneEnrolled" | "unavailable". */
  reason: "noHardware" | "noneEnrolled" | "unavailable" | null;
}

export interface AutofillStatus {
  /** The phone has autofill (and it isn't turned off). */
  supported: boolean;
  /** HideOS is the phone's autofill service. */
  enabled: boolean;
}

export interface PhoneSyncStatus {
  paired: boolean;
  desktopName: string | null;
  /** The PC's key as 4 words. */
  desktopFingerprint: string | null;
  /** This phone's name as the PC sees it, e.g. "Pixel 9". */
  phoneName: string;
  /** This phone's key as 4 words. */
  phoneFingerprint: string;
  /** Where the PC was last reached, "192.168.1.23:48217". */
  address: string | null;
  lastSyncAt: string | null;
  /** The last attempt failed: a sentence for the user. Cleared by the next success. */
  lastError: string | null;
  /** The PC no longer knows this phone ("removed on your PC"): pair again. */
  removed: boolean;
  /** The pairing record was changed outside HideOS, so it isn't used: pair again. */
  untrusted: boolean;
  syncing: boolean;
}

export interface PairPreview {
  desktopName: string;
  address: string;
  desktopFingerprint: string[];
  phoneFingerprint: string[];
  phoneName: string;
}

export interface PairResult {
  desktopName: string;
  /** Items now on this phone from the PC. */
  received: number;
  /** This phone has no vault yet: ask for a master password, then `phonePairFinish`. */
  needsPassword: boolean;
  /** Paired, but the first sync didn't finish (e.g. the PC locked); it syncs later. */
  syncError: string | null;
}
// --- end Android ---

// --- Auto-type ---
export interface AutoTypeStatus {
  supported: boolean;
  enabled: boolean;
}

/** A window quick search can type into. `handle` goes back to `autotype` as is. */
export interface AutoTypeTarget {
  handle: number;
  /** Shortened to fit a button. */
  title: string;
}

/** The palette's key for "type into the window"; Ctrl + Enter already copies the 2FA code. */
export const AUTOTYPE_SHORTCUT = "Ctrl + Shift + Enter";
// --- end Auto-type ---
// --- SSH agent ---
export interface SshAgentStatus {
  supported: boolean;
  enabled: boolean;
  /** The pipes being served. */
  pipes: string[];
  /** HideOS's own pipe, for SSH_AUTH_SOCK or IdentityAgent. */
  pipe: string;
  /** Where Windows' ssh looks by default. */
  opensshPipe: string;
  /** Windows' own agent has `opensshPipe`, so ssh needs pointing at `pipe`. */
  opensshTaken: boolean;
  error: string | null;
  /** Keys on offer; null while locked. */
  keys: number | null;
}
// --- end SSH agent ---
// --- Activity log ---
export type ActivityKind =
  | "browser_filled" | "browser_saved" | "browser_denied" | "browser_timed_out" | "browser_locked"
  | "browser_code_filled" | "browser_code_copied" | "browser_card_filled" | "browser_identity_filled"
  | "passkey_created" | "passkey_used"
  | "cli_read" | "cli_denied" | "cli_timed_out"
  | "ssh_signed" | "ssh_denied" | "ssh_timed_out"
  | "autofill_offered" | "autofill_filled" | "autofill_saved"
  | "synced" | "export_backup" | "export_plain"
  | "unlocked" | "wrong_password" | "wrong_pin" | "auto_locked"
  | "password_changed" | "pin_on" | "pin_off" | "hello_on" | "hello_off" | "fingerprint_on" | "fingerprint_off"
  | "browser_paired" | "browser_removed" | "device_paired" | "device_removed"
  | "log_cleared" | "log_unreadable"
  | "recovery_on" | "recovery_off" | "key_file_on" | "key_file_off" | "file_encrypted" | "file_decrypted"
  | "usb_key_on" | "usb_key_off" | "usb_key_removed";

/** One line of the activity log. Never holds a secret: names, titles, hosts and counts only. */
export interface ActivityEvent {
  at: string;
  kind: ActivityKind;
  /** A browser, a program's path, an Android app, a PC or phone. */
  who?: string;
  /** An entry's or profile's title, or an export's format. */
  what?: string;
  /** A host such as "github.com", never a full URL. */
  site?: string;
  count?: number;
  sync?: { received: number; sent: number; removed: number };
  method?: "password" | "pin" | "hello" | "fingerprint" | "recovery_code" | "usb_key";
  /** CLI: allowed once, until the vault locks, or by an earlier "until locked". */
  approval?: "once" | "session" | "remembered";
  /** The same thing this many times in a row; `at` is the last. */
  repeats: number;
}

export interface ActivityFilter {
  kinds?: ActivityKind[];
  text?: string | null;
}
// --- end Activity log ---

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

/** `byHand`: offered under "New entry". Passkeys and file keys are made by HideOS itself. */
export const KINDS: { kind: Kind; label: string; plural: string; icon: IconName; byHand: boolean }[] = [
  { kind: "password", label: "Login", plural: "Logins", icon: "globe", byHand: true },
  { kind: "api_key", label: "API key", plural: "API keys", icon: "key", byHand: true },
  { kind: "token", label: "Token", plural: "Tokens", icon: "ticket", byHand: true },
  { kind: "totp", label: "2FA secret", plural: "2FA secrets", icon: "smartphone", byHand: true },
  { kind: "note", label: "Secure note", plural: "Secure notes", icon: "file", byHand: true },
  { kind: "card", label: "Card", plural: "Cards", icon: "credit-card", byHand: true },
  { kind: "identity", label: "Identity", plural: "Identities", icon: "id-card", byHand: true },
  { kind: "ssh_key", label: "SSH key", plural: "SSH keys", icon: "terminal-square", byHand: true },
  { kind: "passkey", label: "Passkey", plural: "Passkeys", icon: "key-round", byHand: false },
  { kind: "file_key", label: "File key", plural: "File keys", icon: "file-lock", byHand: false },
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
  | "download" | "archive" | "sparkles" | "crown" | "activity" | "monitor"
  | "credit-card" | "id-card" | "terminal-square" | "key-round" | "file-lock" | "paperclip" | "usb";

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

/**
 * What "copy" means for a kind of entry, for row menus and shortcuts. Null when
 * there's nothing to copy at once: an identity has no secret, and a passkey's or
 * file key's key is only for HideOS to use.
 */
export function primaryCopy(kind: Kind): { field: SecretField; label: string } | null {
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
    case "card":
      return { field: "primary", label: "Card number" };
    case "ssh_key":
      return { field: "primary", label: "Private key" };
    case "identity":
    case "passkey":
    case "file_key":
      return null;
  }
}

/** "Visa", "Mastercard", … for a card brand as hide-core names it. */
export function brandName(brand: string): string {
  const names: Record<string, string> = {
    visa: "Visa",
    mastercard: "Mastercard",
    amex: "American Express",
    discover: "Discover",
    diners: "Diners Club",
    jcb: "JCB",
    unionpay: "UnionPay",
    maestro: "Maestro",
    mir: "Mir",
  };
  return names[brand] ?? brand;
}

/** "512 B", "12 KB", "1.0 MB". */
export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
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
