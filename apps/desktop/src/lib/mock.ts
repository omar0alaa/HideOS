// Dev-only stand-in for the Rust backend so the UI can be previewed in a plain
// browser (`pnpm dev`). Never bundled into release builds.
import type {
  ApprovalRequest,
  CustomFieldInput,
  EntryDetail,
  EntryInput,
  Kind,
  PassphraseOptions,
  PasswordOptions,
  ProfileInput,
} from "./api";
import type { ActivityEvent, ActivityFilter } from "./api";
import { MOCK_PROTECT_COMMANDS, mockProtect, type ProtectCtx } from "./mock-protect";
import {
  MOCK_USBKEY_COMMANDS,
  mockUsbKey,
  mockUsbKeyPlug,
  mockUsbSticks,
  usbKeyEnrolledAtStart,
  usbKeyOff,
  usbKeyOnLock,
  usbKeyPasswordVerified,
  type UsbKeyCtx,
} from "./mock-usbkey";

interface MockEntry extends Omit<EntryDetail, "fields" | "card"> {
  secret: string;
  notes: string;
  fields: { name: string; secret: boolean; value: string }[];
  /** A card's parts beside its number (`secret`). */
  card?: { holder: string; expiry: string; brand: string; cvv: string; pin: string } | null;
}

const day = 86_400_000;
const iso = (offsetDays: number) => new Date(Date.now() + offsetDays * day).toISOString();

// `?novault` starts with no vault (the create screen).
let exists = !new URLSearchParams(globalThis.location?.search ?? "").has("novault");
/** `?oldvault`: a vault was set aside by "start over" (use with `?novault`). */
let oldVaultDays: number | null = new URLSearchParams(globalThis.location?.search ?? "").has("oldvault") ? 27 : null;
let hotkey = "ctrl+shift+space";
let helloEnrolled = true;
// `?unlocked` starts unlocked, handy for previewing the palette (`?palette&unlocked`).
let unlocked = new URLSearchParams(globalThis.location?.search ?? "").has("unlocked");
let master = "password123";

function make(partial: Partial<MockEntry> & { title: string; kind: Kind; secret: string }): MockEntry {
  return {
    id: crypto.randomUUID(),
    tags: [],
    favorite: false,
    hasNotes: false,
    created: iso(-40),
    updated: iso(-3),
    lastUsed: null,
    expiresAt: null,
    historyCount: 0,
    username: null,
    urls: [],
    hasTotp: false,
    provider: null,
    envVar: null,
    scopes: [],
    issuer: null,
    account: null,
    digits: null,
    period: null,
    notes: "",
    fields: [],
    ...partial,
  };
}

let autoLockSecs = 300;
let clipboardClearSecs = 30;

const entries: MockEntry[] = [
  make({ title: "Claude API", kind: "api_key", secret: "sk-ant-api03-mock-key", provider: "anthropic", envVar: "ANTHROPIC_API_KEY", tags: ["dev", "ai"], favorite: true, lastUsed: iso(-1) }),
  make({ title: "GitHub PAT", kind: "token", secret: "ghp_mockmockmockmock", provider: "github", envVar: "GITHUB_TOKEN", scopes: ["repo", "workflow"], tags: ["dev"], expiresAt: iso(6), historyCount: 2 }),
  make({ title: "Claude (work laptop)", kind: "api_key", secret: "sk-ant-api03-mock-key", provider: "anthropic", envVar: "ANTHROPIC_API_KEY", tags: ["ai"] }),
  make({ title: "OpenAI", kind: "api_key", secret: "sk-proj-mock", provider: "openai", envVar: "OPENAI_API_KEY", tags: ["ai"] }),
  make({ title: "Personal email", kind: "password", secret: "correct-horse-battery", username: "omar@example.com", urls: ["https://mail.example.com"], favorite: true, hasNotes: true, notes: "Recovery phone ends in 42", hasTotp: true }),
  make({ title: "Work email", kind: "password", secret: "Tr0ub4dor&3-work", username: "omar@work.example.com", urls: ["https://mail.example.com"], tags: ["work"] }),
  make({ title: "GitHub login", kind: "password", secret: "gh-login-mock-pw", username: "omar0alaa", urls: ["https://github.com/login"], hasTotp: true, tags: ["dev"] }),
  make({ title: "GitHub (work)", kind: "password", secret: "gh-work-mock-pw", username: "omar-work", urls: ["https://www.github.com"] }),
  make({ title: "Bank", kind: "password", secret: "Xk#9vQ!2mLp@7", username: "omar", urls: ["https://bank.example.com"], tags: ["finance"] }),
  make({ title: "Old staging token", kind: "token", secret: "stg_expired", provider: "vercel", expiresAt: iso(-10) }),
  make({ title: "AWS root 2FA", kind: "totp", secret: "JBSWY3DPEHPK3PXP", issuer: "AWS", account: "root", digits: 6, period: 30 }),
  make({ title: "GitHub", kind: "totp", secret: "JBSWY3DPEHPK3PXQ", issuer: "GitHub", account: "omar0alaa", digits: 6, period: 30 }),
  make({ title: "Google account", kind: "totp", secret: "JBSWY3DPEHPK3PXR", issuer: "Google", account: "omar@example.com", digits: 6, period: 30, favorite: true }),
  make({ title: "Discord", kind: "totp", secret: "JBSWY3DPEHPK3PXS", issuer: "Discord", account: "omar", digits: 6, period: 30 }),
  make({
    title: "Google Drive API",
    kind: "api_key",
    secret: "GOCSPX-mock-client-secret",
    provider: "google_oauth",
    envVar: "GOOGLE_CLIENT_SECRET",
    tags: ["dev"],
    fields: [
      { name: "Client ID", secret: false, value: "4815162342-mock.apps.googleusercontent.com" },
      { name: "Refresh token", secret: true, value: "1//0g-mock-refresh-token" },
    ],
  }),
  make({
    title: "Recovery codes",
    kind: "note",
    secret: "1111-2222\n3333-4444\n5555-6666",
    attachments: [
      { id: crypto.randomUUID(), name: "github-recovery-codes.txt", size: 412, added: iso(-30) },
      { id: crypto.randomUUID(), name: "Passport scan.pdf", size: 734_208, added: iso(-12) },
    ],
  }),
  make({
    title: "Travel Visa",
    kind: "card",
    secret: "4242424242424242",
    card: { holder: "Omar Khater", expiry: "08/28", brand: "visa", cvv: "123", pin: "4821" },
    tags: ["finance"],
    favorite: true,
  }),
  make({
    title: "Old Mastercard",
    kind: "card",
    secret: "5555555555554444",
    card: { holder: "Omar Khater", expiry: "03/24", brand: "mastercard", cvv: "987", pin: "" },
    tags: ["finance"],
  }),
  make({
    title: "Personal",
    kind: "identity",
    secret: "",
    identity: {
      fullName: "Omar Khater", email: "omar@example.com", phone: "+966 50 123 4567", company: "",
      address1: "12 King Fahd Road", address2: "Apartment 4", city: "Riyadh", region: "Riyadh Province",
      postalCode: "12345", country: "Saudi Arabia",
    },
  }),
  make({
    title: "Laptop key",
    kind: "ssh_key",
    secret: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ-mock-mock-mock\n-----END OPENSSH PRIVATE KEY-----\n",
    sshKey: {
      publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKng6mcNSWhAZ2fDy8ZiOJRImVDjMm+cWfgXiGFBgfIL omar@laptop",
      fingerprint: "SHA256:f521lPTPJ0by4Sa5DKXeYsgMcl3C9NIV01cn4V4QOBE",
      keyType: "ssh-ed25519",
    },
    tags: ["dev"],
  }),
  make({
    title: "GitHub passkey",
    kind: "passkey",
    secret: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49-mock",
    passkey: { rpId: "github.com", rpName: "GitHub", userName: "omar0alaa", userDisplayName: "Omar", signCount: 14 },
  }),
  make({
    title: "Taxes 2025.pdf",
    kind: "file_key",
    secret: "a1".repeat(32),
    fileKey: { fileName: "Taxes 2025.pdf", fileSize: 2_481_337 },
  }),
];

interface MockProfile {
  id: string;
  name: string;
  description: string;
  vars: { envVar: string; entryId: string; field: string | null }[];
  updated: string;
}

const byTitle = (t: string) => entries.find((e) => e.title === t)!.id;
const profiles: MockProfile[] = [
  {
    id: crypto.randomUUID(),
    name: "hideos-dev",
    description: "Keys for working on HideOS",
    vars: [
      { envVar: "ANTHROPIC_API_KEY", entryId: byTitle("Claude API"), field: null },
      { envVar: "GITHUB_TOKEN", entryId: byTitle("GitHub PAT"), field: null },
      { envVar: "GOOGLE_CLIENT_ID", entryId: byTitle("Google Drive API"), field: "Client ID" },
      { envVar: "GOOGLE_CLIENT_SECRET", entryId: byTitle("Google Drive API"), field: null },
    ],
    updated: iso(-2),
  },
];
let trusted = [{ path: "G:\\Personal Hobby Projects\\HideOS\\.hideos", trustedAt: iso(-5) }];

function profileDto(p: MockProfile) {
  return {
    ...p,
    vars: p.vars.map((v) => {
      const e = entries.find((x) => x.id === v.entryId);
      const missingField =
        !!v.field && !!e && !e.fields.some((f) => f.name.toLowerCase() === v.field!.toLowerCase());
      return { ...v, entryTitle: e?.title ?? null, entryKind: e?.kind ?? null, missingField };
    }),
  };
}

// Events, so the approval dialog can be previewed: run
// `__hideosMock.request()` in the browser console.
const listeners = new Map<string, Set<(p: unknown) => void>>();
export function mockListen(event: string, fn: (p: unknown) => void) {
  if (!listeners.has(event)) listeners.set(event, new Set());
  listeners.get(event)!.add(fn);
  return () => listeners.get(event)?.delete(fn);
}
function emit(event: string, payload: unknown) {
  listeners.get(event)?.forEach((fn) => fn(payload));
}
const pending: ApprovalRequest[] = [];
let nextRequest = 1;
(globalThis as Record<string, unknown>).__hideosMock = {
  request(exe = "C:\\Users\\you\\.cargo\\bin\\hide.exe") {
    const r: ApprovalRequest = {
      id: nextRequest++,
      clientExe: exe,
      clientPid: 4242,
      cwd: "G:\\Personal Hobby Projects\\HideOS",
      command: "pnpm --dir apps/desktop tauri dev",
      source: "Profile “hideos-dev”",
      items: [
        { name: "ANTHROPIC_API_KEY", entry: "Claude API" },
        { name: "GITHUB_TOKEN", entry: "GitHub PAT" },
      ],
    };
    pending.push(r);
    emit("agent-request", r);
  },
  /** A program asking the SSH agent to sign; `?sshrequest` shows one on load. */
  sshRequest(exe = "C:\\Windows\\System32\\OpenSSH\\ssh.exe") {
    const r = mockSshRequest(exe);
    pending.push(r);
    emit("agent-request", r);
  },
  /** Plugs the USB key in (true) or pulls it out (false); see mock-usbkey.ts. */
  usbKey(plugged?: boolean) {
    mockUsbKeyPlug(usbKeyCtx, plugged);
  },
  /** Every USB stick in or out, for the drive list in Settings. */
  usbSticks(plugged = true) {
    mockUsbSticks(usbKeyCtx, plugged);
  },
};
function mockSshRequest(exe: string): ApprovalRequest {
  return {
    id: nextRequest++,
    clientExe: exe,
    clientPid: 9120,
    cwd: null,
    command: null,
    source: "SSH agent",
    items: [],
    ssh: { key: "Laptop key", fingerprint: "SHA256:f521lPTPJ0by4Sa5DKXeYsgMcl3C9NIV01cn4V4QOBE" },
  };
}
if (new URLSearchParams(globalThis.location?.search ?? "").has("sshrequest")) pending.push(mockSshRequest("C:\\Windows\\System32\\OpenSSH\\ssh.exe"));

/** API keys and tokens grouped by their (trimmed) secret. */
function keyGroups() {
  const groups = new Map<string, { id: string; title: string; kind: Kind }[]>();
  for (const e of entries) {
    if (e.kind !== "api_key" && e.kind !== "token") continue;
    const k = e.secret.trim();
    groups.set(k, [...(groups.get(k) ?? []), { id: e.id, title: e.title, kind: e.kind }]);
  }
  return [...groups.values()];
}

function siteOf(e: MockEntry): string | null {
  if (e.kind !== "password") return null;
  for (const u of e.urls ?? []) {
    const host = u.replace(/^[a-z]+:\/\//i, "").split(/[/?#]/)[0].split("@").pop()!.split(":")[0].toLowerCase();
    if (host) return host.replace(/^www\./, "");
  }
  return null;
}

/** The first moment after a card's expiry month, like hide-core's `expiry_end`. */
function cardEnd(expiry: string): string | null {
  const m = /^(\d{2})\/(\d{2})$/.exec(expiry);
  return m ? new Date(Date.UTC(2000 + Number(m[2]), Number(m[1]), 1)).toISOString() : null;
}

/** The entry's expiry, or a card's expiry month if sooner. */
function validUntil(e: MockEntry): string | null {
  const dates = [e.expiresAt, e.card ? cardEnd(e.card.expiry) : null].filter((d): d is string => !!d);
  return dates.sort()[0] ?? null;
}

function summary(e: MockEntry) {
  const subtitle =
    e.kind === "password" ? (e.username ?? "")
    : e.kind === "api_key" || e.kind === "token" ? [e.provider, e.envVar].filter(Boolean).join(" · ")
    : e.kind === "totp" ? `${e.issuer} · ${e.account}`
    : e.kind === "card" ? [e.card?.holder, `•••• ${e.secret.slice(-4)}`].filter(Boolean).join(" · ")
    : e.kind === "identity" ? [e.identity?.fullName, e.identity?.email].filter(Boolean).join(" · ")
    : e.kind === "ssh_key" ? (e.sshKey?.publicKey.split(" ").slice(2).join(" ") ?? "")
    : e.kind === "passkey" ? `${e.passkey?.userName} · ${e.passkey?.rpId}`
    : e.kind === "file_key" ? (e.fileKey?.fileName ?? "")
    : "";
  return { id: e.id, title: e.title, kind: e.kind, subtitle, envVar: e.envVar, provider: e.provider, fieldNames: e.fields.map((f) => f.name), hasTotp: e.hasTotp || e.kind === "totp", site: siteOf(e), tags: e.tags, favorite: e.favorite, expiresAt: validUntil(e), updated: e.updated, brand: e.card?.brand ?? null, attachmentCount: e.attachments?.length ?? 0 };
}

function detail(e: MockEntry): EntryDetail {
  const { secret: _s, notes: _n, card, ...rest } = e;
  const warnings = card && !luhn(e.secret) ? ["This card number doesn't pass the card checksum. Check it for typos."] : [];
  return {
    ...rest,
    hasNotes: e.notes.length > 0,
    fields: e.fields.map((f) => ({ name: f.name, secret: f.secret, value: f.secret ? null : f.value })),
    validUntil: validUntil(e),
    card: card
      ? { holder: card.holder, expiry: card.expiry, brand: card.brand, last4: e.secret.slice(-4), hasCvv: !!card.cvv, hasPin: !!card.pin }
      : null,
    attachments: e.attachments ?? [],
    warnings,
  };
}

function luhn(d: string): boolean {
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let digit = Number(d[d.length - 1 - i]);
    if (i % 2 === 1) digit = digit * 2 > 9 ? digit * 2 - 9 : digit * 2;
    sum += digit;
  }
  return sum % 10 === 0;
}

/** Mirrors hide-core's checks for a card, an identity or an SSH key. Returns an error, or null. */
function applyKind(e: MockEntry, input: EntryInput): string | null {
  if (e.kind === "card") {
    const number = (input.secret ?? e.secret).replace(/[\s-]/g, "");
    if (!/^\d{12,19}$/.test(number)) return "a card number has 12 to 19 digits";
    const raw = (input.card?.expiry ?? e.card?.expiry ?? "").trim();
    const m = /^(\d{1,2})\s*[/-]\s*(\d{2}|\d{4})$/.exec(raw);
    if (raw && (!m || Number(m[1]) < 1 || Number(m[1]) > 12)) return "enter the expiry as MM/YY";
    const expiry = m ? `${m[1].padStart(2, "0")}/${m[2].slice(-2)}` : "";
    const brand = number.startsWith("4") ? "visa" : /^5[1-5]/.test(number) ? "mastercard" : /^3[47]/.test(number) ? "amex" : "";
    if (input.secret && e.secret && input.secret !== e.secret) e.historyCount++;
    e.secret = number;
    e.card = {
      holder: (input.card?.holder ?? e.card?.holder ?? "").trim(),
      expiry,
      brand,
      cvv: input.card?.cvv ?? e.card?.cvv ?? "",
      pin: input.card?.pin ?? e.card?.pin ?? "",
    };
  } else if (e.kind === "identity") {
    if (input.identity) e.identity = { ...input.identity };
  } else if (e.kind === "ssh_key" && input.sshGenerate != null && !input.id) {
    // HideOS makes the key; only its public half comes back.
    const b64 = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
    const pub = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${b64.slice(0, 43)} ${input.sshGenerate}`.trim();
    e.secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ-mock-generated\n-----END OPENSSH PRIVATE KEY-----\n";
    e.sshKey = { publicKey: pub, fingerprint: `SHA256:${b64.replace(/=+$/, "")}`, keyType: "ssh-ed25519" };
  } else if (e.kind === "ssh_key") {
    const key = input.secret ?? e.secret;
    if (!key.trim().startsWith("-----BEGIN ")) return "that isn't an SSH private key (it starts with -----BEGIN … PRIVATE KEY-----)";
    const pub = input.publicKey?.trim() || e.sshKey?.publicKey || "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockMockMockMockMockMockMockMockMockMock mock@hideos";
    e.secret = key;
    e.sshKey = { publicKey: pub, fingerprint: "SHA256:MvYgk5hNrJCRJWis3PgdCecOphQjlQgImcl3kSoZXyc", keyType: pub.split(" ")[0] };
  }
  return null;
}

const fail = (kind: string, message?: string) => Promise.reject({ kind, message });

/** Mirrors the backend's validation. Returns an error message, or null. */
function applyFields(e: MockEntry, input: CustomFieldInput[]): string | null {
  const out: MockEntry["fields"] = [];
  for (const f of input) {
    const name = f.name.trim();
    if (!name) return "Give every field a name.";
    if (name.length > 64) return `“${name.slice(0, 20)}…” is too long for a field name.`;
    if (out.some((x) => x.name.toLowerCase() === name.toLowerCase()))
      return `This entry already has a field called “${name}”.`;
    const kept = e.fields.find((x) => x.name.toLowerCase() === name.toLowerCase());
    const value = f.value ?? kept?.value ?? "";
    if (!value) return `“${name}” has no value.`;
    out.push({ name, secret: f.secret, value });
  }
  if (out.length > 32) return "An entry can hold at most 32 extra fields.";
  e.fields = out;
  return null;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function find(id: unknown) {
  const e = entries.find((x) => x.id === id);
  if (!e) throw { kind: "invalid", message: "That entry no longer exists." };
  return e;
}

function field(e: MockEntry, f: unknown): string {
  let v: string;
  if (f && typeof f === "object" && "custom" in f) {
    const name = String((f as { custom: string }).custom);
    const found = e.fields.find((x) => x.name.toLowerCase() === name.toLowerCase());
    if (!found) throw { kind: "invalid", message: `“${name}” isn't a field on this entry.` };
    v = found.value;
  } else {
    v = f === "primary" ? e.secret : f === "notes" ? e.notes : f === "username" ? (e.username ?? "") : f === "url" ? (e.urls[0] ?? "") : e.secret;
    if (f === "cvv") v = e.card?.cvv ?? "";
    if (f === "pin") v = e.card?.pin ?? "";
    // A passkey's or file key's key is only for HideOS to use.
    if (f === "primary" && (e.kind === "passkey" || e.kind === "file_key")) v = "";
  }
  if (!v) throw { kind: "invalid", message: "Nothing to copy." };
  return v;
}

function randomInt(n: number) {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0] % n;
}

const WORDS = ["acorn", "bamboo", "canyon", "drizzle", "ember", "fjord", "glacier", "harbor", "ivory", "jasmine", "kayak", "lantern", "meadow", "nectar", "orbit", "pebble", "quartz", "ripple", "saffron", "timber", "umbra", "velvet", "willow", "zephyr"];

const protectCtx: ProtectCtx = {
  needUnlocked: () => {
    if (!unlocked) throw { kind: "locked" };
  },
  isUnlocked: () => unlocked,
  master: () => master,
  setMaster: (password) => (master = password),
  unlocked: () => {
    unlocked = true;
    mockPinPasswordVerified();
  },
  quickUnlockOff: () => {
    pinEnrolled = false;
    helloEnrolled = false;
    usbKeyOff();
  },
  emit,
  addFileKey: (title, fileName, fileSize) => {
    const e = make({ title, kind: "file_key", secret: "0".repeat(64), fileKey: { fileName, fileSize }, created: iso(0), updated: iso(0) });
    entries.push(e);
    return e.id;
  },
  fileKeys: () => entries.filter((e) => e.kind === "file_key").map((e) => ({ id: e.id, title: e.title })),
  titleTaken: (title) => entries.some((e) => e.title.toLowerCase() === title.toLowerCase()),
};

const usbKeyCtx: UsbKeyCtx = {
  needUnlocked: protectCtx.needUnlocked,
  isUnlocked: () => unlocked,
  unlock: () => (unlocked = true),
  lock: () => (unlocked = false),
  othersOff: () => {
    pinEnrolled = false;
    helloEnrolled = false;
  },
  emit,
  record: (kind) => activityLog.unshift({ at: new Date().toISOString(), kind, repeats: 1 }),
};

export async function mockInvoke(cmd: string, args: Record<string, unknown> = {}): Promise<unknown> {
  const needUnlocked = () => {
    if (!unlocked) throw { kind: "locked" };
  };
  switch (cmd) {
    case "status":
      return { path: "C:\\Users\\you\\AppData\\Roaming\\HideOS\\vault.hide", exists, unlocked, autoLockSecs, clipboardClearSecs, oldVaultDays };
    case "start_over":
      await sleep(400);
      if (!exists) return fail("invalid", "There is no vault to replace.");
      exists = unlocked = false;
      oldVaultDays = 30;
      protectCtx.quickUnlockOff();
      return;
    case "start_over_undo":
      await sleep(300);
      if (oldVaultDays === null) return fail("invalid", "There is no earlier vault to bring back.");
      if (exists) return fail("invalid", "You already created a new vault.");
      exists = true;
      oldVaultDays = null;
      return;
    case "set_timing":
      autoLockSecs = Number(args.autoLockSecs);
      clipboardClearSecs = Number(args.clipboardClearSecs);
      return;
    case "create_vault":
      await sleep(400);
      if (String(args.password).length < 8) return fail("invalid", "Use at least 8 characters.");
      exists = true;
      unlocked = true;
      master = String(args.password);
      mockPinPasswordVerified();
      return;
    case "unlock":
      await sleep(400);
      if (args.password !== master) return fail("wrongPassword", "wrong master password");
      unlocked = true;
      mockPinPasswordVerified();
      return;
    case "lock":
      unlocked = false;
      usbKeyOnLock();
      return;
    case "touch":
      return unlocked;
    case "change_master_password":
      needUnlocked();
      await sleep(400);
      if (args.current !== master) return fail("wrongPassword", "wrong master password");
      if (String(args.new).length < 8) return fail("invalid", "Use at least 8 characters.");
      master = String(args.new);
      mockPinPasswordVerified();
      // A new password means a new vault key: quick unlock is turned off.
      pinEnrolled = false;
      helloEnrolled = false;
      usbKeyOff();
      return;
    case "list_entries":
      needUnlocked();
      return entries.map(summary);
    case "get_entry":
      needUnlocked();
      return detail(find(args.id));
    case "reveal_secret":
      needUnlocked();
      return field(find(args.id), args.field);
    case "copy_secret": {
      needUnlocked();
      const e = find(args.id);
      field(e, args.field);
      e.lastUsed = new Date().toISOString();
      return;
    }
    case "copy_text":
      return;
    case "totp_code": {
      needUnlocked();
      const seed = [...find(args.id).id].reduce((n, ch) => (n * 31 + ch.charCodeAt(0)) % 1_000_003, 7);
      const period = 30;
      const now = Math.floor(Date.now() / 1000);
      const code = String((Math.floor(now / period) * 7919 + seed) % 1_000_000).padStart(6, "0");
      return { code, remaining: period - (now % period), period };
    }
    case "key_templates":
      return [
        { id: "anthropic", name: "Anthropic", prefixes: ["sk-ant-"], envVar: "ANTHROPIC_API_KEY", kind: "api_key", manageUrl: "https://console.anthropic.com/settings/keys", extraFields: [] },
        { id: "openai", name: "OpenAI", prefixes: ["sk-proj-", "sk-"], envVar: "OPENAI_API_KEY", kind: "api_key", manageUrl: "https://platform.openai.com/api-keys", extraFields: [] },
        { id: "github", name: "GitHub", prefixes: ["github_pat_", "ghp_"], envVar: "GITHUB_TOKEN", kind: "token", manageUrl: "https://github.com/settings/tokens", extraFields: [] },
        { id: "google_oauth", name: "Google OAuth (Drive, Gmail…)", prefixes: ["GOCSPX-"], envVar: "GOOGLE_CLIENT_SECRET", kind: "api_key", manageUrl: "https://console.cloud.google.com/apis/credentials", extraFields: [{ name: "Client ID", secret: false }] },
        { id: "stripe", name: "Stripe", prefixes: ["sk_live_", "sk_test_"], envVar: "STRIPE_SECRET_KEY", kind: "api_key", manageUrl: "https://dashboard.stripe.com/apikeys", extraFields: [{ name: "Publishable key", secret: false }, { name: "Webhook signing secret", secret: true }] },
        { id: "vercel", name: "Vercel", prefixes: [], envVar: "VERCEL_TOKEN", kind: "token", manageUrl: "https://vercel.com/account/tokens", extraFields: [] },
      ];
    case "open_manage_page":
      return;
    case "scan_qr_from_clipboard":
      await sleep(300);
      return { uri: "otpauth://totp/Example:you?secret=JBSWY3DPEHPK3PXP&issuer=Example", issuer: "Example", account: "you" };
    case "find_duplicate_key": {
      needUnlocked();
      const s = String(args.secret ?? "").trim();
      if (!s) return [];
      return entries
        .filter((e) => (e.kind === "api_key" || e.kind === "token") && e.id !== args.exclude && e.secret.trim() === s)
        .map((e) => ({ id: e.id, title: e.title, kind: e.kind }));
    }
    case "health_report": {
      needUnlocked();
      const ref = (t: string) => {
        const e = entries.find((x) => x.title === t)!;
        return { id: e.id, title: e.title, kind: e.kind };
      };
      return {
        generated: new Date().toISOString(),
        score: 64,
        weak: [{ entry: ref("Bank"), score: 2, warning: "Short keyboard patterns are easy to guess." }],
        reused: [],
        duplicateKeys: keyGroups().filter((g) => g.length > 1),
        oldPasswords: [{ entry: ref("Personal email"), ageDays: 412 }],
        keysToRotate: [{ entry: ref("OpenAI"), ageDays: 131 }],
        expired: [
          { entry: ref("Old staging token"), expiresAt: iso(-10), daysLeft: -10 },
          { entry: ref("Old Mastercard"), expiresAt: cardEnd("03/24")!, daysLeft: -900 },
        ],
        expiring: [{ entry: ref("GitHub PAT"), expiresAt: iso(6), daysLeft: 6 }],
      };
    }
    case "breach_check": {
      needUnlocked();
      await sleep(900);
      const bank = entries.find((e) => e.title === "Bank")!;
      return { checked: 2, breached: [{ entryId: bank.id, title: bank.title, count: 1204 }] };
    }
    case "key_check_supported":
      return ["anthropic", "openai", "github"].includes(String(args.provider).toLowerCase());
    case "check_key": {
      needUnlocked();
      await sleep(700);
      const e = find(args.id);
      if (e.title === "OpenAI") return { status: "invalid", httpStatus: 401, updated: false };
      if (e.provider === "github")
        return { status: "valid", detail: "@omar", expiresAt: iso(6), scopes: ["repo", "workflow"], updated: false };
      return { status: "valid", detail: null, expiresAt: null, scopes: null, updated: false };
    }
    case "pick_import_file":
      return { path: "C:\\Users\\you\\Downloads\\Chrome Passwords.csv", name: "Chrome Passwords.csv", format: "browser_csv" };
    case "import_preview":
      await sleep(400);
      return {
        token: 1,
        preview: {
          format: args.format ?? "browser_csv",
          items: [
            { title: "github.com", kind: "password", status: "new" },
            { title: "Bank (2)", kind: "password", status: "renamed" },
            { title: "Personal email", kind: "password", status: "duplicate" },
            { title: "netflix.com", kind: "password", status: "new" },
          ],
          profiles: [],
          skipped: ["row 7: no password"],
        },
      };
    case "import_apply":
      await sleep(300);
      return { added: 3, duplicates: 1, renamed: 1, profiles: 0, skipped: ["row 7: no password"] };
    case "import_cancel":
    case "shred_import_source":
      return;
    case "export_backup":
      if (args.master !== master) return fail("wrongPassword", "Wrong master password.");
      await sleep(700);
      return "C:\\Users\\you\\Documents\\HideOS backup.hide";
    case "palette_hide":
    case "show_main":
      return;
    case "get_hotkey":
      return { hotkey, error: null };
    case "set_hotkey":
      hotkey = String(args.hotkey);
      return { hotkey, error: null };
    case "hello_status":
      return { available: helloAvailable, enrolled: helloEnrolled, expiresAt: helloEnrolled ? iso(14) : null, expired: false };
    case "hello_enable":
      await sleep(600);
      helloEnrolled = true;
      pinEnrolled = false; // only one quick-unlock method at a time
      usbKeyOff();
      return;
    case "hello_disable":
      helloEnrolled = false;
      return;
    case "hello_unlock":
      await sleep(600);
      unlocked = true;
      return;
    case "save_entry": {
      needUnlocked();
      const input = args.input as EntryInput;
      const title = input.title.trim();
      if (!title) return fail("invalid", "Give it a title.");
      if (entries.some((e) => e.title.toLowerCase() === title.toLowerCase() && e.id !== input.id))
        return fail("invalid", `An entry called “${title}” already exists.`);
      const fields = {
        title, tags: input.tags, favorite: input.favorite, expiresAt: input.expiresAt,
        username: input.username, urls: input.urls, provider: input.provider, envVar: input.envVar || null,
        scopes: input.scopes, issuer: input.issuer, account: input.account, updated: new Date().toISOString(),
      };
      const ownChecks = ["card", "identity", "ssh_key", "passkey", "file_key"].includes(input.kind);
      if (input.id) {
        const e = find(input.id);
        const scratch = { ...e, card: e.card ? { ...e.card } : e.card };
        const kindErr = applyKind(scratch, input);
        if (kindErr) return fail("invalid", kindErr);
        Object.assign(e, scratch, fields);
        if (input.secret && !ownChecks) { e.secret = input.secret; e.historyCount++; }
        if (input.notes !== null) e.notes = input.notes;
        const err = applyFields(e, input.fields ?? []);
        if (err) return fail("invalid", err);
        return e.id;
      }
      if (input.kind === "passkey" || input.kind === "file_key")
        return fail("invalid", "HideOS makes these entries itself; they can't be added by hand.");
      if (!input.secret && !ownChecks) return fail("invalid", "The secret can't be empty.");
      const e = make({ ...fields, kind: input.kind, secret: input.secret ?? "", notes: input.notes ?? "", created: new Date().toISOString() });
      const kindErr = applyKind(e, input);
      if (kindErr) return fail("invalid", kindErr);
      const err = applyFields(e, input.fields ?? []);
      if (err) return fail("invalid", err);
      entries.push(e);
      return e.id;
    }
    case "attachment_add": {
      needUnlocked();
      const e = find(args.id);
      await sleep(300);
      const list = (e.attachments ??= []);
      if (list.length >= 10) return fail("invalid", "an entry can hold at most 10 attachments");
      const a = { id: crypto.randomUUID(), name: `Scan ${list.length + 1}.jpg`, size: 183_204, added: new Date().toISOString() };
      list.push(a);
      e.updated = a.added;
      return a;
    }
    case "attachment_save": {
      needUnlocked();
      const a = find(args.id).attachments?.find((x) => x.id === args.attachment);
      if (!a) return fail("invalid", "That attachment no longer exists.");
      await sleep(200);
      return a.name;
    }
    case "attachment_remove": {
      needUnlocked();
      const e = find(args.id);
      e.attachments = (e.attachments ?? []).filter((x) => x.id !== args.attachment);
      return;
    }
    case "delete_entry":
      needUnlocked();
      mockTrashPut(entries.splice(entries.indexOf(find(args.id)), 1)[0], "deleted");
      profiles.forEach((p) => (p.vars = p.vars.filter((v) => v.entryId !== args.id)));
      return;
    case "list_profiles":
      needUnlocked();
      return [...profiles].sort((a, b) => a.name.localeCompare(b.name)).map(profileDto);
    case "save_profile": {
      needUnlocked();
      const input = args.input as ProfileInput;
      const name = input.name.trim();
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(name))
        return fail("invalid", `profile names use letters, digits, '.', '_' and '-' (got "${name}")`);
      if (profiles.some((p) => p.name.toLowerCase() === name.toLowerCase() && p.id !== input.id))
        return fail("invalid", `a profile named "${name}" already exists`);
      const bad = input.vars.find((v) => !/^[A-Za-z_][A-Za-z0-9_]*$/.test(v.envVar));
      if (bad) return fail("invalid", `"${bad.envVar}" isn't a valid variable name`);
      const fields = { name, description: input.description.trim(), vars: input.vars, updated: new Date().toISOString() };
      if (input.id) {
        Object.assign(profiles.find((p) => p.id === input.id)!, fields);
        return input.id;
      }
      const p = { id: crypto.randomUUID(), ...fields };
      profiles.push(p);
      return p.id;
    }
    case "delete_profile":
      needUnlocked();
      profiles.splice(profiles.findIndex((p) => p.id === args.id), 1);
      return;
    case "list_trusted_projects":
      needUnlocked();
      return trusted;
    case "untrust_project":
      trusted = trusted.filter((t) => t.path !== args.path);
      return;
    case "agent_status":
      return { running: true, pipe: "\\\\.\\pipe\\hideos-agent-you", error: null };
    case "agent_requests":
      return [...pending];
    case "answer_agent_request": {
      const i = pending.findIndex((r) => r.id === args.id);
      if (i >= 0) pending.splice(i, 1);
      emit("agent-request-done", args.id);
      return;
    }
    case "generate_password": {
      const o = args.options as PasswordOptions;
      const sets = [o.lowercase && "abcdefghijklmnopqrstuvwxyz", o.uppercase && "ABCDEFGHIJKLMNOPQRSTUVWXYZ", o.digits && "0123456789", o.symbols && "!@#$%^&*()-_=+[]{};:,.<>?/~"].filter(Boolean).join("");
      if (!sets) return fail("invalid", "enable at least one character set");
      const value = Array.from({ length: o.length }, () => sets[randomInt(sets.length)]).join("");
      return { value, entropyBits: o.length * Math.log2(sets.length) };
    }
    case "generate_passphrase": {
      const o = args.options as PassphraseOptions;
      const words = Array.from({ length: o.words }, () => {
        const w = WORDS[randomInt(WORDS.length)];
        return o.capitalize ? w[0].toUpperCase() + w.slice(1) : w;
      });
      if (o.include_number) words[randomInt(words.length)] += randomInt(10);
      return { value: words.join(o.separator), entropyBits: o.words * Math.log2(7776) };
    }
    // --- PIN unlock and close-to-tray ---
    case "pin_status":
    case "pin_enable":
    case "pin_disable":
    case "pin_unlock":
    case "get_close_to_tray":
    case "set_close_to_tray":
      return mockPinTray(cmd, args, needUnlocked);
    // --- Apple & Google passwords ---
    case "export_password_csv":
    case "shred_password_csv":
      return mockPasswordCsv(cmd, args, needUnlocked);
    // --- Browser extension ---
    case "browser_status":
    case "browser_repair":
    case "browser_paired":
    case "browser_revoke":
    case "browser_set_enabled":
    case "browser_pair_pending":
    case "browser_pair_decision":
    case "browser_fill_pending":
    case "browser_fill_decision":
    case "browser_forget_sites":
    case "browser_set_copy_totp":
      return mockBrowser(cmd, args);
    // --- Sync with phones ---
    case "sync_status":
    case "sync_set_enabled":
    case "sync_set_port":
    case "sync_pair_start":
    case "sync_pair_cancel":
    case "sync_pair_pending":
    case "sync_pair_decision":
    case "sync_devices":
    case "sync_device_rename":
    case "sync_device_revoke":
      return mockSync(cmd, args, needUnlocked);
    // --- Auto-type ---
    case "autotype_status":
    case "autotype_set_enabled":
    case "autotype_target":
    case "autotype_type":
      return mockAutoType(cmd, args, needUnlocked);
    // --- Cloud folder ---
    case "cloud_status":
    case "cloud_pick_folder":
    case "cloud_generate_passphrase":
    case "cloud_setup":
    case "cloud_join":
    case "cloud_set_passphrase":
    case "cloud_recreate":
    case "cloud_sync_now":
    case "cloud_show_passphrase":
    case "cloud_stop":
      return mockCloud(cmd, args, needUnlocked);
    case "ssh_agent_status":
    case "ssh_agent_set_enabled":
      return mockSshAgent(cmd, args);
    // --- Android ---
    case "platform_info":
    case "fingerprint_status":
    case "fingerprint_enable":
    case "fingerprint_disable":
    case "fingerprint_unlock":
    case "autofill_status":
    case "autofill_enable":
    case "autofill_disable":
    case "parse_totp_qr":
    case "phone_sync_status":
    case "phone_pair_preview":
    case "phone_pair":
    case "phone_pair_finish":
    case "phone_pair_abandon":
    case "phone_sync_now":
    case "phone_unpair":
    case "phone_set_address":
      return mockAndroid(cmd, args, needUnlocked);
    // --- Trash ---
    case "trash_list":
    case "trash_restore":
    case "trash_delete":
    case "trash_empty":
    case "backups_list":
    case "backups_restore":
      return mockTrash(cmd, args, needUnlocked);
    case "activity_list":
    case "activity_clear":
      return mockActivity(cmd, args, needUnlocked);
    default:
      // Recovery code, key file and encrypted files (mock-protect.ts).
      if (MOCK_PROTECT_COMMANDS.has(cmd)) return mockProtect(cmd, args, protectCtx);
      // USB key unlock (mock-usbkey.ts).
      if (MOCK_USBKEY_COMMANDS.has(cmd)) return mockUsbKey(cmd, args, usbKeyCtx);
      throw new Error(`mock: unknown command ${cmd}`);
  }
}

// --- PIN unlock and close-to-tray ---
// The mock PIN is 246810. `?pin` starts with the PIN as the quick-unlock
// method, `?pindue` with the 3 days already passed, `?nohello` without Hello.
// `?usbkey` and its variants (mock-usbkey.ts) start with the USB key instead.
const mockParams = new URLSearchParams(globalThis.location?.search ?? "");
const helloAvailable = !mockParams.has("nohello");
let pinEnrolled = mockParams.has("pin") || mockParams.has("pindue");
if (pinEnrolled || !helloAvailable || usbKeyEnrolledAtStart) helloEnrolled = false;
let pinCode = "246810";
let pinFailures = 0;
let pinPasswordAt = mockParams.has("pindue") ? Date.now() - 4 * day : Date.now();
let closeToTray = true;
const PIN_MAX = 5;

function mockPinPasswordVerified() {
  pinPasswordAt = Date.now();
  pinFailures = 0;
  usbKeyPasswordVerified();
}

function mockPinTrivial(pin: string) {
  const d = [...pin].map(Number);
  const steps = d.slice(1).map((x, i) => x - d[i]);
  return [0, 1, -1].some((s) => steps.every((x) => x === s));
}

async function mockPinTray(cmd: string, args: Record<string, unknown>, needUnlocked: () => void): Promise<unknown> {
  const dueAt = pinPasswordAt + 3 * day;
  switch (cmd) {
    case "pin_status":
      return {
        enrolled: pinEnrolled,
        passwordDueAt: pinEnrolled ? new Date(dueAt).toISOString() : null,
        passwordDue: pinEnrolled && Date.now() >= dueAt,
        attemptsLeft: pinEnrolled ? PIN_MAX - pinFailures : 0,
        hardware: pinEnrolled && !mockParams.has("android"),
      };
    case "pin_enable": {
      const pin = String(args.pin);
      if (!/^[0-9]{6}$/.test(pin)) return fail("invalid", "The PIN must be exactly 6 digits.");
      if (mockPinTrivial(pin))
        return fail("invalid", "That PIN is too easy to guess. Avoid repeated digits and runs like 123456.");
      needUnlocked();
      await sleep(300);
      pinCode = pin;
      pinFailures = 0;
      pinEnrolled = true;
      helloEnrolled = false; // only one quick-unlock method at a time
      fpEnrolled = false;
      usbKeyOff();
      return;
    }
    case "pin_disable":
      pinEnrolled = false;
      return;
    case "pin_unlock": {
      if (!/^[0-9]{6}$/.test(String(args.pin))) return fail("invalid", "Enter your 6-digit PIN.");
      if (!pinEnrolled) return fail("invalid", "PIN unlock isn't set up.");
      if (Date.now() >= dueAt)
        return fail("invalid", "It's been 3 days. Enter your master password to keep using your PIN.");
      await sleep(250);
      if (args.pin === pinCode) {
        pinFailures = 0;
        unlocked = true;
        return;
      }
      pinFailures++;
      const left = PIN_MAX - pinFailures;
      if (left <= 0) {
        pinEnrolled = false;
        return fail("invalid", `${PIN_MAX} wrong PINs in a row, so PIN unlock was turned off. Use your master password, then set a new PIN in Settings.`);
      }
      return fail("invalid", left === 1 ? "Wrong PIN. 1 try left before your master password is required." : `Wrong PIN. ${left} tries left.`);
    }
    case "get_close_to_tray":
      return closeToTray;
    case "set_close_to_tray":
      closeToTray = Boolean(args.enabled);
      return closeToTray;
  }
}
// --- end PIN unlock and close-to-tray ---

// --- Apple & Google passwords ---
let mockExportedCsv: string | null = null;

async function mockPasswordCsv(cmd: string, args: Record<string, unknown>, needUnlocked: () => void): Promise<unknown> {
  switch (cmd) {
    case "export_password_csv": {
      needUnlocked();
      if (args.password !== master) return fail("wrongPassword", "Wrong master password.");
      await sleep(500);
      const name = args.format === "apple" ? "hideos-for-apple.csv" : "hideos-for-google.csv";
      mockExportedCsv = name;
      const logins = entries.filter((e) => e.kind === "password");
      return {
        path: `C:\\Users\\you\\Downloads\\${name}`,
        name,
        stats: {
          logins: logins.length,
          rows: logins.length + 1,
          withoutUrl: 1,
          totpLeftOut: args.format === "google" ? 1 : 0,
          fieldsLeftOut: 0,
          notLogins: entries.length - logins.length,
        },
      };
    }
    case "shred_password_csv":
      if (!mockExportedCsv) return fail("invalid", "Nothing to delete.");
      mockExportedCsv = null;
      return;
  }
}
// --- end Apple & Google passwords ---

// --- Browser extension ---
// `?pair` shows a pairing request a moment after load; `__hideosMock.pair()`
// shows another. `?fill` shows a browser's first fill on a site (two of them,
// queued); `__hideosMock.fill()` adds another. `?repair` adds a pairing that
// failed its check. `?unregistered` starts with the browsers not registered
// and no native host, `?noext` without a bundled extension folder.
let browserEnabled = true;
let browserCopyTotp = true;
let browserRegistered = !mockParams.has("unregistered");
let pendingPair: { requestId: number; browser: string; code: string; origin: string; program: string } | null = null;
let nextPair = 1;
const chromeProgram = "chrome.exe in C:\\Program Files\\Google\\Chrome\\Application";
const pairedBrowsers = [
  { id: crypto.randomUUID(), name: "Chrome", origin: "chrome-extension://meiillcoaphofhdnfondgggbngckghog/", pairedAt: iso(-12), lastUsedAt: iso(-0.02) as string | null, program: chromeProgram as string | null, approvedSites: 3, approvedCardSites: 1, needsRepair: false },
  { id: crypto.randomUUID(), name: "Firefox", origin: "firefox:hideos@omar0alaa.github.io", pairedAt: iso(-3), lastUsedAt: null as string | null, program: "firefox.exe in C:\\Program Files\\Mozilla Firefox" as string | null, approvedSites: 0, approvedCardSites: 0, needsRepair: false },
];
if (mockParams.has("repair"))
  pairedBrowsers.push({ id: crypto.randomUUID(), name: "Edge", origin: "chrome-extension://meiillcoaphofhdnfondgggbngckghog/", pairedAt: iso(-1), lastUsedAt: null, program: null, approvedSites: 0, approvedCardSites: 0, needsRepair: true });

function mockPairRequest(browser = "Chrome") {
  pendingPair = {
    requestId: nextPair++,
    browser,
    code: String(randomInt(1_000_000)).padStart(6, "0"),
    origin: "chrome-extension://meiillcoaphofhdnfondgggbngckghog/",
    program: chromeProgram,
  };
  emit("browser-pair-request", pendingPair);
}
((globalThis as unknown as Record<string, Record<string, unknown>>).__hideosMock).pair = mockPairRequest;
if (mockParams.has("pair")) setTimeout(() => mockPairRequest(), 600);

type MockFill = { requestId: number; kind: "login" | "code" | "card"; browser: string; site: string; page: string; title: string; username: string };
const pendingFills: MockFill[] = [];
function mockFillRequest(site = "github.com", page = "github.com", title = "GitHub", username = "omar0alaa", kind: MockFill["kind"] = "login") {
  const request = { requestId: nextPair++, kind, browser: "Chrome", site, page, title, username };
  pendingFills.push(request);
  emit("browser-fill-request", request);
}
((globalThis as unknown as Record<string, Record<string, unknown>>).__hideosMock).fill = mockFillRequest;
if (mockParams.has("fill"))
  setTimeout(() => {
    mockFillRequest("github.com", "gist.github.com");
    mockFillRequest("bank.example.com", "bank.example.com", "Bank", "omar@example.com");
    mockFillRequest("shop.example.com", "shop.example.com", "Visa", "Visa ending in 4242", "card");
  }, 600);

function mockBrowserStatus() {
  const dir = "C:\\Users\\you\\AppData\\Local\\HideOS\\native-messaging";
  const browsers = [
    { id: "chrome", name: "Chrome and Opera", key: "Google\\Chrome", file: "com.hideos.native.json" },
    { id: "edge", name: "Microsoft Edge", key: "Microsoft\\Edge", file: "com.hideos.native.json" },
    { id: "chromium", name: "Chromium", key: "Chromium", file: "com.hideos.native.json" },
    { id: "firefox", name: "Firefox", key: "Mozilla", file: "com.hideos.native.firefox.json" },
  ].map((b) => ({
    id: b.id,
    name: b.name,
    registryKey: `HKEY_CURRENT_USER\\Software\\${b.key}\\NativeMessagingHosts\\com.hideos.native`,
    manifestPath: `${dir}\\${b.file}`,
    registered: browserRegistered,
  }));
  return {
    enabled: browserEnabled,
    copyTotp: browserCopyTotp,
    hostPath: "C:\\Users\\you\\AppData\\Local\\HideOS\\hideos-native-host.exe",
    hostFound: browserRegistered,
    manifestDir: dir,
    browsers,
    extensionDir: mockParams.has("noext") ? null : "C:\\Users\\you\\AppData\\Local\\HideOS\\extension",
    error: null,
  };
}

async function mockBrowser(cmd: string, args: Record<string, unknown>): Promise<unknown> {
  switch (cmd) {
    case "browser_status":
      return mockBrowserStatus();
    case "browser_repair":
      await sleep(400);
      browserRegistered = true;
      return mockBrowserStatus();
    case "browser_paired":
      return [...pairedBrowsers];
    case "browser_revoke": {
      const i = pairedBrowsers.findIndex((b) => b.id === args.id);
      if (i >= 0) pairedBrowsers.splice(i, 1);
      return;
    }
    case "browser_set_enabled":
      browserEnabled = Boolean(args.enabled);
      if (!browserEnabled && pendingPair) {
        emit("browser-pair-done", pendingPair.requestId);
        pendingPair = null;
      }
      return browserEnabled;
    case "browser_pair_pending":
      return pendingPair;
    case "browser_pair_decision": {
      if (!pendingPair || pendingPair.requestId !== args.requestId) return;
      if (args.approve)
        pairedBrowsers.push({ id: crypto.randomUUID(), name: pendingPair.browser, origin: pendingPair.origin, pairedAt: new Date().toISOString(), lastUsedAt: null, program: pendingPair.program, approvedSites: 0, approvedCardSites: 0, needsRepair: false });
      emit("browser-pair-done", pendingPair.requestId);
      pendingPair = null;
      return;
    }
    case "browser_fill_pending":
      return [...pendingFills];
    case "browser_fill_decision": {
      const i = pendingFills.findIndex((f) => f.requestId === args.requestId);
      if (i < 0) return;
      if (args.decision === "always" && pairedBrowsers[0]) {
        if (pendingFills[i]!.kind === "card") pairedBrowsers[0].approvedCardSites += 1;
        else pairedBrowsers[0].approvedSites += 1;
      }
      emit("browser-fill-done", pendingFills[i]!.requestId);
      pendingFills.splice(i, 1);
      return;
    }
    case "browser_forget_sites": {
      const b = pairedBrowsers.find((x) => x.id === args.id);
      if (b) {
        b.approvedSites = 0;
        b.approvedCardSites = 0;
      }
      return;
    }
    case "browser_set_copy_totp":
      browserCopyTotp = Boolean(args.enabled);
      return browserCopyTotp;
  }
}
// --- end Browser extension ---

// --- Sync with phones ---
// `?devicepair` shows a phone asking to pair a moment after load;
// `__hideosMock.devicePair()` shows another and `__hideosMock.phoneSynced()`
// fires a sync event (one that removed entries). `?syncon` starts with sync
// on; `?untrusted` adds a phone that was added outside HideOS.
let syncEnabled = mockParams.has("syncon") || mockParams.has("devicepair");
let syncPort = 48217;
let pendingDevicePair: {
  requestId: number;
  name: string;
  fingerprint: string[];
  desktopFingerprint: string[];
  address: string;
} | null = null;
let nextDevicePair = 1;
const desktopWords = ["glade", "spout", "ivory", "mango"];
const pairedDevices = [
  { id: crypto.randomUUID(), name: "Pixel 9", fingerprint: "acorn frisk tulip zoom", pairedAt: iso(-20), lastSyncAt: iso(-0.01) as string | null, lastAddress: "192.168.1.41:51022" as string | null, trusted: true },
];
if (mockParams.has("untrusted"))
  pairedDevices.push({ id: crypto.randomUUID(), name: "Galaxy S24", fingerprint: "quilt rover snack ember", pairedAt: iso(-1), lastSyncAt: null, lastAddress: null, trusted: false });

function mockSyncStatus() {
  return {
    enabled: syncEnabled,
    port: syncPort,
    defaultPort: 48217,
    listening: syncEnabled,
    error: null,
    address: syncEnabled ? `192.168.1.23:${syncPort}` : null,
    fingerprint: desktopWords.join(" "),
  };
}

/** A QR-looking pattern; the mock has no QR encoder. */
function mockQrSvg() {
  const n = 29;
  let path = "";
  for (let y = 0; y < n; y++)
    for (let x = 0; x < n; x++) {
      const finder = (x < 7 || x >= n - 7) && y < 7 || x < 7 && y >= n - 7;
      const ring = finder && (x % (n - 7) === 0 || x % (n - 7) === 6 || y % (n - 7) === 0 || y % (n - 7) === 6 || (x % (n - 7) >= 2 && x % (n - 7) <= 4 && y % (n - 7) >= 2 && y % (n - 7) <= 4));
      if (finder ? ring : (x * 7 + y * 13 + x * y) % 3 === 0) path += `M${x + 4} ${y + 4}h1v1h-1z`;
    }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n + 8} ${n + 8}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="${path}"/></svg>`;
}

function mockDevicePair(name = "Pixel 9") {
  syncEnabled = true;
  pendingDevicePair = {
    requestId: nextDevicePair++,
    name,
    fingerprint: ["tulip", "brook", "ample", "visor"],
    desktopFingerprint: desktopWords,
    address: "192.168.1.41",
  };
  emit("device-pair-code-used", null);
  emit("device-pair-request", pendingDevicePair);
}
const mockGlobal = (globalThis as unknown as Record<string, Record<string, unknown>>).__hideosMock;
mockGlobal.devicePair = mockDevicePair;
mockGlobal.phoneSynced = () =>
  emit("vault-synced", {
    device: "Pixel 9",
    changed: true,
    received: 1,
    deleted: 2,
    removed: 2,
    replaced: 1,
    notice: "Sync with Pixel 9 removed 2 entries and changed 1. Removed entries are in the Trash.",
  });
if (mockParams.has("devicepair")) setTimeout(() => mockDevicePair(), 700);

async function mockSync(cmd: string, args: Record<string, unknown>, needUnlocked: () => void): Promise<unknown> {
  switch (cmd) {
    case "sync_status":
      return mockSyncStatus();
    case "sync_set_enabled":
      syncEnabled = Boolean(args.enabled);
      if (!syncEnabled && pendingDevicePair) {
        emit("device-pair-done", pendingDevicePair.requestId);
        pendingDevicePair = null;
      }
      return mockSyncStatus();
    case "sync_set_port": {
      const port = Number(args.port);
      if (!Number.isInteger(port) || port < 1024 || port > 65535) return fail("invalid", "Pick a port from 1024 to 65535.");
      syncPort = port;
      return mockSyncStatus();
    }
    case "sync_pair_start":
      needUnlocked();
      syncEnabled = true;
      await sleep(250);
      return {
        svg: mockQrSvg(),
        expiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
        secondsLeft: 300,
        address: `192.168.1.23:${syncPort}`,
        desktopName: "OMAR-PC",
        fingerprint: desktopWords.join(" "),
      };
    case "sync_pair_cancel":
      return;
    case "sync_pair_pending":
      return pendingDevicePair;
    case "sync_pair_decision": {
      if (!pendingDevicePair || pendingDevicePair.requestId !== args.requestId) return;
      if (args.approve)
        pairedDevices.push({
          id: crypto.randomUUID(),
          name: pendingDevicePair.name,
          fingerprint: pendingDevicePair.fingerprint.join(" "),
          pairedAt: new Date().toISOString(),
          lastSyncAt: new Date().toISOString(),
          lastAddress: `${pendingDevicePair.address}:50311`,
          trusted: true,
        });
      emit("device-pair-done", pendingDevicePair.requestId);
      pendingDevicePair = null;
      return;
    }
    case "sync_devices":
      return pairedDevices.map((d) => ({ ...d }));
    case "sync_device_rename": {
      const d = pairedDevices.find((x) => x.id === args.id);
      if (!d) return fail("invalid", "That phone is no longer paired.");
      if (!d.trusted) return fail("invalid", "This phone isn't trusted. Remove it and pair it again.");
      d.name = String(args.name).trim();
      return;
    }
    case "sync_device_revoke": {
      const i = pairedDevices.findIndex((x) => x.id === args.id);
      if (i >= 0) pairedDevices.splice(i, 1);
      return;
    }
  }
}
// --- end Sync with phones ---

// --- Android ---
// `?android` pretends to be the phone build. Fingerprint: `?nofp` (no
// fingerprint enrolled), `?fpinvalid` (a fingerprint was added since it was set
// up). Sync with the PC: `?paired` starts paired with OMAR-PC, `?syncremoved`
// paired but removed on the PC, `?syncerror` with a failed last sync,
// `?syncuntrusted` with a pairing record changed outside HideOS,
// `?pairdeny` makes the PC answer Deny. `?novault` (above) has no vault yet, so
// pairing asks for a master password. `__hideosMock.phoneSync()` fires an
// automatic sync.
const mobile = mockParams.has("android");
const fpAvailable = !mockParams.has("nofp");
let fpInvalidated = mockParams.has("fpinvalid");
let fpEnrolled = mobile && fpAvailable && !fpInvalidated && !pinEnrolled;
let fpSince = Date.now();
const PC_WORDS = ["acorn", "bison", "cider", "delta"];
const PHONE_WORDS = ["ember", "fjord", "glade", "harbor"];
const phone = {
  paired:
    mockParams.has("paired") ||
    mockParams.has("syncremoved") ||
    mockParams.has("syncerror") ||
    mockParams.has("syncuntrusted"),
  address: "192.168.1.23:48217" as string | null,
  lastSyncAt: iso(-2 / 1440) as string | null,
  lastError: mockParams.has("syncerror")
    ? "Couldn't reach OMAR-PC. Make sure it's on the same Wi-Fi and HideOS is running."
    : (null as string | null),
  removed: mockParams.has("syncremoved"),
  untrusted: mockParams.has("syncuntrusted"),
  syncing: false,
};
/** A vault received from the PC, waiting for `phone_pair_finish`. */
let received: number | null = null;

function phoneStatus() {
  return {
    paired: phone.paired,
    desktopName: phone.paired ? "OMAR-PC" : null,
    desktopFingerprint: phone.paired ? PC_WORDS.join(" ") : null,
    phoneName: "Pixel 9",
    phoneFingerprint: PHONE_WORDS.join(" "),
    address: phone.paired ? phone.address : null,
    lastSyncAt: phone.paired ? phone.lastSyncAt : null,
    lastError: phone.paired ? phone.lastError : null,
    removed: phone.paired && phone.removed,
    untrusted: phone.paired && phone.untrusted,
    syncing: phone.syncing,
  };
}

async function phoneSync() {
  phone.syncing = true;
  emit("phone-sync-status", phoneStatus());
  await sleep(1400);
  phone.syncing = false;
  if (!phone.removed) {
    phone.lastSyncAt = new Date().toISOString();
    phone.lastError = null;
  }
  emit("phone-sync-status", phoneStatus());
  if (!phone.removed)
    emit("vault-synced", { device: "OMAR-PC", changed: false, received: 0, deleted: 0, removed: 0, replaced: 0, notice: null });
}
mockGlobal.phoneSync = phoneSync;

/** What the camera "sees" in the dev server. */
export async function mockScan(purpose: "pair" | "totp"): Promise<string | null> {
  await sleep(1500);
  return purpose === "pair"
    ? "hideos-pair:1?h=192.168.1.23&p=48217&k=bW9jay1kZXNrdG9wLWtleQ&s=bW9jay1zZWNyZXQ&n=OMAR-PC"
    : "otpauth://totp/Dropbox:omar%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Dropbox";
}

function parsePair(uri: string) {
  const m = /^hideos-pair:1\?(.*)$/.exec(uri.trim());
  if (!m) return null;
  const q = new URLSearchParams(m[1]);
  const h = q.get("h");
  const p = q.get("p");
  const n = q.get("n");
  if (!h || !p || !q.get("k") || !q.get("s") || !n) return null;
  return { desktopName: n, address: `${h}:${p}` };
}

let autofillOn = false;

async function mockAndroid(cmd: string, args: Record<string, unknown>, needUnlocked: () => void): Promise<unknown> {
  const notPairCode =
    "That isn't a HideOS pairing code. On your PC, open Settings › Devices › Pair a phone and scan the code it shows.";
  switch (cmd) {
    case "platform_info":
      return mobile ? { os: "android", mobile: true } : { os: "windows", mobile: false };
    case "autofill_status":
      return { supported: true, enabled: autofillOn };
    case "autofill_enable":
      autofillOn = true;
      return null;
    case "autofill_disable":
      autofillOn = false;
      return null;
    case "fingerprint_status":
      return {
        available: fpAvailable,
        enrolled: fpEnrolled,
        expiresAt: fpEnrolled ? new Date(fpSince + 14 * day).toISOString() : null,
        expired: false,
        invalidated: fpInvalidated,
        reason: fpAvailable ? null : "noneEnrolled",
      };
    case "fingerprint_enable":
      needUnlocked();
      if (!fpAvailable) return fail("invalid", "Add a fingerprint in Android Settings › Security first.");
      await sleep(700);
      fpEnrolled = true;
      fpInvalidated = false;
      fpSince = Date.now();
      pinEnrolled = false; // only one quick-unlock method at a time
      return;
    case "fingerprint_disable":
      fpEnrolled = false;
      return;
    case "fingerprint_unlock":
      await sleep(700);
      if (!fpEnrolled) return fail("invalid", "Fingerprint unlock isn't set up.");
      unlocked = true;
      return;
    case "parse_totp_qr": {
      const content = String(args.content ?? "").trim();
      const m = /^otpauth:\/\/totp\/([^?]*)\?(.*)$/i.exec(content);
      if (!m) return fail("invalid", "That QR code isn't a 2FA setup code.");
      const label = decodeURIComponent(m[1]);
      const q = new URLSearchParams(m[2]);
      if (!q.get("secret")) return fail("invalid", "That QR code has no 2FA secret in it.");
      const [issuerPart, account] = label.includes(":") ? label.split(":", 2) : ["", label];
      return { uri: content, issuer: q.get("issuer") ?? issuerPart, account: account.trim() };
    }
    case "phone_sync_status":
      return phoneStatus();
    case "phone_pair_preview": {
      await sleep(200);
      const p = parsePair(String(args.uri ?? ""));
      if (!p) return fail("invalid", notPairCode);
      return { ...p, desktopFingerprint: PC_WORDS, phoneFingerprint: PHONE_WORDS, phoneName: "Pixel 9" };
    }
    case "phone_pair": {
      const p = parsePair(String(args.uri ?? ""));
      if (!p) return fail("invalid", notPairCode);
      await sleep(2200);
      if (mockParams.has("pairdeny"))
        return fail("failed", `${p.desktopName} didn't allow this phone. Pair again and choose Pair on the PC.`);
      if (!exists) {
        received = entries.length;
        return { desktopName: p.desktopName, received, needsPassword: true, syncError: null };
      }
      needUnlocked();
      Object.assign(phone, { paired: true, address: p.address, lastSyncAt: new Date().toISOString(), lastError: null, removed: false, untrusted: false });
      emit("phone-sync-status", phoneStatus());
      return { desktopName: p.desktopName, received: entries.length, needsPassword: false, syncError: null };
    }
    case "phone_pair_finish":
      if (received === null) return fail("invalid", "Nothing to set up. Pair with your PC again.");
      if (String(args.password).length < 8) return fail("invalid", "Use at least 8 characters.");
      await sleep(500);
      exists = true;
      unlocked = true;
      master = String(args.password);
      mockPinPasswordVerified();
      received = null;
      Object.assign(phone, { paired: true, lastSyncAt: new Date().toISOString(), lastError: null, removed: false, untrusted: false });
      emit("phone-sync-status", phoneStatus());
      return;
    case "phone_pair_abandon":
      received = null;
      return;
    case "phone_sync_now":
      if (!phone.paired) return fail("invalid", "This phone isn't paired with a PC.");
      if (phone.untrusted)
        return fail("invalid", "The pairing with your PC was changed outside HideOS, so it isn't used. Remove the pairing and pair again.");
      await phoneSync();
      if (phone.removed) return fail("failed", "This phone was removed from HideOS on your PC. Pair again.");
      return phoneStatus();
    case "phone_unpair":
      phone.paired = false;
      phone.removed = false;
      phone.untrusted = false;
      emit("phone-sync-status", phoneStatus());
      return;
    case "phone_set_address": {
      const a = String(args.address ?? "").trim();
      if (a && !/^[0-9a-z.-]+:\d{2,5}$/i.test(a)) return fail("invalid", "Enter the address as 192.168.1.23:48217.");
      phone.address = a || null;
      return phoneStatus();
    }
  }
}
// --- end Android ---

// --- Trash ---
// Starts with one entry deleted here and one removed by a phone's sync.
// `?emptytrash` starts with nothing in it.
interface MockTrashed {
  entry: MockEntry;
  trashedAt: string;
  reason: "deleted" | "removed_by_sync";
}
const trash: MockTrashed[] = mockParams.has("emptytrash")
  ? []
  : [
      { entry: make({ title: "Netflix", kind: "password", secret: "n3tfl1x-mock", username: "omar@example.com", urls: ["https://netflix.com"] }), trashedAt: iso(-0.1), reason: "removed_by_sync" },
      { entry: make({ title: "Old Stripe key", kind: "api_key", secret: "sk_test_mock", provider: "stripe", envVar: "STRIPE_SECRET_KEY" }), trashedAt: iso(-6), reason: "deleted" },
    ];

function mockTrashPut(entry: MockEntry, reason: MockTrashed["reason"]) {
  const i = trash.findIndex((t) => t.entry.id === entry.id);
  if (i >= 0) trash.splice(i, 1);
  trash.unshift({ entry, trashedAt: new Date().toISOString(), reason });
}

function mockFreeTitle(base: string, user: string) {
  const taken = (t: string) => entries.some((e) => e.title.toLowerCase() === t.toLowerCase());
  if (!taken(base)) return base;
  if (user && !taken(`${base} (${user})`)) return `${base} (${user})`;
  let n = 2;
  while (taken(`${base} ${n}`)) n++;
  return `${base} ${n}`;
}

function mockRevive(t: MockTrashed) {
  trash.splice(trash.indexOf(t), 1);
  t.entry.title = mockFreeTitle(t.entry.title, t.entry.username ?? "");
  t.entry.updated = new Date().toISOString();
  entries.push(t.entry);
  return t.entry.title;
}

const backups = [
  { fileName: "rev00000000000000000142.hide", kind: "rolling", savedAt: iso(-0.02), revision: 142, entries: 16 },
  { fileName: `before-sync-${iso(0).slice(0, 10)}.hide`, kind: "before_sync", savedAt: iso(-0.1), revision: 141, entries: 17 },
  { fileName: "rev00000000000000000141.hide", kind: "rolling", savedAt: iso(-0.1), revision: 141, entries: 17 },
  { fileName: "rev00000000000000000140.hide", kind: "rolling", savedAt: iso(-1.3), revision: 140, entries: 17 },
  { fileName: `before-sync-${iso(-4).slice(0, 10)}.hide`, kind: "before_sync", savedAt: iso(-4), revision: 131, entries: 15 },
  { fileName: `before-sync-${iso(-40).slice(0, 10)}.hide`, kind: "before_sync", savedAt: iso(-40), revision: 77, entries: null },
];

async function mockTrash(cmd: string, args: Record<string, unknown>, needUnlocked: () => void): Promise<unknown> {
  needUnlocked();
  const inTrash = () => {
    const t = trash.find((t) => t.entry.id === args.id);
    if (!t) throw { kind: "invalid", message: "That entry isn't in the Trash any more." };
    return t;
  };
  switch (cmd) {
    case "trash_list":
      return trash.map((t) => {
        const { id, title, kind, subtitle } = summary(t.entry);
        return { id, title, kind, subtitle, trashedAt: t.trashedAt, reason: t.reason };
      });
    case "trash_restore":
      return mockRevive(inTrash());
    case "trash_delete":
      trash.splice(trash.indexOf(inTrash()), 1);
      return;
    case "trash_empty": {
      const n = trash.length;
      trash.length = 0;
      return n;
    }
    case "backups_list":
      await sleep(250);
      return backups;
    case "backups_restore": {
      await sleep(600);
      if (args.password !== master) return fail("wrongPassword");
      const b = backups.find((b) => b.fileName === args.fileName);
      if (!b) return fail("invalid", `"${args.fileName}" isn't one of the backups.`);
      if (b.entries === null) return fail("invalid", "That copy needs the master password it was saved with.");
      const restored = trash.filter((t) => t.reason === "removed_by_sync");
      restored.forEach(mockRevive);
      return { restored: restored.length, replaced: args.replace ? 2 : 0, trashed: 0 };
    }
  }
}
// --- end Trash ---
// --- Auto-type ---
// Quick search offers to type into "Untitled - Notepad". `?notarget` acts as
// if HideOS itself had the focus (no offer); `?typefail` makes the window one
// that runs as administrator.
let autoTypeOn = true;

async function mockAutoType(cmd: string, args: Record<string, unknown>, needUnlocked: () => void): Promise<unknown> {
  switch (cmd) {
    case "autotype_status":
      return { supported: !mobile, enabled: autoTypeOn };
    case "autotype_set_enabled":
      autoTypeOn = Boolean(args.enabled);
      return autoTypeOn;
    case "autotype_target":
      if (mobile || !autoTypeOn || !unlocked || mockParams.has("notarget")) return null;
      return { handle: 132_456, title: "Untitled - Notepad" };
    case "autotype_type": {
      needUnlocked();
      if (!autoTypeOn) return fail("invalid", "Auto-type is turned off in Settings.");
      const e = find(args.id);
      if (e.kind !== "password") return fail("invalid", "Only logins can be typed into a window.");
      const seq = e.fields.find((f) => f.name.toLowerCase() === "autotype")?.value ?? "";
      const unknown = /\{(?!(?:USERNAME|PASSWORD|TOTP|TAB|ENTER|DELAY \d+|\{|\})\})([^}]*)\}/i.exec(seq);
      if (unknown) return fail("invalid", `Unknown placeholder {${unknown[1]}} in the autotype field.`);
      if (mockParams.has("typefail"))
        return fail("invalid", "Untitled - Notepad runs as administrator, and Windows doesn't let HideOS type into it. Copy the password instead.");
      await sleep(150);
      e.lastUsed = new Date().toISOString();
      return;
    }
  }
}
// --- end Auto-type ---
// --- SSH agent ---
// Off at first. `?sshon` starts it on; `?sshtaken` acts as if Windows' own
// agent had the OpenSSH pipe. Approval dialog: `?sshrequest` or
// `__hideosMock.sshRequest()`.
let sshAgentOn = mockParams.has("sshon");

function mockSshAgent(cmd: string, args: Record<string, unknown>): unknown {
  if (cmd === "ssh_agent_set_enabled") sshAgentOn = Boolean(args.enabled);
  const pipe = "\\\\.\\pipe\\hideos-ssh-agent";
  const opensshPipe = "\\\\.\\pipe\\openssh-ssh-agent";
  const taken = mockParams.has("sshtaken");
  return {
    supported: !mobile,
    enabled: sshAgentOn,
    pipes: sshAgentOn ? (taken ? [pipe] : [pipe, opensshPipe]) : [],
    pipe,
    opensshPipe,
    opensshTaken: sshAgentOn && taken,
    error: null,
    keys: unlocked ? entries.filter((e) => e.kind === "ssh_key").length : null,
  };
}
// --- end SSH agent ---
// --- Activity log ---
// A few days of what a busy vault sees. `?noactivity` starts with an empty log.
const minute = 60_000;
const ago = (minutes: number) => new Date(Date.now() - minutes * minute).toISOString();
const HIDE_EXE = "C:\\Users\\you\\.cargo\\bin\\hide.exe";
let activityLog: ActivityEvent[] = mockParams.has("noactivity")
  ? []
  : (
      [
        { at: ago(1), kind: "browser_card_filled", who: "Chrome", what: "Visa", site: "shop.example.com" },
        { at: ago(2), kind: "browser_code_copied", who: "Chrome", what: "GitHub login", site: "github.com" },
        { at: ago(2), kind: "browser_filled", who: "Chrome", what: "GitHub login", site: "github.com" },
        { at: ago(5), kind: "ssh_signed", who: "C:\\Windows\\System32\\OpenSSH\\ssh.exe", what: "Laptop key", approval: "session" },
        { at: ago(9), kind: "cli_read", who: HIDE_EXE, what: "OpenAI", count: 1, approval: "session" },
        { at: ago(9.5), kind: "cli_read", who: HIDE_EXE, what: "profile \u201cdev\u201d", count: 4, approval: "once" },
        { at: ago(31), kind: "synced", who: "Pixel 9", sync: { received: 2, sent: 1, removed: 0 } },
        { at: ago(48), kind: "browser_saved", who: "Edge", what: "Bank", site: "bank.example.com" },
        { at: ago(50), kind: "cli_denied", who: HIDE_EXE, what: "AWS root 2FA", count: 1 },
        { at: ago(52), kind: "browser_denied", who: "Chrome", what: "Work email", site: "mail.example.com" },
        { at: ago(53), kind: "unlocked", method: "usb_key" },
        { at: ago(53.5), kind: "usb_key_removed" },
        { at: ago(54), kind: "unlocked", method: "usb_key" },
        { at: ago(54.5), kind: "usb_key_on" },
        { at: ago(55), kind: "unlocked", method: "pin" },
        { at: ago(57), kind: "wrong_pin", repeats: 3 },
        { at: ago(140), kind: "auto_locked" },
        { at: ago(150), kind: "cli_timed_out", who: "C:\\Program Files\\nodejs\\node.exe", what: "Claude API", count: 1 },
        { at: ago(190), kind: "unlocked", method: "hello" },
        { at: ago(60 * 22), kind: "export_backup", count: 15 },
        { at: ago(60 * 23), kind: "autofill_filled", who: "Instagram", what: "Personal email" },
        { at: ago(60 * 23.2), kind: "autofill_offered", site: "github.com", count: 2 },
        { at: ago(60 * 24), kind: "browser_locked", repeats: 2 },
        { at: ago(60 * 25), kind: "wrong_password" },
        { at: ago(60 * 26), kind: "unlocked", method: "password" },
        { at: ago(60 * 50), kind: "export_plain", what: "Google Password Manager CSV", count: 9 },
        { at: ago(60 * 51), kind: "device_paired", who: "Pixel 9", count: 15 },
        { at: ago(60 * 52), kind: "browser_paired", who: "Edge" },
        { at: ago(60 * 53), kind: "pin_on" },
        { at: ago(60 * 75), kind: "password_changed" },
        { at: ago(60 * 76), kind: "browser_removed", who: "Firefox" },
        { at: ago(60 * 77), kind: "unlocked", method: "password" },
      ] as (Omit<ActivityEvent, "repeats"> & { repeats?: number })[]
    ).map((e) => ({ repeats: 1, ...e }));

async function mockActivity(cmd: string, args: Record<string, unknown>, needUnlocked: () => void): Promise<unknown> {
  needUnlocked();
  switch (cmd) {
    case "activity_list": {
      const { kinds = [], text } = (args.filter ?? {}) as ActivityFilter;
      const needle = (text ?? "").trim().toLowerCase();
      return activityLog.filter(
        (e) =>
          (!kinds.length || kinds.includes(e.kind)) &&
          (!needle || [e.who, e.what, e.site].some((s) => s?.toLowerCase().includes(needle))),
      );
    }
    case "activity_clear":
      await sleep(400);
      if (args.password !== master) return fail("wrongPassword", "wrong master password");
      activityLog = [{ at: new Date().toISOString(), kind: "log_cleared", repeats: 1 }];
      return;
  }
}
// --- end Activity log ---

// --- Cloud folder ---
// `?cloud=<state>` starts set up in that state: ok, waiting, folder_missing,
// file_missing, wrong_passphrase, different_vault, unreadable, refused, busy,
// error. `?cloudpick=join` makes the folder picker find an existing sync file
// (the join dialog); otherwise it's an empty folder (set up). Joining with the
// passphrase "wrong" fails. `__hideosMock.cloudState("folder_missing")`
// switches state live.
const CLOUD_MESSAGES: Record<string, string> = {
  folder_missing: "Can't find the folder. Plug in the drive or start your cloud app; HideOS keeps trying.",
  file_missing:
    "The sync file isn't in the folder. Your cloud app may still be bringing it back, or it was deleted. Make it again from this PC to carry on.",
  wrong_passphrase: "The passphrase no longer opens the sync file. If it was changed on another PC, enter the new one.",
  different_vault:
    "The sync file in this folder belongs to a different vault, so nothing was synced. Stop using this folder, or pick another one.",
  unreadable: "Couldn't read the sync file. Your cloud app may still be downloading it; HideOS tries again shortly.",
  refused: "The sync file was refused (invalid data: revision number). Nothing was changed.",
  busy: "Another PC kept writing the sync file. HideOS tries again shortly.",
  error: "Couldn't write to the folder (Access is denied. (os error 5)). HideOS tries again shortly.",
};
const cloudStart = mockParams.get("cloud");
const cloud = {
  folder: cloudStart ? "C:\\Users\\you\\OneDrive\\HideOS" : (null as string | null),
  passphrase: "lantern-quartz-meadow-orbit-saffron-kayak-ripple",
  state: cloudStart ?? "off",
  lastSyncedAt: cloudStart && cloudStart !== "waiting" ? iso(-3 / 1440) : (null as string | null),
  lastChange: cloudStart && cloudStart !== "waiting" ? "Got 2 changes, sent this PC's changes." : (null as string | null),
  lastChangeAt: cloudStart && cloudStart !== "waiting" ? iso(-40 / 1440) : (null as string | null),
  syncing: false,
};

function cloudStatus() {
  const on = cloud.folder !== null;
  return {
    configured: on,
    folder: cloud.folder,
    fileName: "HideOS sync.hide",
    state: on ? cloud.state : "off",
    message: on ? (CLOUD_MESSAGES[cloud.state] ?? null) : null,
    lastSyncedAt: on ? cloud.lastSyncedAt : null,
    lastChange: on ? cloud.lastChange : null,
    lastChangeAt: on ? cloud.lastChangeAt : null,
    syncing: cloud.syncing,
    minPassphraseChars: 12,
  };
}

function cloudSynced(change: string | null) {
  cloud.state = "ok";
  cloud.lastSyncedAt = new Date().toISOString();
  if (change) {
    cloud.lastChange = change;
    cloud.lastChangeAt = cloud.lastSyncedAt;
  }
}

mockGlobal.cloudState = (state: string) => {
  cloud.folder ??= "C:\\Users\\you\\OneDrive\\HideOS";
  cloud.state = state;
  emit("cloud-sync-status", cloudStatus());
};

async function mockCloud(cmd: string, args: Record<string, unknown>, needUnlocked: () => void): Promise<unknown> {
  needUnlocked();
  switch (cmd) {
    case "cloud_status":
      return cloudStatus();
    case "cloud_pick_folder":
      await sleep(300);
      return mockParams.get("cloudpick") === "join"
        ? { path: "C:\\Users\\you\\OneDrive\\HideOS", hasFile: true }
        : { path: "C:\\Users\\you\\Dropbox\\HideOS", hasFile: false };
    case "cloud_generate_passphrase":
      return Array.from({ length: 7 }, () => WORDS[randomInt(WORDS.length)]).join("-");
    case "cloud_setup": {
      const pass = String(args.passphrase).trim();
      if (pass.length < 12) return fail("invalid", "Use at least 12 characters for the passphrase.");
      await sleep(900);
      cloud.folder = String(args.folder);
      cloud.passphrase = pass;
      cloudSynced("Sent this PC's changes.");
      return cloudStatus();
    }
    case "cloud_join":
      await sleep(900);
      if (String(args.passphrase).trim() === "wrong")
        return fail("invalid", "That passphrase doesn't open the sync file in this folder.");
      cloud.folder = String(args.folder);
      cloud.passphrase = String(args.passphrase).trim();
      cloudSynced("Joined the vault in the cloud folder, got 12 changes, sent this PC's changes.");
      emit("vault-synced", { device: "Cloud folder", changed: true, received: 12, deleted: 0, removed: 0, replaced: 0, notice: null });
      return cloudStatus();
    case "cloud_set_passphrase":
      await sleep(700);
      if (String(args.passphrase).trim() === "wrong")
        return fail("invalid", "That passphrase doesn't open the sync file in this folder.");
      cloud.passphrase = String(args.passphrase).trim();
      cloudSynced(null);
      return cloudStatus();
    case "cloud_recreate":
      await sleep(700);
      cloudSynced("Sent this PC's changes.");
      return cloudStatus();
    case "cloud_sync_now":
      cloud.syncing = true;
      emit("cloud-sync-status", cloudStatus());
      await sleep(900);
      cloud.syncing = false;
      if (!["folder_missing", "file_missing", "wrong_passphrase", "different_vault", "refused"].includes(cloud.state))
        cloudSynced(null);
      emit("cloud-sync-status", cloudStatus());
      return cloudStatus();
    case "cloud_show_passphrase":
      await sleep(400);
      if (args.password !== master) return fail("wrongPassword");
      return cloud.passphrase;
    case "cloud_stop":
      cloud.folder = null;
      cloud.state = "off";
      cloud.lastSyncedAt = cloud.lastChange = cloud.lastChangeAt = null;
      return cloudStatus();
  }
}
// --- end Cloud folder ---
