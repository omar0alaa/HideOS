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

interface MockEntry extends Omit<EntryDetail, "fields"> {
  secret: string;
  notes: string;
  fields: { name: string; secret: boolean; value: string }[];
}

const day = 86_400_000;
const iso = (offsetDays: number) => new Date(Date.now() + offsetDays * day).toISOString();

let exists = true;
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
  make({ title: "Recovery codes", kind: "note", secret: "1111-2222\n3333-4444\n5555-6666" }),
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
};

function siteOf(e: MockEntry): string | null {
  if (e.kind !== "password") return null;
  for (const u of e.urls ?? []) {
    const host = u.replace(/^[a-z]+:\/\//i, "").split(/[/?#]/)[0].split("@").pop()!.split(":")[0].toLowerCase();
    if (host) return host.replace(/^www\./, "");
  }
  return null;
}

function summary(e: MockEntry) {
  const subtitle =
    e.kind === "password" ? (e.username ?? "")
    : e.kind === "api_key" || e.kind === "token" ? [e.provider, e.envVar].filter(Boolean).join(" · ")
    : e.kind === "totp" ? `${e.issuer} · ${e.account}`
    : "";
  return { id: e.id, title: e.title, kind: e.kind, subtitle, envVar: e.envVar, provider: e.provider, fieldNames: e.fields.map((f) => f.name), hasTotp: e.hasTotp || e.kind === "totp", site: siteOf(e), tags: e.tags, favorite: e.favorite, expiresAt: e.expiresAt, updated: e.updated };
}

function detail(e: MockEntry): EntryDetail {
  const { secret: _s, notes: _n, ...rest } = e;
  return {
    ...rest,
    hasNotes: e.notes.length > 0,
    fields: e.fields.map((f) => ({ name: f.name, secret: f.secret, value: f.secret ? null : f.value })),
  };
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

export async function mockInvoke(cmd: string, args: Record<string, unknown> = {}): Promise<unknown> {
  const needUnlocked = () => {
    if (!unlocked) throw { kind: "locked" };
  };
  switch (cmd) {
    case "status":
      return { path: "C:\\Users\\you\\AppData\\Roaming\\HideOS\\vault.hide", exists, unlocked, autoLockSecs, clipboardClearSecs };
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
        oldPasswords: [{ entry: ref("Personal email"), ageDays: 412 }],
        keysToRotate: [{ entry: ref("OpenAI"), ageDays: 131 }],
        expired: [{ entry: ref("Old staging token"), expiresAt: iso(-10), daysLeft: -10 }],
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
      if (input.id) {
        const e = find(input.id);
        Object.assign(e, fields);
        if (input.secret) { e.secret = input.secret; e.historyCount++; }
        if (input.notes !== null) e.notes = input.notes;
        const err = applyFields(e, input.fields ?? []);
        if (err) return fail("invalid", err);
        return e.id;
      }
      if (!input.secret) return fail("invalid", "The secret can't be empty.");
      const e = make({ ...fields, kind: input.kind, secret: input.secret, notes: input.notes ?? "", created: new Date().toISOString() });
      const err = applyFields(e, input.fields ?? []);
      if (err) return fail("invalid", err);
      entries.push(e);
      return e.id;
    }
    case "delete_entry":
      needUnlocked();
      entries.splice(entries.indexOf(find(args.id)), 1);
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
    default:
      throw new Error(`mock: unknown command ${cmd}`);
  }
}

// --- PIN unlock and close-to-tray ---
// The mock PIN is 246810. `?pin` starts with the PIN as the quick-unlock
// method, `?pindue` with the 3 days already passed, `?nohello` without Hello.
const mockParams = new URLSearchParams(globalThis.location?.search ?? "");
const helloAvailable = !mockParams.has("nohello");
let pinEnrolled = mockParams.has("pin") || mockParams.has("pindue");
if (pinEnrolled || !helloAvailable) helloEnrolled = false;
let pinCode = "246810";
let pinFailures = 0;
let pinPasswordAt = mockParams.has("pindue") ? Date.now() - 4 * day : Date.now();
let closeToTray = true;
const PIN_MAX = 5;

function mockPinPasswordVerified() {
  pinPasswordAt = Date.now();
  pinFailures = 0;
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
