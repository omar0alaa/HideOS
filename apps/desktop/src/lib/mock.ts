// Dev-only stand-in for the Rust backend so the UI can be previewed in a plain
// browser (`pnpm dev`). Never bundled into release builds.
import type { EntryDetail, EntryInput, Kind, PassphraseOptions, PasswordOptions } from "./api";

interface MockEntry extends EntryDetail {
  secret: string;
  notes: string;
}

const day = 86_400_000;
const iso = (offsetDays: number) => new Date(Date.now() + offsetDays * day).toISOString();

let exists = true;
let unlocked = false;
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
    ...partial,
  };
}

const entries: MockEntry[] = [
  make({ title: "Claude API", kind: "api_key", secret: "sk-ant-api03-mock-key", provider: "anthropic", envVar: "ANTHROPIC_API_KEY", tags: ["dev", "ai"], favorite: true, lastUsed: iso(-1) }),
  make({ title: "GitHub PAT", kind: "token", secret: "ghp_mockmockmockmock", provider: "github", envVar: "GITHUB_TOKEN", scopes: ["repo", "workflow"], tags: ["dev"], expiresAt: iso(6), historyCount: 2 }),
  make({ title: "OpenAI", kind: "api_key", secret: "sk-proj-mock", provider: "openai", envVar: "OPENAI_API_KEY", tags: ["ai"] }),
  make({ title: "Personal email", kind: "password", secret: "correct-horse-battery", username: "omar@example.com", urls: ["https://mail.example.com"], favorite: true, hasNotes: true, notes: "Recovery phone ends in 42" }),
  make({ title: "Bank", kind: "password", secret: "Xk#9vQ!2mLp@7", username: "omar", urls: ["https://bank.example.com"], tags: ["finance"] }),
  make({ title: "Old staging token", kind: "token", secret: "stg_expired", provider: "vercel", expiresAt: iso(-10) }),
  make({ title: "AWS root 2FA", kind: "totp", secret: "JBSWY3DPEHPK3PXP", issuer: "AWS", account: "root", digits: 6, period: 30 }),
  make({ title: "Recovery codes", kind: "note", secret: "1111-2222\n3333-4444\n5555-6666" }),
];

function summary(e: MockEntry) {
  const subtitle =
    e.kind === "password" ? (e.username ?? "")
    : e.kind === "api_key" || e.kind === "token" ? [e.provider, e.envVar].filter(Boolean).join(" · ")
    : e.kind === "totp" ? `${e.issuer} · ${e.account}`
    : "";
  return { id: e.id, title: e.title, kind: e.kind, subtitle, tags: e.tags, favorite: e.favorite, expiresAt: e.expiresAt, updated: e.updated };
}

function detail(e: MockEntry): EntryDetail {
  const { secret: _s, notes: _n, ...rest } = e;
  return { ...rest, hasNotes: e.notes.length > 0 };
}

const fail = (kind: string, message?: string) => Promise.reject({ kind, message });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function find(id: unknown) {
  const e = entries.find((x) => x.id === id);
  if (!e) throw { kind: "invalid", message: "That entry no longer exists." };
  return e;
}

function field(e: MockEntry, f: unknown): string {
  const v = f === "primary" ? e.secret : f === "notes" ? e.notes : f === "username" ? (e.username ?? "") : f === "url" ? (e.urls[0] ?? "") : e.secret;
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
      return { path: "C:\\Users\\you\\AppData\\Roaming\\HideOS\\vault.hide", exists, unlocked, autoLockSecs: 300 };
    case "create_vault":
      await sleep(400);
      if (String(args.password).length < 8) return fail("invalid", "Use at least 8 characters.");
      exists = true;
      unlocked = true;
      master = String(args.password);
      return;
    case "unlock":
      await sleep(400);
      if (args.password !== master) return fail("wrongPassword", "wrong master password");
      unlocked = true;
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
        return e.id;
      }
      if (!input.secret) return fail("invalid", "The secret can't be empty.");
      const e = make({ ...fields, kind: input.kind, secret: input.secret, notes: input.notes ?? "", created: new Date().toISOString() });
      entries.push(e);
      return e.id;
    }
    case "delete_entry":
      needUnlocked();
      entries.splice(entries.indexOf(find(args.id)), 1);
      return;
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
    default:
      throw new Error(`mock: unknown command ${cmd}`);
  }
}
