#!/usr/bin/env node
// A stand-in for hideos-native-host.exe + the HideOS app, for developing the
// extension without them. It speaks native messaging on stdin/stdout (4-byte
// little-endian length + UTF-8 JSON) and implements every op in
// docs/browser-extension.md against in-memory sample logins.
//
//   - Pairing is approved automatically after HIDEOS_MOCK_PAIR_DELAY_MS
//     (default 1500), or denied with HIDEOS_MOCK_DENY=1.
//   - Issued tokens are kept (as SHA-256 hashes) in a small state file so
//     pairing survives browser restarts. The same file has switches you can
//     edit while the browser runs: {"locked", "disabled", "appDown"}.
//     Default: %TEMP%\hideos-mock-host.json, or HIDEOS_MOCK_STATE.
//   - Logins live in memory only. Saved passwords are never written to disk
//     and never logged; stderr only shows op names and ids.
//
// See README.md ("Testing with the mock host") for registering it.

import { createHash, randomBytes, randomInt } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const STATE_FILE = process.env.HIDEOS_MOCK_STATE || join(tmpdir(), "hideos-mock-host.json");
const PAIR_DELAY = Number(process.env.HIDEOS_MOCK_PAIR_DELAY_MS ?? 1500);
const MAX_MESSAGE = 4 * 1024 * 1024;

const log = (...a) => process.stderr.write(`[mock-host] ${a.join(" ")}\n`);

// ------------------------------------------------------------------ state

function readState() {
  let s = {};
  try {
    if (existsSync(STATE_FILE)) s = JSON.parse(readFileSync(STATE_FILE, "utf8"));
  } catch {
    s = {};
  }
  return {
    tokens: Array.isArray(s.tokens) ? s.tokens : [],
    locked: s.locked ?? process.env.HIDEOS_MOCK_LOCKED === "1",
    disabled: s.disabled ?? process.env.HIDEOS_MOCK_DISABLED === "1",
    appDown: s.appDown ?? process.env.HIDEOS_MOCK_APP_DOWN === "1",
  };
}

function writeState(s) {
  writeFileSync(STATE_FILE, JSON.stringify(s, null, 2));
}

const sha256 = (t) => createHash("sha256").update(t).digest("hex");

let nextId = 100;
const logins = [
  { id: "gh-1", title: "GitHub", url: "https://github.com", username: "omar0alaa", password: "correct-horse-battery-staple", totp: true },
  { id: "gh-2", title: "GitHub (work)", url: "https://github.com/login", username: "omar@work.example", password: "work-password-1", totp: false },
  { id: "ex-1", title: "Example", url: "https://example.com", username: "demo", password: "demo-password", totp: false },
  { id: "hk-1", title: "The Internet (test site)", url: "https://the-internet.herokuapp.com/login", username: "tomsmith", password: "SuperSecretPassword!", totp: false },
  { id: "pt-1", title: "Practice Test Automation", url: "https://practicetestautomation.com/practice-test-login/", username: "student", password: "Password123", totp: false },
  { id: "lh-1", title: "Local dev", url: "http://localhost:3000", username: "dev", password: "dev", totp: false },
];
// Test card numbers only.
const cards = [
  { id: "card-1", title: "Visa", holder: "Omar Khater", number: "4242424242424242", expiry: "04/29", cvv: "123", brand: "visa" },
  { id: "card-2", title: "Work Mastercard", holder: "Omar Khater", number: "5555555555554444", expiry: "11/27", cvv: "321", brand: "mastercard" },
];
const identities = [
  {
    id: "id-1",
    label: "Home",
    fullName: "Omar Alaa Khater",
    email: "omar@example.com",
    phone: "+966 55 123 4567",
    company: "",
    address1: "12 King Fahd Road",
    address2: "Apt 4",
    city: "Riyadh",
    region: "Riyadh Province",
    postalCode: "12345",
    country: "SA",
  },
];
const code = () => String(randomInt(0, 1_000_000)).padStart(6, "0");

// ------------------------------------------------------------------ matching (docs: "Which logins match a page")

// A tiny slice of the public suffix list, enough for testing.
const MULTI_SUFFIXES = new Set(["co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.nz", "github.io", "herokuapp.com", "netlify.app", "vercel.app", "pages.dev"]);

function registrable(host) {
  const labels = host.split(".");
  if (labels.length < 2) return host;
  const last2 = labels.slice(-2).join(".");
  if (MULTI_SUFFIXES.has(last2)) return labels.length >= 3 ? labels.slice(-3).join(".") : host;
  return last2;
}

const bare = (h) => h.toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
const isIp = (h) => /^\d+\.\d+\.\d+\.\d+$/.test(h) || h.startsWith("[");

export function matches(entryUrl, pageUrl) {
  let e, p;
  try {
    e = new URL(entryUrl);
    p = new URL(pageUrl);
  } catch {
    return false;
  }
  if (!["http:", "https:"].includes(p.protocol) || !["http:", "https:"].includes(e.protocol)) return false;
  if (e.protocol === "https:" && p.protocol === "http:") return false;
  const eh = bare(e.hostname);
  const ph = bare(p.hostname);
  if (isIp(eh) || eh === "localhost") return eh === ph && e.port === p.port;
  if (e.port && e.port !== p.port) return false;
  if (eh === ph) return true;
  return registrable(eh) === eh && ph.endsWith(`.${eh}`);
}

// ------------------------------------------------------------------ ops

class OpError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const TOKENLESS = new Set(["hello", "pair", "open_app"]);
const NO_UNLOCK = new Set(["hello", "pair", "open_app", "generate"]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function handle(req) {
  const state = readState();
  if (state.appDown) throw new OpError("app_not_running", "HideOS isn't running.");
  const op = req.op ?? {};
  if (typeof op.type !== "string") throw new OpError("invalid", "Missing op.");
  if (state.disabled) throw new OpError("disabled", "The browser extension is turned off in HideOS.");
  const paired = typeof req.token === "string" && state.tokens.includes(sha256(req.token));
  if (!TOKENLESS.has(op.type) && !paired) throw new OpError("unpaired", "This browser isn't paired.");
  if (!NO_UNLOCK.has(op.type) && state.locked) throw new OpError("locked", "HideOS is locked.");

  switch (op.type) {
    case "hello":
      return { paired, unlocked: !state.locked, enabled: true, appVersion: "0.10.0-mock", totp: true, cards: true, identities: true };
    case "pair": {
      if (!/^\d{6}$/.test(op.code ?? "")) throw new OpError("invalid", "The pairing code must be 6 digits.");
      log(`pair request from ${op.browserName} with code ${op.code}; auto-${process.env.HIDEOS_MOCK_DENY === "1" ? "denying" : "approving"} in ${PAIR_DELAY} ms`);
      await sleep(PAIR_DELAY);
      if (process.env.HIDEOS_MOCK_DENY === "1") throw new OpError("denied", "Pairing was denied.");
      const token = randomBytes(32).toString("base64url");
      const s = readState();
      s.tokens.push(sha256(token));
      writeState(s);
      return { token };
    }
    case "unpair": {
      const s = readState();
      s.tokens = s.tokens.filter((t) => t !== sha256(req.token));
      writeState(s);
      return {};
    }
    case "list":
      return {
        logins: logins.filter((l) => matches(l.url, op.url)).map(({ id, title, username, totp }) => ({ id, title, username, hasTotp: totp })),
      };
    case "fill": {
      const l = logins.find((x) => x.id === op.id);
      if (!l) throw new OpError("not_found", "No such login.");
      if (!matches(l.url, op.url)) throw new OpError("mismatch", "That login doesn't belong to this site.");
      // With copyTotp the real app copies the code to the clipboard; the mock only says so.
      if (op.copyTotp) return { username: l.username, password: l.password, totp: null, totpCopied: l.totp };
      return { username: l.username, password: l.password, totp: l.totp ? code() : null, totpCopied: false };
    }
    case "totp": {
      const l = logins.find((x) => x.id === op.id);
      if (!l || !l.totp) throw new OpError("not_found", "That login has no 2FA code.");
      if (!matches(l.url, op.url)) throw new OpError("mismatch", "That login isn't for this site.");
      return { code: code() };
    }
    case "card_list":
      if (!String(op.url).startsWith("https:")) return { cards: [] };
      return { cards: cards.map(({ id, brand, number, holder }) => ({ id, brand, last4: number.slice(-4), holder, needsApproval: false })) };
    case "card_fill": {
      if (!String(op.url).startsWith("https:")) throw new OpError("invalid", "Cards are only filled on https pages.");
      const c = cards.find((x) => x.id === op.id);
      if (!c) throw new OpError("not_found", "That entry no longer exists.");
      return { holder: c.holder, number: c.number, expiry: c.expiry, cvv: c.cvv, brand: c.brand };
    }
    case "identity_list":
      return { identities: identities.map(({ id, label }) => ({ id, label })) };
    case "identity_fill": {
      const i = identities.find((x) => x.id === op.id);
      if (!i) throw new OpError("not_found", "That entry no longer exists.");
      const { id: _id, label: _label, ...values } = i;
      return values;
    }
    case "check_save": {
      if (typeof op.username !== "string" || typeof op.password !== "string") throw new OpError("invalid", "username and password are required.");
      // As the app does: username trimmed and case-insensitive among this site's logins.
      const user = op.username.trim().toLowerCase();
      const site = logins.filter((x) => matches(x.url, op.url));
      const same = site.find((x) => x.password === op.password && x.username.trim().toLowerCase() === user);
      if (same) return { status: "same", id: same.id };
      const l = site.find((x) => x.username.trim().toLowerCase() === user);
      return l ? { status: "changed", id: l.id } : { status: "new" };
    }
    case "save": {
      if (typeof op.username !== "string" || typeof op.password !== "string") throw new OpError("invalid", "username and password are required.");
      if (op.id) {
        const l = logins.find((x) => x.id === op.id);
        if (!l) throw new OpError("not_found", "No such login.");
        if (!matches(l.url, op.url)) throw new OpError("mismatch", "That login doesn't belong to this site.");
        l.username = op.username;
        l.password = op.password;
        return { id: l.id, outcome: "updated" };
      }
      const u = new URL(op.url);
      const id = `new-${nextId++}`;
      logins.push({ id, title: op.title || bare(u.hostname), url: u.origin, username: op.username, password: op.password, totp: false });
      return { id, outcome: "created" };
    }
    case "generate": {
      const length = Number.isInteger(op.length) ? Math.min(128, Math.max(8, op.length)) : 20;
      const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&*+-=?@^_";
      let password = "";
      for (let i = 0; i < length; i++) password += chars[randomInt(chars.length)];
      return { password };
    }
    case "open_app":
      log("open_app: (the real app would show its window now)");
      return {};
    default:
      throw new OpError("invalid", `Unknown op ${op.type}.`);
  }
}

// ------------------------------------------------------------------ framing

export function encode(message) {
  const body = Buffer.from(JSON.stringify(message), "utf8");
  const head = Buffer.alloc(4);
  head.writeUInt32LE(body.length, 0);
  return Buffer.concat([head, body]);
}

function send(message) {
  process.stdout.write(encode(message));
}

async function onMessage(req) {
  const id = typeof req?.id === "number" ? req.id : null;
  log(`#${id} ${req?.op?.type ?? "?"}`);
  try {
    send({ id, result: await handle(req) });
  } catch (e) {
    const code = e instanceof OpError ? e.code : "internal";
    send({ id, error: { code, message: e instanceof Error ? e.message : String(e) } });
  }
}

function main() {
  log(`started by ${process.argv.slice(2).join(" ") || "(no args)"}; state ${STATE_FILE}`);
  let buf = Buffer.alloc(0);
  let queue = Promise.resolve();
  process.stdin.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 4) {
      const len = buf.readUInt32LE(0);
      if (len > MAX_MESSAGE) {
        log("message too large; exiting");
        process.exit(1);
      }
      if (buf.length < 4 + len) break;
      const body = buf.subarray(4, 4 + len);
      buf = buf.subarray(4 + len);
      let req;
      try {
        req = JSON.parse(body.toString("utf8"));
      } catch {
        send({ id: null, error: { code: "invalid", message: "Bad JSON." } });
        continue;
      }
      // One at a time, in order, like hideos-native-host.exe: a pending `pair`
      // holds up everything behind it on this port (the extension pairs on a
      // port of its own for that reason).
      queue = queue.then(() => onMessage(req));
    }
  });
  // The browser closes stdin when it disconnects the port; finish what is queued, then exit.
  process.stdin.on("end", () => void queue.then(() => process.exit(0)));
}

// Run when executed directly; tests import matches() / encode() without starting it.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
