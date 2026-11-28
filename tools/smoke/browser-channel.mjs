// Plays the browser extension's part against a built HideOS: the real native
// host and the real app, in a world of their own (own vault, data folder,
// pipe). Approvals that a person would click in the app are given through the
// WebView2 debugging port. Passkey output is checked with SimpleWebAuthn.
//
//   node channel-smoke.mjs <releaseDir> <workDir> <dir with @simplewebauthn/server>
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

const [, , releaseDir, work, libDir] = process.argv;
const require = createRequire(join(libDir, "package.json"));
const { verifyRegistrationResponse, verifyAuthenticationResponse } = require("@simplewebauthn/server");

const appExe = join(releaseDir, "hideos-desktop.exe");
const hostExe = join(releaseDir, "hideos-native-host.exe");
const hide = join(releaseDir, "hide.exe");
const PW = "channel smoke master password";
const pipe = `\\\\.\\pipe\\hideos-channel-${process.pid}`;
const port = 9100 + (process.pid % 300);
const vault = join(work, "vault.hide");
const dataDir = join(work, "data");
const ORIGIN = "chrome-extension://meiillcoaphofhdnfondgggbngckghog/";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (name, ok, detail = "") => {
  if (!ok) failed++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  " + String(detail).slice(0, 170) : ""}`);
};
const show = (x) => JSON.stringify(x).slice(0, 170);

rmSync(work, { recursive: true, force: true });
mkdirSync(dataDir, { recursive: true });
const cli = (args, input) => spawnSync(hide, ["--vault", vault, "--no-agent", "--password-stdin", ...args], { input, encoding: "utf8" });
check("vault made", cli(["init"], `${PW}\n`).status === 0);
check("login added", cli(["add", "password", "GitHub", "-u", "omar", "--url", "https://github.com", "--secret-stdin"], `${PW}\nhunter2-channel\n`).status === 0);

const env = { ...process.env, HIDE_VAULT: vault, HIDE_DATA_DIR: dataDir, HIDE_AGENT_PIPE: pipe, HIDE_SKIP_BROWSER_REGISTRATION: "1" };
const app = spawn(appExe, [], {
  env: { ...env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}`, WEBVIEW2_USER_DATA_FOLDER: join(work, "webview") },
  stdio: "ignore",
});

// --- the app's webview, for unlocking and for the clicks a person would make ---
let ws;
let n = 0;
const pending = new Map();
async function connect() {
  for (let i = 0; i < 100; i++) {
    try {
      const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      const page = targets.find((t) => t.type === "page" && !/palette/i.test(t.url + t.title));
      if (page) {
        ws = new WebSocket(page.webSocketDebuggerUrl);
        await new Promise((res, rej) => ((ws.onopen = res), (ws.onerror = rej)));
        ws.onmessage = (m) => {
          const d = JSON.parse(m.data);
          if (d.id && pending.has(d.id)) {
            pending.get(d.id)(d);
            pending.delete(d.id);
          }
        };
        return;
      }
    } catch {}
    await sleep(300);
  }
  throw new Error("the app's webview never answered");
}
const cdp = (method, params = {}) =>
  new Promise((res) => {
    const id = ++n;
    pending.set(id, res);
    ws.send(JSON.stringify({ id, method, params }));
  });
async function invoke(cmd, args = {}) {
  const expression = `window.__TAURI_INTERNALS__.invoke(${JSON.stringify(cmd)}, ${JSON.stringify(args)})
    .then((ok) => JSON.stringify({ ok: ok === undefined ? null : ok }), (err) => JSON.stringify({ err }))`;
  const reply = await cdp("Runtime.evaluate", { expression, awaitPromise: true });
  const value = reply.result?.result?.value;
  return typeof value === "string" ? JSON.parse(value) : { err: reply };
}
/** Waits for something to approve in the app, then decides it. */
async function decide(kind, decision) {
  for (let i = 0; i < 60; i++) {
    if (kind === "pair") {
      const p = (await invoke("browser_pair_pending")).ok;
      if (p) return (await invoke("browser_pair_decision", { requestId: p.requestId, approve: decision })), p;
    } else {
      const list = (await invoke("browser_fill_pending")).ok ?? [];
      const p = list.find((r) => r.kind === kind);
      if (p) return (await invoke("browser_fill_decision", { requestId: p.requestId, decision })), p;
    }
    await sleep(200);
  }
  throw new Error(`nothing to ${kind}-approve showed up in the app`);
}

// --- the native host, spoken to the way a browser does ---
const host = spawn(hostExe, [ORIGIN], { env, stdio: ["pipe", "pipe", "ignore"] });
let buffer = Buffer.alloc(0);
const waiting = new Map();
host.stdout.on("data", (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  while (buffer.length >= 4) {
    const len = buffer.readUInt32LE(0);
    if (buffer.length < 4 + len) break;
    const msg = JSON.parse(buffer.subarray(4, 4 + len).toString("utf8"));
    buffer = buffer.subarray(4 + len);
    waiting.get(msg.id)?.(msg);
    waiting.delete(msg.id);
  }
});
let nextId = 0;
let token = null;
function ask(op, withToken = true) {
  const id = ++nextId;
  const body = Buffer.from(JSON.stringify({ id, token: withToken ? token : null, op }), "utf8");
  const head = Buffer.alloc(4);
  head.writeUInt32LE(body.length);
  host.stdin.write(Buffer.concat([head, body]));
  return new Promise((res) => waiting.set(id, res));
}

try {
  await connect();
  for (let i = 0; i < 40; i++) {
    const ready = await cdp("Runtime.evaluate", { expression: "typeof window.__TAURI_INTERNALS__?.invoke" });
    if (ready.result?.result?.value === "function") break;
    await sleep(250);
  }
  check("app unlocks", !(await invoke("unlock", { password: PW })).err);
  await sleep(500);

  // Hello and pairing.
  let r = await ask({ type: "hello" }, false);
  check("hello: not paired yet, new features advertised", r.result?.paired === false && r.result?.passkeys === true && r.result?.cards === true && r.result?.appVersion === "0.10.0", show(r));
  r = await ask({ type: "list", url: "https://github.com/login" }, false);
  check("nothing without a pairing", r.error?.code === "unpaired", show(r));
  let asked = ask({ type: "pair", browserName: "Smoke browser", code: "314159" }, false);
  let seen = await decide("pair", false);
  r = await asked;
  check("a pairing the user turns down is denied", r.error?.code === "denied", show(r));
  asked = ask({ type: "pair", browserName: "Smoke browser", code: "271828" }, false);
  seen = await decide("pair", true);
  r = await asked;
  token = r.result?.token;
  check("pairing approved in the app gives a token", typeof token === "string" && token.length >= 32, `dialog showed code ${seen.code}, ${seen.browser}`);
  r = await ask({ type: "hello" });
  check("hello: paired and unlocked", r.result?.paired === true && r.result?.unlocked === true, show(r));

  // Logins: matched by the app, approved the first time.
  r = await ask({ type: "list", url: "https://github.com/login" });
  const login = r.result?.logins?.[0];
  check("the site's login is listed, without its password", r.result?.logins?.length === 1 && login.username === "omar" && login.needsApproval === true && !JSON.stringify(r).includes("hunter2"), show(r));
  r = await ask({ type: "list", url: "https://github.com.evil.example/login" });
  check("a look-alike site gets nothing", r.result?.logins?.length === 0, show(r));
  r = await ask({ type: "list", url: "https://gist.github.com/" });
  check("another subdomain gets nothing", r.result?.logins?.length === 0, show(r));
  r = await ask({ type: "list", url: "http://github.com/login" });
  check("the http version of the site gets nothing", r.result?.logins?.length === 0, show(r));
  asked = ask({ type: "fill", url: "https://github.com/login", id: login.id });
  seen = await decide("login", "deny");
  r = await asked;
  check("a fill the user denies returns no password", r.error?.code === "denied" && !JSON.stringify(r).includes("hunter2"), show(r));
  asked = ask({ type: "fill", url: "https://github.com/login", id: login.id });
  seen = await decide("login", "always");
  r = await asked;
  check("an approved fill returns the login", r.result?.username === "omar" && r.result?.password === "hunter2-channel", `dialog: ${seen.browser} on ${seen.site}`);
  r = await ask({ type: "fill", url: "https://github.com/login", id: login.id });
  check("after 'always allow' the next fill doesn't ask", r.result?.password === "hunter2-channel");
  r = await ask({ type: "fill", url: "https://evil.example/login", id: login.id });
  check("the login can't be fetched for another site", r.error?.code === "mismatch" && !JSON.stringify(r).includes("hunter2"), show(r));
  r = await ask({ type: "fill", url: "https://github.com/login", id: login.id }, false);
  check("…or without the token", r.error?.code === "unpaired", show(r));

  // Saving a new login.
  r = await ask({ type: "check_save", url: "https://example.org/signup", username: "omar@example.org", password: "pw-from-signup-1" });
  check("a new login is recognised as new", r.result?.status === "new", show(r));
  r = await ask({ type: "save", url: "https://example.org/signup", username: "omar@example.org", password: "pw-from-signup-1" });
  check("…and saved", r.result?.outcome === "created", show(r));
  r = await ask({ type: "generate", length: 24 });
  check("a strong password is generated", r.result?.password?.length === 24, "length " + r.result?.password?.length);

  // Passkeys, verified the way a website would.
  const page = "https://login.example.com";
  const b64 = (s) => Buffer.from(s).toString("base64url");
  const regChallenge = b64("registration-challenge-0123456789");
  r = await ask({ type: "passkey_create", origin: page, crossOrigin: false, rpId: "example.com", rpName: "Example", userId: b64("user-42"), userName: "omar@example.com", userDisplayName: "Omar", challenge: regChallenge, excludeCredentials: [] });
  const made = r.result;
  check("a passkey is created", !!made?.credentialId && !!made?.attestationObject, show(r.error ?? Object.keys(made ?? {})));
  const reg = await verifyRegistrationResponse({
    response: { id: made.credentialId, rawId: made.credentialId, type: "public-key", clientExtensionResults: {}, response: { clientDataJSON: made.clientDataJSON, attestationObject: made.attestationObject, transports: ["internal"] } },
    expectedChallenge: regChallenge,
    expectedOrigin: page,
    expectedRPID: "example.com",
    requireUserVerification: true,
  }).catch((e) => ({ verified: false, why: e.message }));
  check("a website's library accepts the registration", reg.verified === true, reg.why ?? `fmt ${reg.registrationInfo?.fmt}`);
  r = await ask({ type: "passkey_create", origin: page, crossOrigin: false, rpId: "example.com", rpName: "Example", userId: b64("user-42"), userName: "omar@example.com", userDisplayName: "Omar", challenge: regChallenge, excludeCredentials: [made.credentialId] });
  check("an excluded passkey isn't made twice", r.error?.code === "exists", show(r));
  r = await ask({ type: "passkey_create", origin: "https://evil.example", crossOrigin: false, rpId: "example.com", rpName: "Example", userId: b64("u"), userName: "x", userDisplayName: "x", challenge: regChallenge, excludeCredentials: [] });
  check("another site can't make a passkey for example.com", r.error?.code === "mismatch", show(r));
  r = await ask({ type: "passkey_create", origin: page, crossOrigin: false, rpId: "com", rpName: "Example", userId: b64("u"), userName: "x", userDisplayName: "x", challenge: regChallenge, excludeCredentials: [] });
  check("no page can claim a whole suffix like 'com'", r.error?.code === "mismatch", show(r));
  r = await ask({ type: "passkey_list", origin: page, rpId: "example.com" });
  const pk = r.result?.passkeys?.[0];
  check("the passkey is listed for its site, without its key", r.result?.passkeys?.length === 1 && pk.userName === "omar@example.com" && !("privateKey" in pk), show(r));
  r = await ask({ type: "passkey_list", origin: "https://evil.example", rpId: "example.com" });
  check("…and not for another site", r.error?.code === "mismatch" || r.result?.passkeys?.length === 0, show(r));
  const authChallenge = b64("authentication-challenge-9876543210");
  r = await ask({ type: "passkey_get", origin: page, crossOrigin: false, rpId: "example.com", id: pk.id, challenge: authChallenge });
  const got = r.result;
  check("the passkey signs in", !!got?.signature, show(r.error ?? Object.keys(got ?? {})));
  const cred = reg.registrationInfo.credential;
  const verify = (overrides = {}) =>
    verifyAuthenticationResponse({
      response: { id: got.credentialId, rawId: got.credentialId, type: "public-key", clientExtensionResults: {}, response: { clientDataJSON: got.clientDataJSON, authenticatorData: got.authenticatorData, signature: got.signature, userHandle: got.userHandle } },
      expectedChallenge: authChallenge,
      expectedOrigin: page,
      expectedRPID: "example.com",
      credential: { id: cred.id, publicKey: cred.publicKey, counter: cred.counter },
      requireUserVerification: true,
      ...overrides,
    }).then((v) => v.verified, () => false);
  check("a website's library accepts the sign-in", (await verify()) === true);
  check("…and rejects it for another challenge or origin", (await verify({ expectedChallenge: regChallenge })) === false && (await verify({ expectedOrigin: "https://evil.example" })) === false);
  r = await ask({ type: "passkey_get", origin: "https://evil.example", crossOrigin: false, rpId: "example.com", id: pk.id, challenge: authChallenge });
  check("another site can't use the passkey", r.error?.code === "mismatch", show(r));

  // Locked: nothing leaves.
  await invoke("lock");
  r = await ask({ type: "fill", url: "https://github.com/login", id: login.id });
  check("locked: no fill", r.error?.code === "locked", show(r));
  r = await ask({ type: "passkey_get", origin: page, crossOrigin: false, rpId: "example.com", id: pk.id, challenge: authChallenge });
  check("locked: no passkey sign-in", r.error?.code === "locked", show(r));
  await invoke("unlock", { password: PW });
  await sleep(300);

  // What the app shows and remembers.
  r = await invoke("browser_paired");
  const browser = r.ok?.[0];
  check("the paired browser is listed with the program behind it", r.ok?.length === 1 && /node\.exe/i.test(browser.program ?? "") && browser.approvedSites === 1 && !browser.needsRepair, show(browser));
  r = await invoke("activity_list", { filter: {} });
  const kinds = new Set((r.ok ?? []).map((e) => e.kind));
  check("the activity log recorded it", ["browser_filled", "browser_saved", "passkey_created", "passkey_used", "browser_paired"].every((k) => kinds.has(k)), [...kinds].join(" "));
  check("…with no secrets", !JSON.stringify(r.ok).includes("hunter2") && !JSON.stringify(r.ok).includes("pw-from-signup") && !JSON.stringify(r.ok).includes(token));
  r = await invoke("list_entries");
  check("the vault now has the login, the saved login and the passkey", r.ok?.length === 3 && r.ok.some((e) => e.kind === "passkey"), (r.ok ?? []).map((e) => `${e.kind}:${e.title}`).join(", "));

  // Revoking ends it.
  await invoke("browser_revoke", { id: browser.id });
  r = await ask({ type: "list", url: "https://github.com/login" });
  check("a revoked browser gets nothing", r.error?.code === "unpaired", show(r));
} catch (e) {
  check("channel smoke test ran to the end", false, String(e.stack ?? e).slice(0, 300));
} finally {
  try {
    host.stdin.end();
    ws?.close();
  } catch {}
  app.kill();
  host.kill();
  await sleep(400);
  spawnSync("taskkill", ["/F", "/T", "/PID", String(app.pid)], { stdio: "ignore" });
}
console.log(failed ? `\n${failed} check(s) FAILED` : "\nAll checks passed");
process.exit(failed ? 1 : 0);
