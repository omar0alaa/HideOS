// End-to-end smoke test of a built HideOS desktop app, in a world of its own:
// its own vault (HIDE_VAULT), data folder (HIDE_DATA_DIR) and agent pipe.
// Drives the real app through the WebView2 debugging port.
//
//   node smoke.mjs <hideos-desktop.exe> <hide-0.9.0.exe> <hide-new.exe> <workDir>
//
// The vault and browsers.json are made the way 0.9.0 made them, so this is
// also the upgrade path.
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [, , appExe, oldHide, newHide, work] = process.argv;
const PW = "smoke test master password";
const PW2 = "a second smoke test password";
const PIN = "246810";
const pipe = `\\\\.\\pipe\\hideos-smoke-${process.pid}`;
const port = 9500 + (process.pid % 400);
const vault = join(work, "vault.hide");
const dataDir = join(work, "data");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (name, ok, detail = "") => {
  if (!ok) failed++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  " + detail : ""}`);
};

rmSync(work, { recursive: true, force: true });
mkdirSync(join(dataDir, "config"), { recursive: true });
mkdirSync(join(dataDir, "local"), { recursive: true });

// --- A vault and a paired browser as 0.9.0 left them ---------------------------
const cli = (exe, args, input) =>
  spawnSync(exe, ["--vault", vault, "--no-agent", "--password-stdin", ...args], { input, encoding: "utf8" });
let r = cli(oldHide, ["init"], `${PW}\n`);
check("0.9.0 CLI creates the vault", r.status === 0 && existsSync(vault), (r.stderr || "").trim().slice(0, 120));
r = cli(oldHide, ["add", "password", "GitHub", "-u", "omar", "--url", "https://github.com/login", "--secret-stdin"], `${PW}\nhunter2-smoke\n`);
check("0.9.0 CLI adds a login", r.status === 0, (r.stderr || "").trim().slice(0, 120));
const token = "ab".repeat(32);
writeFileSync(
  join(dataDir, "config", "browsers.json"),
  JSON.stringify({
    browsers: [
      {
        id: "7b0e9a52-51a1-4b7e-9d0e-1f2a3b4c5d6e",
        name: "Chrome",
        origin: "chrome-extension://meiillcoaphofhdnfondgggbngckghog/",
        tokenSha256: createHash("sha256").update(token).digest("hex"),
        pairedAt: "2026-10-23T10:00:00Z",
        lastUsedAt: null,
      },
    ],
  }),
);

// --- Start the app ---------------------------------------------------------------------
const app = spawn(appExe, [], {
  env: {
    ...process.env,
    HIDE_VAULT: vault,
    HIDE_DATA_DIR: dataDir,
    HIDE_AGENT_PIPE: pipe,
    HIDE_SKIP_BROWSER_REGISTRATION: "1",
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}`,
    // Its own browser profile: the debugging flag can't join a WebView2
    // profile that a running HideOS already has open without it.
    WEBVIEW2_USER_DATA_FOLDER: join(work, "webview"),
  },
  stdio: "ignore",
});
let exited = null;
app.on("exit", (code) => (exited = code));

let ws;
let n = 0;
const pending = new Map();
async function connect() {
  for (let i = 0; i < 100; i++) {
    if (exited !== null) throw new Error(`the app exited with ${exited}`);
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
const send = (method, params = {}) =>
  new Promise((res) => {
    const id = ++n;
    pending.set(id, res);
    ws.send(JSON.stringify({ id, method, params }));
  });
/** Calls a Tauri command; resolves to { ok } or { err }. */
async function invoke(cmd, args = {}) {
  const expression = `window.__TAURI_INTERNALS__.invoke(${JSON.stringify(cmd)}, ${JSON.stringify(args)})
    .then((ok) => JSON.stringify({ ok: ok === undefined ? null : ok }), (err) => JSON.stringify({ err }))`;
  const reply = await send("Runtime.evaluate", { expression, awaitPromise: true });
  const value = reply.result?.result?.value;
  if (typeof value !== "string") return { err: { message: JSON.stringify(reply.result ?? reply) } };
  return JSON.parse(value);
}
const errText = (x) => (x.err ? JSON.stringify(x.err).slice(0, 160) : "");

try {
  await connect();
  for (let i = 0; i < 40; i++) {
    const ready = await send("Runtime.evaluate", { expression: "typeof window.__TAURI_INTERNALS__?.invoke" });
    if (ready.result?.result?.value === "function") break;
    await sleep(250);
  }

  let s = await invoke("status");
  check("starts locked on the test vault", s.ok && s.ok.unlocked === false && s.ok.exists !== false, JSON.stringify(s.ok ?? s.err).slice(0, 200));

  let x = await invoke("unlock", { password: "wrong password" });
  check("wrong master password is refused", !!x.err, errText(x));
  x = await invoke("unlock", { password: PW });
  check("0.9.0 vault unlocks", !x.err, errText(x));
  x = await invoke("list_entries");
  check("its login is there", x.ok?.length === 1 && x.ok[0].title === "GitHub", JSON.stringify(x.ok ?? x.err).slice(0, 160));

  // Pairing list from 0.9.0: adopted once, signed, version 2.
  await sleep(500);
  x = await invoke("browser_paired");
  check("0.9.0 browser pairing is kept", x.ok?.length === 1 && x.ok[0].name === "Chrome", JSON.stringify(x.ok ?? x.err).slice(0, 240));
  const file = JSON.parse(readFileSync(join(dataDir, "config", "browsers.json"), "utf8"));
  check("…and is now signed", file.version === 2 && typeof file.browsers[0].mac === "string", `version ${file.version}`);

  // PIN, held by the security chip when there is one.
  x = await invoke("pin_enable", { pin: "123456" });
  check("a trivial PIN is refused", !!x.err, errText(x));
  x = await invoke("pin_enable", { pin: PIN });
  check("PIN turns on", !x.err, errText(x));
  x = await invoke("pin_status");
  const onChip = x.ok?.hardware === true;
  check("PIN status", x.ok?.enrolled === true && x.ok?.attemptsLeft === 5, `security chip: ${onChip}`);
  const pinFile = JSON.parse(readFileSync(join(dataDir, "local", "pin.json"), "utf8"));
  check("pin.json holds no PIN or key", !JSON.stringify(pinFile).includes(PIN), `hardware ref: ${!!pinFile.hardware}`);

  await invoke("lock");
  s = await invoke("status");
  check("locks", s.ok?.unlocked === false);
  x = await invoke("list_entries");
  check("locked vault gives nothing", !!x.err, errText(x));
  x = await invoke("pin_unlock", { pin: PIN });
  check("the PIN unlocks", !x.err, errText(x));
  x = await invoke("list_entries");
  check("entries are back", x.ok?.length === 1);

  // The CLI through the app's pipe, checking it is the app's own pipe.
  r = spawnSync(newHide, ["--vault", vault, "agent"], { env: { ...process.env, HIDE_AGENT_PIPE: pipe }, encoding: "utf8" });
  check("new CLI talks to the app over the pipe", r.status === 0 && /unlocked/i.test(r.stdout), (r.stdout + r.stderr).trim().slice(0, 160));

  // A new master password: new vault key, quick unlock off, backups re-keyed.
  const before = readFileSync(vault);
  x = await invoke("change_master_password", { current: "wrong", new: PW2 });
  check("password change needs the current one", !!x.err, errText(x));
  x = await invoke("change_master_password", { current: PW, new: PW2 });
  check("master password changes", !x.err, errText(x));
  const after = readFileSync(vault);
  check("the wrapped key in the file changed", !before.subarray(67, 115).equals(after.subarray(67, 115)));
  x = await invoke("pin_status");
  check("the PIN was turned off by it", x.ok?.enrolled === false, JSON.stringify(x.ok ?? x.err).slice(0, 120));
  check("pin.json is gone", !existsSync(join(dataDir, "local", "pin.json")));
  r = cli(newHide, ["list"], `${PW}\n`);
  check("old password no longer opens the vault", r.status !== 0, (r.stderr || "").trim().slice(0, 100));
  r = cli(newHide, ["list"], `${PW2}\n`);
  check("new password does", r.status === 0 && /GitHub/.test(r.stdout), (r.stderr || "").trim().slice(0, 100));
  const backups = join(work, "vault.hide.backups");
  const names = existsSync(backups) ? readdirSync(backups) : [];
  let oldOpens = 0;
  let newOpens = 0;
  for (const name of names) {
    const one = (pw) => spawnSync(newHide, ["--vault", join(backups, name), "--no-agent", "--password-stdin", "list"], { input: `${pw}\n`, encoding: "utf8" }).status === 0;
    if (one(PW)) oldOpens++;
    if (one(PW2)) newOpens++;
  }
  check("backups open with the new password only", names.length > 0 && oldOpens === 0 && newOpens === names.length, `${names.length} backups, old opens ${oldOpens}, new opens ${newOpens}`);

  // The pairing survived the password change (its key comes from a secret
  // inside the vault, not from the vault key).
  await invoke("lock");
  x = await invoke("unlock", { password: PW2 });
  check("unlocks with the new password", !x.err, errText(x));
  await sleep(500);
  x = await invoke("browser_paired");
  check("pairing still verified after the change", x.ok?.length === 1 && !x.ok[0].untrusted && !x.ok[0].needsRepair, JSON.stringify(x.ok ?? x.err).slice(0, 240));

  // A pairing added to the file by hand is not trusted.
  const tampered = JSON.parse(readFileSync(join(dataDir, "config", "browsers.json"), "utf8"));
  tampered.browsers.push({ ...tampered.browsers[0], id: "11111111-2222-4333-8444-555555555555", name: "Evil", tokenSha256: createHash("sha256").update("evil").digest("hex"), mac: null });
  delete tampered.version;
  writeFileSync(join(dataDir, "config", "browsers.json"), JSON.stringify(tampered));
  await invoke("lock");
  await invoke("unlock", { password: PW2 });
  await sleep(500);
  x = await invoke("browser_paired");
  const evil = x.ok?.find((b) => b.name === "Evil");
  check("a hand-added pairing isn't adopted", x.ok && (!evil || JSON.stringify(evil).match(/"(trusted|verified)":false|"(untrusted|tampered|needsRepair|needsPairing)":true/)), JSON.stringify(evil ?? "not listed").slice(0, 200));

  x = await invoke("sync_status");
  check("sync is off by default", x.ok?.enabled === false, JSON.stringify(x.ok ?? x.err).slice(0, 120));
  x = await invoke("export_backup", { password: "backup password", master: "wrong" });
  check("backup export needs the master password", !!x.err, errText(x));
  x = await invoke("import_preview", { path: join(work, "vault.hide"), format: null, password: null, profile: null });
  check("import refuses a file that wasn't picked", !!x.err, errText(x));

  // ===================== New in 0.10 =====================
  // Trash: a deleted entry can be brought back.
  x = await invoke("list_entries");
  const github = x.ok?.find((e) => e.title === "GitHub");
  x = await invoke("delete_entry", { id: github?.id });
  check("an entry is deleted", !x.err, errText(x));
  x = await invoke("trash_list");
  check("…and is in the Trash", x.ok?.length === 1 && x.ok[0].title === "GitHub", JSON.stringify(x.ok ?? x.err).slice(0, 160));
  x = await invoke("trash_restore", { id: github?.id });
  check("it is restored", !x.err, errText(x));
  x = await invoke("list_entries");
  check("…and listed again", x.ok?.some((e) => e.title === "GitHub"));
  x = await invoke("backups_list");
  check("backups are listed", x.ok?.length > 0, `${x.ok?.length} copies`);

  // Recovery code: forget the password, get back in, set a new one.
  x = await invoke("recovery_status");
  check("no recovery code yet", x.ok === false);
  x = await invoke("recovery_enable", { password: "wrong" });
  check("recovery setup needs the master password", !!x.err, errText(x));
  x = await invoke("recovery_enable", { password: PW2 });
  const code = x.ok;
  check("a recovery code is made", /^([0-9A-Z]{5}-){5}[0-9A-Z]{5}$/.test(code ?? ""), errText(x));
  check("the recovery file doesn't contain the code", existsSync(vault + ".recovery") && !readFileSync(vault + ".recovery", "utf8").includes(code));
  await invoke("lock");
  x = await invoke("recovery_check", { code: "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA" });
  check("a wrong recovery code is refused", !!x.err, errText(x));
  const PW3 = "set after recovery, a third password";
  x = await invoke("recovery_unlock", { code: code.toLowerCase().replaceAll("-", " "), password: PW3 });
  check("the recovery code sets a new password", !x.err, errText(x));
  s = await invoke("status");
  check("…and unlocks", s.ok?.unlocked === true);
  r = cli(newHide, ["list"], `${PW2}\n`);
  check("the forgotten password no longer works", r.status !== 0);
  r = cli(newHide, ["list"], `${PW3}\n`);
  check("the new one does", r.status === 0 && /GitHub/.test(r.stdout), (r.stderr || "").trim().slice(0, 100));

  // Key file, added with the CLI while the app has the vault open: the app
  // notices the vault changed hands and locks; unlocking then needs the file.
  const keyFile = join(work, "smoke.hidekey");
  r = cli(newHide, ["keyfile", "new", keyFile], `${PW3}\n`);
  check("CLI adds a key file", r.status === 0 && existsSync(keyFile), (r.stderr || "").trim().slice(0, 160));
  x = await invoke("list_entries");
  check("the app locks when the vault is re-keyed elsewhere", x.err?.kind === "locked", JSON.stringify(x.err ?? x.ok).slice(0, 120));
  x = await invoke("unlock_options");
  check("the unlock screen knows a key file is needed", JSON.stringify(x.ok ?? {}).includes("true"), JSON.stringify(x.ok ?? x.err).slice(0, 200));
  x = await invoke("unlock", { password: PW3 });
  check("the password alone no longer unlocks", !!x.err, errText(x));
  x = await invoke("unlock_with_key_file", { password: PW3, keyFile });
  check("password plus key file unlocks", !x.err, errText(x));
  r = cli(newHide, ["--key-file", keyFile, "keyfile", "remove"], `${PW3}\n`);
  check("CLI removes the key file", r.status === 0, (r.stderr || "").trim().slice(0, 160));
  await invoke("list_entries");
  x = await invoke("unlock", { password: PW3 });
  check("the password alone unlocks again", !x.err, errText(x));

  // File encryption: the CLI round trip, and the app refusing made-up paths.
  const plain = join(work, "tax-returns.zip");
  writeFileSync(plain, Buffer.concat([Buffer.from("PK\x03\x04"), Buffer.alloc(200000, "A")]));
  const sealed = join(work, "sealed.bin");
  const fileCli = (args, input) => spawnSync(newHide, ["--password-stdin", ...args], { input, encoding: "utf8" });
  r = fileCli(["encrypt", plain, "-o", sealed], "a file password\n");
  const sealedBytes = existsSync(sealed) ? readFileSync(sealed) : Buffer.alloc(0);
  check("CLI encrypts a file", r.status === 0 && sealedBytes.length > 0, (r.stderr || "").trim().slice(0, 160));
  check("the result shows no zip header, name or contents", !sealedBytes.includes("PK\x03\x04") && !sealedBytes.includes("tax-returns") && !sealedBytes.includes("AAAAAAAA"));
  r = fileCli(["decrypt", sealed, "-o", join(work, "out")], "wrong password\n");
  check("a wrong file password is refused", r.status !== 0, (r.stderr || "").trim().slice(0, 100));
  r = fileCli(["decrypt", sealed, "-o", join(work, "out")], "a file password\n");
  check("the right one gives the file back", r.status === 0 && readFileSync(join(work, "out", "tax-returns.zip")).equals(readFileSync(plain)), (r.stderr || "").trim().slice(0, 160));
  x = await invoke("file_encrypt", { source: plain, dest: join(work, "made-up.bin"), password: "a file password" });
  check("the app won't encrypt a path that wasn't picked", !!x.err && !existsSync(join(work, "made-up.bin")), errText(x));

  // Activity log: what happened is there, and no secret is.
  x = await invoke("activity_list", { filter: {} });
  const log = JSON.stringify(x.ok ?? []);
  check("the activity log has entries", x.ok?.length > 5, `${x.ok?.length} events`);
  check("…with no secrets in it", ![PW, PW2, PW3, PIN, "hunter2-smoke", code, code.replaceAll("-", "")].some((secret) => log.includes(secret)));
  check("the activity file on disk is sealed", (() => {
    const dir = join(dataDir, "local");
    const files = readdirSync(dir).filter((f) => /activity/.test(f));
    return files.length > 0 && files.every((f) => { const t = readFileSync(join(dir, f), "latin1"); return !t.includes("GitHub") || /pending/.test(f); });
  })());

  // Off-by-default features report themselves as off.
  x = await invoke("ssh_agent_status");
  check("the SSH agent is off by default", JSON.stringify(x.ok ?? x.err).includes('"enabled":false'), JSON.stringify(x.ok ?? x.err).slice(0, 160));
  x = await invoke("cloud_status");
  check("cloud folder sync is not set up", !x.err, JSON.stringify(x.ok ?? x.err).slice(0, 160));
  x = await invoke("autotype_status");
  check("auto-type reports its state", x.ok?.supported === true, JSON.stringify(x.ok ?? x.err).slice(0, 120));

  // ===================== USB key unlock =====================
  // A spare drive letter mapped onto a folder stands in for a USB stick, so
  // nothing is written to a real drive; removing the mapping is pulling it out.
  const stickDir = join(work, "stick");
  mkdirSync(stickDir, { recursive: true });
  const letter = ["X", "Y", "W", "V", "U"].find((l) => !existsSync(`${l}:/`));
  const plug = () => spawnSync("subst", [`${letter}:`, stickDir]).status === 0;
  const unplug = () => spawnSync("subst", [`${letter}:`, "/D"]).status === 0;
  if (!letter || !plug()) {
    check("a test drive letter could be mapped", false, String(letter));
  } else {
    try {
      const keyFiles = () => (existsSync(join(stickDir, "HideOS key")) ? readdirSync(join(stickDir, "HideOS key")) : []);
      x = await invoke("usbkey_drives");
      const drive = x.ok?.find((d) => d.path.toUpperCase().startsWith(`${letter}:`));
      check("the stick is offered as a key", !!drive, JSON.stringify(x.ok ?? x.err).slice(0, 200));
      x = await invoke("usbkey_enable", { drive: "Q:/made-up" });
      check("a made-up drive is refused", !!x.err, errText(x));
      x = await invoke("usbkey_enable", { drive: drive?.path });
      check("the stick becomes the key", !x.err, errText(x));
      x = await invoke("usbkey_status");
      check("key status: set up and plugged in", x.ok?.enrolled === true && x.ok?.present === true && x.ok?.passwordDue === false, JSON.stringify(x.ok ?? x.err).slice(0, 200));
      const onStick = keyFiles();
      const stickText = onStick.length === 1 ? readFileSync(join(stickDir, "HideOS key", onStick[0]), "utf8") : "";
      check("one small file on the stick, saying nothing about the vault", onStick.length === 1 && stickText.length < 1000 && !stickText.includes("vault.hide") && !stickText.includes(PW3), `${onStick.length} file(s), ${stickText.length} bytes`);
      const pcText = readFileSync(join(dataDir, "local", "usbkey.json"), "utf8");
      check("the PC's record holds no password or plain key", !pcText.includes(PW3) && JSON.parse(pcText).wrappedKey.length > 60);

      await invoke("lock");
      x = await invoke("usbkey_unlock");
      check("the key unlocks the vault", !x.err, errText(x));
      x = await invoke("list_entries");
      check("…and the entries are there", x.ok?.some((e) => e.title === "GitHub"));

      // Pull it out: the vault locks by itself, and the key can't unlock.
      unplug();
      let lockedByItself = false;
      for (let i = 0; i < 20 && !lockedByItself; i++) {
        await sleep(500);
        lockedByItself = (await invoke("status")).ok?.unlocked === false;
      }
      check("pulling the key out locks the vault", lockedByItself);
      x = await invoke("usbkey_status");
      check("key status: not plugged in", x.ok?.enrolled === true && x.ok?.present === false, JSON.stringify(x.ok ?? x.err).slice(0, 160));
      x = await invoke("usbkey_unlock");
      check("without the key, that way of unlocking is refused", !!x.err && /plug in/i.test(JSON.stringify(x.err)), errText(x));
      s = await invoke("status");
      check("…and the vault stays locked", s.ok?.unlocked === false);

      // A stick without the key's file is not the key.
      const emptyDir = join(work, "empty-stick");
      mkdirSync(emptyDir, { recursive: true });
      spawnSync("subst", [`${letter}:`, emptyDir]);
      x = await invoke("usbkey_unlock");
      check("another stick in its place doesn't unlock", !!x.err, errText(x));
      unplug();

      // Back in: it works again. The master password always works too.
      plug();
      x = await invoke("usbkey_unlock");
      check("plugged back in, it unlocks again", !x.err, errText(x));
      await invoke("lock");
      x = await invoke("unlock", { password: PW3 });
      check("the master password still unlocks", !x.err, errText(x));

      // A new master password means a new vault key: the old key is retired
      // and its file is taken off the stick.
      const PW4 = "a fourth password, after the usb key";
      x = await invoke("change_master_password", { current: PW3, new: PW4 });
      check("master password changes with a key set up", !x.err, errText(x));
      x = await invoke("usbkey_status");
      check("…which turns the USB key off", x.ok?.enrolled === false, JSON.stringify(x.ok ?? x.err).slice(0, 160));
      check("…and removes its file from the stick", keyFiles().length === 0 && !existsSync(join(dataDir, "local", "usbkey.json")));
      x = await invoke("usbkey_unlock");
      check("the retired key no longer unlocks", !!x.err, errText(x));
      x = await invoke("activity_list", { filter: {} });
      const kinds = new Set((x.ok ?? []).map((e) => e.kind));
      check("the activity log shows the key's story", ["usb_key_on", "usb_key_removed", "usb_key_off"].every((k) => kinds.has(k)), [...kinds].filter((k) => /usb/.test(k)).join(" "));
    } finally {
      unplug();
    }
  }
} catch (e) {
  check("smoke test ran to the end", false, String(e).slice(0, 300));
} finally {
  try {
    ws?.close();
  } catch {}
  app.kill();
  await sleep(500);
  spawnSync("taskkill", ["/F", "/T", "/PID", String(app.pid)], { stdio: "ignore" });
}
console.log(failed ? `\n${failed} check(s) FAILED` : "\nAll checks passed");
process.exit(failed ? 1 : 0);
