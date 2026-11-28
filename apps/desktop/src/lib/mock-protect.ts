// Dev-only stand-in for the recovery code, key file and file encryption
// commands (see mock.ts). Never bundled into release builds.
//
// URL flags: `?recovery` starts with a recovery code set up (the unlock
// screen offers "Forgot your master password?"); `?keyfile` makes the vault
// need a key file that's where it was last found, `?keyfile=missing` one
// that isn't (the unlock screen asks to choose it, and checks of the master
// password after a PIN unlock ask for it); `?filepw` makes picked encrypted
// files need a password ("filepassword") instead of a vault key.

export interface ProtectCtx {
  needUnlocked: () => void;
  isUnlocked: () => boolean;
  master: () => string;
  setMaster: (password: string) => void;
  /** After a password unlock: what the real one does to the PIN's clock. */
  unlocked: () => void;
  /** The vault got a new key: PIN and Windows Hello are off. */
  quickUnlockOff: () => void;
  emit: (event: string, payload: unknown) => void;
  addFileKey: (title: string, fileName: string, fileSize: number) => string;
  fileKeys: () => { id: string; title: string }[];
  titleTaken: (title: string) => boolean;
}

const params = new URLSearchParams(globalThis.location?.search ?? "");
const fail = (kind: string, message?: string) => Promise.reject({ kind, message });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const hex = (n: number) =>
  Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, "0")).join("");

const DOCS = "C:\\Users\\you\\Documents";
const USB_KEY = "E:\\HideOS vault.hidekey";

let recoveryCode: string | null = params.has("recovery") ? "7K2QF-M9XRT-4HBNW-C8PZD-QV3JE-T6YGA" : null;
let keyFileOn = params.has("keyfile");
let keyFilePath: string | null = keyFileOn ? USB_KEY : null;
let keyFileThere = params.get("keyfile") !== "missing";
/** The open vault holds its key file (unlocked with it, or given it since). */
let keyFileHeld = false;
let cancelled = false;

function newCode() {
  const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  const bytes = crypto.getRandomValues(new Uint8Array(30));
  return Array.from(bytes, (b) => alphabet[b & 31])
    .join("")
    .replace(/(.{5})(?=.)/g, "$1-");
}

const bare = (code: string) => code.toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0").replace(/[^0-9A-Z]/g, "");

/** Like `keyfile::verify_password`: the key file from where it was, then the password. */
async function verify(ctx: ProtectCtx, password: string) {
  ctx.needUnlocked();
  await sleep(350);
  if (keyFileOn && !keyFileHeld) {
    if (!keyFileThere) {
      ctx.emit("key-file-needed", null);
      throw { kind: "invalid", message: "Connect or choose your key file, then try again." };
    }
    keyFileHeld = true;
  }
  if (password !== ctx.master()) throw { kind: "wrongPassword", message: "wrong master password" };
}

async function run(ctx: ProtectCtx, total: number): Promise<boolean> {
  cancelled = false;
  const steps = 30;
  for (let i = 0; i <= steps; i++) {
    if (cancelled) return false;
    ctx.emit("file-progress", { done: Math.round((total * i) / steps), total });
    await sleep(110);
  }
  return true;
}

const nameOf = (path: string) => path.split(/[\\/]/).pop() ?? path;
const dirOf = (path: string) => path.replace(/[\\/][^\\/]*$/, "");

export async function mockProtect(cmd: string, args: Record<string, unknown>, ctx: ProtectCtx): Promise<unknown> {
  switch (cmd) {
    // --- Unlock screen ---
    case "unlock_options":
      return { recovery: !!recoveryCode, keyFile: keyFileOn, keyFilePath: keyFileOn && keyFileThere ? keyFilePath : null };
    case "unlock_with_key_file":
      await sleep(400);
      if (args.password !== ctx.master()) return fail("wrongPassword", "wrong master password");
      keyFilePath = String(args.keyFile);
      keyFileThere = keyFileHeld = true;
      ctx.unlocked();
      return;
    case "recovery_check":
      await sleep(250);
      if (!recoveryCode) return fail("invalid", "No recovery code was set up for this vault.");
      if (bare(String(args.code)) !== bare(recoveryCode))
        return fail("invalid", "That isn't this vault's recovery code. Check it and try again.");
      return;
    case "recovery_unlock":
      await sleep(500);
      if (!recoveryCode || bare(String(args.code)) !== bare(recoveryCode))
        return fail("invalid", "That isn't this vault's recovery code. Check it and try again.");
      if (String(args.password).length < 8) return fail("invalid", "Use at least 8 characters.");
      ctx.setMaster(String(args.password));
      ctx.quickUnlockOff();
      keyFileOn = keyFileHeld = false;
      keyFilePath = null;
      ctx.unlocked();
      ctx.emit("vault-unlocked", null);
      return;

    // --- Recovery code ---
    case "recovery_status":
      ctx.needUnlocked();
      return !!recoveryCode;
    case "recovery_enable":
      await verify(ctx, String(args.password));
      recoveryCode = newCode();
      return recoveryCode;
    case "recovery_show":
      await verify(ctx, String(args.password));
      if (!recoveryCode) return fail("invalid", "No recovery code is set up.");
      return recoveryCode;
    case "recovery_disable":
      await verify(ctx, String(args.password));
      recoveryCode = null;
      return;

    // --- Key file ---
    case "keyfile_pick":
      await sleep(300);
      return USB_KEY;
    case "keyfile_use":
      ctx.needUnlocked();
      keyFilePath = String(args.keyFile);
      keyFileThere = keyFileHeld = true;
      return;
    case "keyfile_status":
      ctx.needUnlocked();
      return { on: keyFileOn, path: keyFileOn ? keyFilePath : null, found: keyFileOn && keyFileThere };
    case "keyfile_add":
      await verify(ctx, String(args.password));
      if (keyFileOn) return fail("invalid", "This vault already has a key file.");
      await sleep(300);
      keyFileOn = keyFileThere = keyFileHeld = true;
      keyFilePath = params.has("samedrive") ? `${DOCS}\\HideOS vault.hidekey` : USB_KEY;
      ctx.quickUnlockOff();
      return { path: keyFilePath, sameDrive: keyFilePath.startsWith("C:") };
    case "keyfile_remove":
      await verify(ctx, String(args.password));
      keyFileOn = keyFileHeld = false;
      keyFilePath = null;
      ctx.quickUnlockOff();
      return;

    // --- Files ---
    case "file_pick_source":
      await sleep(200);
      return args.folder
        ? { path: `${DOCS}\\Taxes 2025`, name: "Taxes 2025", size: 48_210_944, folder: true, parent: DOCS }
        : { path: `${DOCS}\\Passport scan.pdf`, name: "Passport scan.pdf", size: 2_481_337, folder: false, parent: DOCS };
    case "file_pick_encrypted":
      await sleep(200);
      return { path: `${DOCS}\\encrypted-9f3c01ab.bin`, name: "encrypted-9f3c01ab.bin", size: 2_490_368, folder: false, parent: DOCS };
    case "file_default_target":
      return `${dirOf(String(args.source))}\\encrypted-${hex(4)}.bin`;
    case "file_pick_target":
      return String(args.suggested).replace(/encrypted-\w+\.bin$/, `encrypted-${hex(4)}.bin`);
    case "file_pick_folder":
      return args.start ?? DOCS;
    case "file_encrypt": {
      const password = args.password as string | null;
      if (password !== null && password.length < 8) return fail("invalid", "Use at least 8 characters.");
      if (password === null) ctx.needUnlocked();
      const source = String(args.source);
      const total = source.endsWith(".pdf") ? 2_481_337 : 48_210_944;
      if (!(await run(ctx, total))) return null;
      let entry: { id: string; title: string } | null = null;
      if (password === null) {
        let title = nameOf(source);
        for (let n = 2; ctx.titleTaken(title); n++) title = `${nameOf(source)} (${n})`;
        entry = { id: ctx.addFileKey(title, nameOf(source), total), title };
      }
      return { path: String(args.dest), fileBytes: total + 8_192, entryId: entry?.id ?? null, entryTitle: entry?.title ?? null };
    }
    case "file_match_key": {
      ctx.needUnlocked();
      await sleep(300);
      if (params.has("filepw")) return null;
      const keys = ctx.fileKeys();
      return keys.find((k) => k.id === args.prefer) ?? keys[0] ?? null;
    }
    case "file_check_password":
      await sleep(600);
      if (args.password !== "filepassword") return fail("invalid", "That password doesn't open this file.");
      return;
    case "file_decrypt":
      if (!args.key && !args.password) return fail("invalid", "Enter the file's password.");
      if (!(await run(ctx, 2_490_368))) return null;
      return { path: `${args.destDir}\\Taxes 2025.pdf`, name: "Taxes 2025.pdf", folder: false };
    case "file_cancel":
      cancelled = true;
      return;
    case "file_reveal":
      return;
  }
  throw new Error(`mock: unknown command ${cmd}`);
}

export const MOCK_PROTECT_COMMANDS = new Set([
  "unlock_options",
  "unlock_with_key_file",
  "recovery_check",
  "recovery_unlock",
  "recovery_status",
  "recovery_enable",
  "recovery_show",
  "recovery_disable",
  "keyfile_pick",
  "keyfile_use",
  "keyfile_status",
  "keyfile_add",
  "keyfile_remove",
  "file_pick_source",
  "file_pick_encrypted",
  "file_default_target",
  "file_pick_target",
  "file_pick_folder",
  "file_encrypt",
  "file_match_key",
  "file_check_password",
  "file_decrypt",
  "file_cancel",
  "file_reveal",
]);
