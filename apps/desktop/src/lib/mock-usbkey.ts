// Dev-only stand-in for USB key unlock (see mock.ts). Never bundled into
// release builds.
//
// URL flags: `?usbkey` starts with a key set up and plugged in,
// `?usbkey=absent` set up but not plugged in, `?usbkey=due` with the 14 days
// up (the master password comes first). `?nodrives` starts with no USB
// sticks plugged in, for the "Plug in a USB stick" state.
//
// From the browser console: `__hideosMock.usbKey(false)` pulls the key out
// (locking a vault opened with it), `__hideosMock.usbKey(true)` plugs it back
// in; `__hideosMock.usbSticks(true|false)` plugs in or pulls out every stick.

export interface UsbKeyCtx {
  needUnlocked: () => void;
  isUnlocked: () => boolean;
  /** Opened by the key. */
  unlock: () => void;
  /** Pulled out: the vault locks. */
  lock: () => void;
  /** Only one quick-unlock method at a time: the PIN and Windows Hello go off. */
  othersOff: () => void;
  emit: (event: string, payload: unknown) => void;
  record: (kind: "usb_key_on" | "usb_key_off" | "usb_key_removed") => void;
}

const params = new URLSearchParams(globalThis.location?.search ?? "");
const fail = (kind: string, message: string) => Promise.reject({ kind, message });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const day = 86_400_000;
const VALID_FOR = 14 * day;

interface MockDrive {
  path: string;
  label: string;
  removable: boolean;
  plugged: boolean;
}

const sticksIn = !params.has("nodrives");
const drives: MockDrive[] = [
  { path: "E:\\", label: "KINGSTON", removable: true, plugged: sticksIn },
  { path: "F:\\", label: "", removable: true, plugged: sticksIn },
  { path: "D:\\", label: "Samsung T7", removable: false, plugged: true },
];

const start = params.get("usbkey");
/** The drive the key is on, while one is set up. */
let keyDrive: MockDrive | null = params.has("usbkey") ? drives[0] : null;
let keyLabel = keyDrive?.label ?? "";
let lockOnRemove = true;
let passwordAt = start === "due" ? Date.now() - 15 * day : Date.now() - 2 * day;
let openedByKey = false;
if (start === "absent") drives[0].plugged = false;

export const usbKeyEnrolledAtStart = !!keyDrive;

const present = () => !!keyDrive?.plugged;

/** After a master-password unlock: the 14 days start again. */
export function usbKeyPasswordVerified() {
  passwordAt = Date.now();
}

/** Another quick unlock was turned on, or the vault got a new key. */
export function usbKeyOff() {
  keyDrive = null;
}

export function usbKeyOnLock() {
  openedByKey = false;
}

function changed(ctx: UsbKeyCtx) {
  ctx.emit("usbkey-changed", present());
  if (!present() && lockOnRemove && openedByKey && ctx.isUnlocked()) {
    ctx.record("usb_key_removed");
    openedByKey = false;
    ctx.lock();
    ctx.emit("vault-locked", "usbkey");
  }
}

/** Plugs the key's stick (KINGSTON if none is set up) in or pulls it out. */
export function mockUsbKeyPlug(ctx: UsbKeyCtx, plugged = !present()) {
  (keyDrive ?? drives[0]).plugged = plugged;
  changed(ctx);
}

export function mockUsbSticks(ctx: UsbKeyCtx, plugged: boolean) {
  for (const d of drives) if (d.removable) d.plugged = plugged;
  changed(ctx);
}

export async function mockUsbKey(cmd: string, args: Record<string, unknown>, ctx: UsbKeyCtx): Promise<unknown> {
  const dueAt = passwordAt + VALID_FOR;
  switch (cmd) {
    case "usbkey_status":
      return {
        enrolled: !!keyDrive,
        present: present(),
        label: keyDrive ? keyLabel : null,
        passwordDueAt: keyDrive ? new Date(dueAt).toISOString() : null,
        passwordDue: !!keyDrive && Date.now() >= dueAt,
        lockOnRemove,
      };
    case "usbkey_drives":
      return drives.filter((d) => d.plugged).map(({ path, label, removable }) => ({ path, label, removable }));
    case "usbkey_enable": {
      ctx.needUnlocked();
      await sleep(500);
      const target = drives.find((d) => d.plugged && d.path.toLowerCase() === String(args.drive).toLowerCase());
      if (!target) return fail("invalid", "That drive isn't plugged in any more.");
      if (params.has("readonly"))
        return fail("failed", `Couldn't write the key to ${target.path}: access denied. Check the drive isn't full or write-protected.`);
      keyDrive = target;
      keyLabel = target.label;
      lockOnRemove = true;
      ctx.othersOff();
      ctx.record("usb_key_on");
      ctx.emit("usbkey-changed", true);
      return;
    }
    case "usbkey_disable":
      if (keyDrive) {
        keyDrive = null;
        ctx.record("usb_key_off");
      }
      ctx.emit("usbkey-changed", false);
      return;
    case "usbkey_set_lock_on_remove":
      if (!keyDrive) return fail("invalid", "No USB key is set up.");
      lockOnRemove = Boolean(args.enabled);
      return lockOnRemove;
    case "usbkey_unlock":
      if (!keyDrive) return fail("invalid", "No USB key is set up.");
      if (Date.now() >= dueAt)
        return fail("invalid", "It's been 14 days. Enter your master password to keep using your USB key.");
      if (!present()) return fail("invalid", `Plug in your USB key${keyLabel ? ` (${keyLabel})` : ""}.`);
      await sleep(350);
      ctx.unlock();
      openedByKey = true;
      return;
  }
  throw new Error(`mock: unknown command ${cmd}`);
}

export const MOCK_USBKEY_COMMANDS = new Set([
  "usbkey_status",
  "usbkey_drives",
  "usbkey_enable",
  "usbkey_disable",
  "usbkey_set_lock_on_remove",
  "usbkey_unlock",
]);
