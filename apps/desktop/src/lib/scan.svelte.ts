import { platform } from "./platform.svelte";

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

/** The camera QR scanner exists on the phone build (and is faked by the dev server's `?android`). */
export const canScan = () => platform.mobile && (inTauri || import.meta.env.DEV);

/** Thrown when the user turned the camera down; the UI offers pasting instead. */
export class CameraDenied extends Error {}

/**
 * While the camera is open. The plugin runs the camera *behind* the webview
 * (`windowed: true`) and makes the webview transparent, so the page draws the
 * viewfinder and the Cancel button itself (ScanOverlay.svelte) and hides
 * everything else via `html.scanning` in app.css.
 */
export const scanner = $state<{ active: boolean; purpose: "pair" | "totp" }>({ active: false, purpose: "pair" });

let cancelled = false;
/** Dev server only: ends the pretend scan. */
let mockCancel: (() => void) | null = null;

async function withOverlay(purpose: "pair" | "totp", run: () => Promise<string | null>): Promise<string | null> {
  cancelled = false;
  scanner.purpose = purpose;
  scanner.active = true;
  document.documentElement.classList.add("scanning");
  try {
    return await run();
  } finally {
    scanner.active = false;
    mockCancel = null;
    document.documentElement.classList.remove("scanning");
  }
}

/**
 * Opens the camera and resolves with the first QR code's text, or null if the
 * user cancelled. `purpose` picks the hint (and what the dev mock returns).
 */
export async function scanQrCode(purpose: "pair" | "totp"): Promise<string | null> {
  if (!inTauri) {
    if (!import.meta.env.DEV) return null;
    const { mockScan } = await import("./mock");
    // `?scanpreview` keeps the pretend camera open until Cancel, for screenshots.
    const hold = new URLSearchParams(location.search).has("scanpreview");
    return withOverlay(
      purpose,
      () =>
        new Promise<string | null>((resolve) => {
          mockCancel = () => resolve(null);
          if (!hold) mockScan(purpose).then((v) => !cancelled && resolve(v));
        }),
    );
  }
  const plugin = await import("@tauri-apps/plugin-barcode-scanner");
  let perm = await plugin.checkPermissions();
  if (perm !== "granted") perm = await plugin.requestPermissions();
  if (perm !== "granted")
    throw new CameraDenied("HideOS isn't allowed to use the camera. Allow it in Android settings, or paste the code instead.");
  return withOverlay(purpose, async () => {
    try {
      const r = await plugin.scan({ windowed: true, formats: [plugin.Format.QRCode] });
      return cancelled ? null : r.content;
    } catch (e) {
      if (cancelled || String((e as Error)?.message ?? e).toLowerCase().includes("cancel")) return null;
      throw e;
    }
  });
}

/** The overlay's Cancel button (and Android's back gesture, if wired). */
export async function cancelScan() {
  cancelled = true;
  if (mockCancel) {
    mockCancel();
    return;
  }
  if (!inTauri) return;
  const plugin = await import("@tauri-apps/plugin-barcode-scanner");
  await plugin.cancel().catch(() => {});
}

/** Opens Android's settings page for HideOS, e.g. after the camera was refused. */
export async function openAppSettings() {
  if (!inTauri) return;
  const plugin = await import("@tauri-apps/plugin-barcode-scanner");
  await plugin.openAppSettings();
}
