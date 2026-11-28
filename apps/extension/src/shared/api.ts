// One codebase for `chrome.*` (Chrome, Edge, Opera) and `browser.*` (Firefox).
//
// Every API this extension uses returns a promise in both families under
// Manifest V3, and both accept the `sendResponse` + `return true` pattern in
// runtime.onMessage, so a full polyfill isn't needed: we just pick the global.
// The few real differences are handled where they occur:
//   - Port disconnect errors: `port.error` (Firefox) vs `runtime.lastError` (Chrome).
//   - `scripting` is only requested and used in the Chrome build.

declare const browser: typeof chrome | undefined;

export const ext: typeof chrome =
  typeof browser !== "undefined" && browser?.runtime ? browser : (globalThis as { chrome?: typeof chrome }).chrome!;

interface AccessLevelArea {
  setAccessLevel?: (options: { accessLevel: "TRUSTED_CONTEXTS" | "TRUSTED_AND_UNTRUSTED_CONTEXTS" }) => Promise<void>;
}

/**
 * Keeps storage.local (which holds the pairing token) out of reach of content
 * scripts, where the browser supports it (Chrome; Firefox has no such switch).
 * Content scripts never read storage themselves; everything goes through the
 * background. Returns whether the restriction was applied.
 */
export async function restrictStorage(area: AccessLevelArea | undefined): Promise<boolean> {
  if (!area || typeof area.setAccessLevel !== "function") return false;
  try {
    await area.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
    return true;
  } catch {
    return false;
  }
}

/** True in Firefox (the `browser` global with getBrowserInfo). */
export function isFirefox(): boolean {
  const rt = (ext?.runtime ?? {}) as { getBrowserInfo?: unknown };
  return typeof rt.getBrowserInfo === "function";
}

/** The browser's name for the pairing dialog ("Pair Chrome with HideOS?"). */
export function browserName(nav: Pick<Navigator, "userAgent"> & { brave?: unknown; userAgentData?: unknown } = navigator): string {
  if (isFirefox() || /Firefox\//.test(nav.userAgent)) return "Firefox";
  const brands = ((nav.userAgentData as { brands?: { brand: string }[] } | undefined)?.brands ?? []).map((b) => b.brand);
  if (brands.includes("Microsoft Edge") || /Edg\//.test(nav.userAgent)) return "Edge";
  if (brands.includes("Opera") || /OPR\//.test(nav.userAgent)) return "Opera";
  if (nav.brave) return "Brave";
  if (brands.includes("Chromium") && !brands.includes("Google Chrome")) return "Chromium";
  return "Chrome";
}
