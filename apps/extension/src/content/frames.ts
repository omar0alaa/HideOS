// The frame rule: HideOS only works in frames whose origin equals the
// top-level page's origin. Cross-origin iframes (ads, embeds, third-party
// widgets) get no icons, no fill and no capture. The background checks the
// same thing again from the browser's own sender info before handing out a
// password, so a frame can't talk its way past this.

import { isWebUrl } from "../shared/url";

export interface FrameLike {
  location: { href: string; origin: string; ancestorOrigins?: ArrayLike<string> | DOMStringList };
  top: FrameLike | null;
}

export function frameAllowed(win: FrameLike): boolean {
  if (!isWebUrl(win.location.href)) return false;
  const origin = win.location.origin;
  if (origin === "null") return false; // sandboxed or opaque
  if (win.top === win || win.top === null) return true;
  try {
    // Chrome: every ancestor, not just the top, must be same-origin.
    const ancestors = win.location.ancestorOrigins;
    if (ancestors) {
      for (let i = 0; i < ancestors.length; i++) {
        const a = (ancestors as ArrayLike<string>)[i] ?? (ancestors as DOMStringList).item?.(i);
        if (a !== origin) return false;
      }
    }
    // Reading top.location.origin throws for a cross-origin top.
    return win.top.location.origin === origin;
  } catch {
    return false;
  }
}

export function isTopFrame(win: FrameLike): boolean {
  return win.top === win || win.top === null;
}
