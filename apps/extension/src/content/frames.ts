// The frame rule: HideOS only works in frames whose origin equals the
// top-level page's origin. Cross-origin iframes (ads, embeds, third-party
// widgets) get no icons, no fill and no capture. The background checks the
// same thing again from the browser's own sender info before handing out a
// password, so a frame can't talk its way past this.

import { isWebUrl } from "../shared/url";

export interface FrameLike {
  location: { href: string; origin: string; ancestorOrigins?: ArrayLike<string> | DOMStringList };
  top: FrameLike | null;
  parent?: FrameLike | null;
}

/** How many parents to walk before giving up; real pages nest far less. */
const MAX_NESTING = 64;

export function frameAllowed(win: FrameLike): boolean {
  if (!isWebUrl(win.location.href)) return false;
  const origin = win.location.origin;
  if (origin === "null") return false; // sandboxed or opaque
  if (win.top === win || win.top === null) return true;
  try {
    const ancestors = win.location.ancestorOrigins;
    if (ancestors) {
      // Chrome: every ancestor, not just the top, must be same-origin.
      for (let i = 0; i < ancestors.length; i++) {
        const a = (ancestors as ArrayLike<string>)[i] ?? (ancestors as DOMStringList).item?.(i);
        if (a !== origin) return false;
      }
    } else if (!ancestorsSameOrigin(win, origin)) {
      // Firefox has no ancestorOrigins: walk up the parents instead.
      return false;
    }
    // Reading top.location.origin throws for a cross-origin top.
    return win.top.location.origin === origin;
  } catch {
    return false;
  }
}

/**
 * Whether every ancestor of `win` up to the top has `origin`. Reading a
 * cross-origin parent's location throws, which counts as "no": the frame is
 * treated as cross-origin unless each ancestor is shown to be same-origin.
 */
function ancestorsSameOrigin(win: FrameLike, origin: string): boolean {
  let current = win;
  for (let depth = 0; depth < MAX_NESTING; depth++) {
    if (current.top === current || current.top === null) return true;
    let parent: FrameLike | null | undefined;
    try {
      parent = current.parent;
      if (!parent || parent === current || parent.location.origin !== origin) return false;
    } catch {
      return false;
    }
    current = parent;
  }
  return false;
}

export function isTopFrame(win: FrameLike): boolean {
  return win.top === win || win.top === null;
}
