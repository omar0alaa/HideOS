// "Only visible fields": what counts as visible. Honeypot fields (hidden with
// display:none, zero size, off-screen, transparent, clipped, aria-hidden and
// out of the tab order) must never be detected, filled or captured.
//
// Real browsers have layout, so the bounding box is the main test. jsdom (the
// test environment) has none and reports every box as 0x0, so tests switch the
// layout checks off and rely on the style checks, which run in both.

let layoutAvailable = true;

/** Tests call this with false; jsdom has no layout. */
export function setLayoutAvailable(value: boolean): void {
  layoutAvailable = value;
}

const OFFSCREEN_PX = -1000;
const MAX_ANCESTORS = 12;

function px(value: string): number | null {
  const m = /^(-?\d+(?:\.\d+)?)px$/.exec(value.trim());
  return m ? Number(m[1]) : null;
}

export function isVisible(el: Element): boolean {
  if (!el.isConnected) return false;
  if (el instanceof HTMLInputElement && el.type === "hidden") return false;
  if ((el as HTMLElement).hidden) return false;
  if (el.getAttribute("aria-hidden") === "true" && (el as HTMLElement).tabIndex < 0) return false;

  const win = el.ownerDocument.defaultView;
  if (!win) return false;

  const own = win.getComputedStyle(el);
  if (own.visibility === "hidden" || own.visibility === "collapse") return false;
  const w = px(own.width);
  const h = px(own.height);
  if ((w !== null && w < 2) || (h !== null && h < 2)) return false;
  if (/^rect\(\s*0(px)?[\s,]+0(px)?[\s,]+0(px)?[\s,]+0(px)?\s*\)$/.test(own.clip)) return false;
  if (/inset\(\s*50%/.test(own.clipPath)) return false;

  let opacity = 1;
  let node: Element | null = el;
  for (let i = 0; node && i < MAX_ANCESTORS; i++, node = node.parentElement) {
    const style = node === el ? own : win.getComputedStyle(node);
    if (style.display === "none") return false;
    if (node !== el && (node as HTMLElement).hidden) return false;
    const o = Number.parseFloat(style.opacity);
    if (!Number.isNaN(o)) opacity *= o;
    if (style.position === "absolute" || style.position === "fixed") {
      const left = px(style.left);
      const top = px(style.top);
      if ((left !== null && left <= OFFSCREEN_PX) || (top !== null && top <= OFFSCREEN_PX)) return false;
    }
    if (px(style.textIndent) !== null && px(style.textIndent)! <= -1000 && node === el) return false;
  }
  if (opacity < 0.05) return false;

  if (layoutAvailable) {
    const rect = el.getBoundingClientRect();
    if (rect.width < 4 || rect.height < 4) return false;
    // Boxes entirely above or left of the page can never be scrolled to.
    if (rect.right + win.scrollX <= 0 || rect.bottom + win.scrollY <= 0) return false;
  }
  return true;
}

/**
 * The stricter test before a card, an identity or a generated password goes
 * into a field: visible as above, enabled and editable, and (with layout)
 * not cut off by an ancestor that hides its overflow, nor placed beyond the
 * page's scrollable area. A page mustn't be able to collect a card through
 * fields the user can't see.
 */
export function isFillable(el: Element): boolean {
  if (!isVisible(el)) return false;
  const f = el as HTMLInputElement;
  if (f.disabled || f.readOnly) return false;
  if (!layoutAvailable) return true;
  const win = el.ownerDocument.defaultView!;
  const rect = el.getBoundingClientRect();
  const page = el.ownerDocument.documentElement;
  const width = Math.max(page.scrollWidth, win.innerWidth);
  const height = Math.max(page.scrollHeight, win.innerHeight);
  if (rect.left + win.scrollX >= width || rect.top + win.scrollY >= height) return false;
  let node = el.parentElement;
  for (let i = 0; node && node !== page && i < MAX_ANCESTORS; i++, node = node.parentElement) {
    const s = win.getComputedStyle(node);
    if (!/hidden|clip/.test(`${s.overflowX} ${s.overflowY}`)) continue;
    const box = node.getBoundingClientRect();
    const visibleWidth = Math.min(rect.right, box.right) - Math.max(rect.left, box.left);
    const visibleHeight = Math.min(rect.bottom, box.bottom) - Math.max(rect.top, box.top);
    if (visibleWidth < 4 || visibleHeight < 4) return false;
  }
  return true;
}
