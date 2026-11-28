// Clickjacking guard for the inline icon and menu. A page can paint its own
// opaque element over our UI and let clicks fall through to it with
// `pointer-events: none`, so the user picks a login they can't see. Hit
// testing alone misses such an element (elementsFromPoint skips it), so the
// guard also refuses when anything could paint above our host at all:
//
//   - hit testing at the centre and near each corner must find our host first;
//   - no element may follow our host at the end of <html>: at the same
//     (maximum) z-index, later elements paint on top;
//   - nothing in the top layer (modal dialogs, open popovers, fullscreen)
//     may overlap, since the top layer paints above every z-index.

interface Rect {
  left: number;
  top: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
}

/** Elements after our host this guard looks at before refusing outright. */
const MAX_FOLLOWING = 2000;

/**
 * Where to hit-test a rectangle: its centre and a point near each corner,
 * far enough in to land inside rounded corners.
 */
export function probePoints(r: Rect): [number, number][] {
  const inset = Math.max(4, Math.min(r.width, r.height) * 0.15);
  const x0 = r.left + Math.min(inset, r.width / 2);
  const x1 = r.right - Math.min(inset, r.width / 2);
  const y0 = r.top + Math.min(inset, r.height / 2);
  const y1 = r.bottom - Math.min(inset, r.height / 2);
  return [
    [r.left + r.width / 2, r.top + r.height / 2],
    [x0, y0],
    [x1, y0],
    [x0, y1],
    [x1, y1],
  ];
}

function overlaps(a: Rect, b: Rect): boolean {
  return a.width > 0 && a.height > 0 && a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;
}

/** Elements in the top layer, where the browser can tell. */
function topLayer(doc: Document): Element[] {
  const found: Element[] = [];
  for (const selector of [":modal", ":popover-open"]) {
    try {
      found.push(...doc.querySelectorAll(selector));
    } catch {
      // selector not supported by this engine
    }
  }
  if (doc.fullscreenElement) found.push(doc.fullscreenElement);
  return found;
}

/**
 * The whole check before acting on a click in our UI: the page must not have
 * made our host invisible (opacity / filter / clip / mask on <html> or the
 * host), moved it down the stack, or put anything of its own over `target`,
 * even an element that lets clicks through. `host` hangs off <html> with
 * `position: fixed` and the top z-index.
 */
export function uiIntact(win: Window, doc: Document, host: HTMLElement | null, target: Element): boolean {
  if (doc.visibilityState === "hidden" || !host || !host.isConnected) return false;
  // The host hangs off <html>, so only <html> and the host itself can fade it.
  // (Colour filters such as dark-mode inverters are fine; fading/blurring isn't.)
  for (const el of [doc.documentElement, host]) {
    const s = win.getComputedStyle(el);
    if (Number.parseFloat(s.opacity) < 0.9 || /opacity|blur/.test(s.filter ?? "") || s.visibility === "hidden") return false;
    const mask = s.maskImage || (s as CSSStyleDeclaration & { webkitMaskImage?: string }).webkitMaskImage;
    if ((s.clipPath && s.clipPath !== "none") || (mask && mask !== "none")) return false;
  }
  const hostStyle = win.getComputedStyle(host);
  if (hostStyle.position !== "fixed" || hostStyle.zIndex !== "2147483647") return false;
  return !pageCovers(doc, host, target.getBoundingClientRect());
}

/** Whether anything but `host` paints over `rect` (viewport coordinates). */
export function pageCovers(doc: Document, host: Element, rect: Rect): boolean {
  if (rect.width <= 0 || rect.height <= 0) return true;
  if (typeof doc.elementsFromPoint === "function") {
    for (const [x, y] of probePoints(rect)) {
      if (doc.elementsFromPoint(x, y)[0] !== host) return true;
    }
  }
  let seen = 0;
  for (let n = host.nextElementSibling; n; n = n.nextElementSibling) {
    for (const el of [n, ...n.querySelectorAll("*")]) {
      if (++seen > MAX_FOLLOWING) return true;
      if (overlaps(el.getBoundingClientRect(), rect)) return true;
    }
  }
  for (const el of topLayer(doc)) {
    if (el === host || host.contains(el)) continue;
    if (overlaps(el.getBoundingClientRect(), rect)) return true;
  }
  return false;
}
