import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { pageCovers, probePoints } from "../src/content/clickguard";

// jsdom has no layout: rectangles and hit testing are stubbed per test.
function rect(left: number, top: number, width: number, height: number): DOMRect {
  return { left, top, width, height, right: left + width, bottom: top + height, x: left, y: top, toJSON: () => ({}) } as DOMRect;
}

const ICON = rect(100, 100, 22, 22);
let host: HTMLElement;
let hits: (x: number, y: number) => Element[];

beforeEach(() => {
  document.body.innerHTML = `<form><input name="password" type="password"></form>`;
  host = document.createElement("hideos-overlay");
  document.documentElement.append(host);
  hits = () => [host, document.body, document.documentElement];
  (document as { elementsFromPoint?: unknown }).elementsFromPoint = (x: number, y: number) => hits(x, y);
});

afterEach(() => {
  host.remove();
  for (const el of [...document.documentElement.children]) if (el !== document.head && el !== document.body) el.remove();
  delete (document as { elementsFromPoint?: unknown }).elementsFromPoint;
  vi.restoreAllMocks();
});

function placed(el: Element, r: DOMRect): Element {
  vi.spyOn(el, "getBoundingClientRect").mockReturnValue(r);
  return el;
}

describe("clickjacking guard", () => {
  it("probes the centre and inside each corner", () => {
    const points = probePoints(ICON);
    expect(points).toHaveLength(5);
    expect(points[0]).toEqual([111, 111]);
    for (const [x, y] of points) {
      expect(x).toBeGreaterThan(ICON.left);
      expect(x).toBeLessThan(ICON.right);
      expect(y).toBeGreaterThan(ICON.top);
      expect(y).toBeLessThan(ICON.bottom);
    }
  });

  it("our host on top everywhere, nothing after it: the click is fine", () => {
    expect(pageCovers(document, host, ICON)).toBe(false);
  });

  it("an element hit-tested above us at any probe point is refused", () => {
    const overlay = document.createElement("div");
    hits = (x, y) => (x > 115 && y > 115 ? [overlay, host] : [host]);
    expect(pageCovers(document, host, ICON)).toBe(true);
  });

  it("a click-through overlay (pointer-events: none) placed after our host is refused", () => {
    // Hit testing skips it, so it never shows up in elementsFromPoint.
    const overlay = document.createElement("div");
    overlay.style.pointerEvents = "none";
    document.documentElement.append(placed(overlay, rect(0, 0, 1000, 1000)));
    expect(pageCovers(document, host, ICON)).toBe(true);
  });

  it("a click-through overlay nested inside a later element is refused too", () => {
    const wrapper = document.createElement("div");
    const inner = document.createElement("div");
    wrapper.append(inner);
    placed(wrapper, rect(0, 0, 0, 0));
    placed(inner, rect(90, 90, 50, 50));
    document.documentElement.append(wrapper);
    expect(pageCovers(document, host, ICON)).toBe(true);
  });

  it("later elements elsewhere on the page, or with no size, are fine", () => {
    const away = document.createElement("div");
    document.documentElement.append(placed(away, rect(500, 500, 40, 40)));
    const hidden = document.createElement("div");
    document.documentElement.append(placed(hidden, rect(0, 0, 0, 0)));
    expect(pageCovers(document, host, ICON)).toBe(false);
  });

  it("the top layer (a modal dialog) over the icon is refused", () => {
    const dialog = document.createElement("dialog");
    document.body.append(placed(dialog, rect(0, 0, 800, 600)));
    const realQuery = document.querySelectorAll.bind(document);
    vi.spyOn(document, "querySelectorAll").mockImplementation(((selector: string) =>
      selector === ":modal" ? ([dialog] as unknown as NodeListOf<Element>) : realQuery(selector)) as typeof document.querySelectorAll);
    expect(pageCovers(document, host, ICON)).toBe(true);
  });

  it("a fullscreen element over the icon is refused", () => {
    const video = document.createElement("video");
    document.body.append(placed(video, rect(0, 0, 800, 600)));
    // jsdom has no Fullscreen API.
    Object.defineProperty(document, "fullscreenElement", { configurable: true, get: () => video });
    try {
      expect(pageCovers(document, host, ICON)).toBe(true);
    } finally {
      delete (document as { fullscreenElement?: unknown }).fullscreenElement;
    }
  });

  it("an icon with no size (hidden or detached) is refused", () => {
    expect(pageCovers(document, host, rect(0, 0, 0, 0))).toBe(true);
  });
});
