import { describe, expect, it } from "vitest";
import { FrameRegistry } from "../src/background/frames";
import { frameAllowed, type FrameLike } from "../src/content/frames";
import { bareHost, displayHost, formatCode, isWebUrl, originOf, randomPairingCode, sameOrigin, siteKey } from "../src/shared/url";

describe("url helpers", () => {
  it("only http and https are web pages", () => {
    expect(isWebUrl("https://github.com/login")).toBe(true);
    expect(isWebUrl("http://localhost:3000/")).toBe(true);
    for (const u of ["chrome://settings", "about:blank", "file:///C:/x.html", "moz-extension://abc/popup.html", "javascript:alert(1)", "data:text/html,x", "", null, undefined, "not a url"]) {
      expect(isWebUrl(u), String(u)).toBe(false);
    }
  });

  it("origins and same-origin", () => {
    expect(originOf("https://GitHub.com:443/login?x=1")).toBe("https://github.com");
    expect(sameOrigin("https://github.com/a", "https://github.com/b")).toBe(true);
    expect(sameOrigin("https://github.com/", "http://github.com/")).toBe(false);
    expect(sameOrigin("https://github.com/", "https://gist.github.com/")).toBe(false);
    expect(sameOrigin("https://example.com/", "https://example.com:8443/")).toBe(false);
    expect(sameOrigin("about:blank", "about:blank")).toBe(false);
  });

  it("site keys: lower-case, www. stripped, explicit port kept", () => {
    expect(bareHost("WWW.Example.COM.")).toBe("example.com");
    expect(siteKey("https://www.GitHub.com/login")).toBe("github.com");
    expect(siteKey("http://localhost:3000/x")).toBe("localhost:3000");
    expect(siteKey("https://gist.github.com/")).toBe("gist.github.com");
    expect(siteKey("https://www2.example.com/")).toBe("www2.example.com");
    expect(siteKey("chrome://newtab")).toBeNull();
    expect(displayHost("ftp://x")).toBe("");
  });

  it("pairing codes: 6 digits, formatted with a space", () => {
    for (let i = 0; i < 200; i++) expect(randomPairingCode()).toMatch(/^\d{6}$/);
    expect(randomPairingCode((b) => ((b[0] = 7), b))).toBe("000007");
    expect(formatCode("482913")).toBe("482 913");
  });

  it("pairing codes reject biased draws", () => {
    let n = 0;
    const draws = [0xffff_ffff, 123];
    expect(randomPairingCode((b) => ((b[0] = draws[n++]!), b))).toBe("000123");
  });
});

function win(href: string, top?: FrameLike | "cross-origin", ancestors?: string[]): FrameLike {
  const origin = (() => {
    try {
      return new URL(href).origin;
    } catch {
      return "null";
    }
  })();
  const self: FrameLike = { location: { href, origin }, top: null };
  if (ancestors) self.location.ancestorOrigins = ancestors;
  if (top === undefined) self.top = self;
  else if (top === "cross-origin") {
    self.top = {
      get location(): FrameLike["location"] {
        throw new DOMException("Blocked a frame with origin from accessing a cross-origin frame.", "SecurityError");
      },
      top: null,
    } as FrameLike;
  } else self.top = top;
  return self;
}

describe("frame rule (same origin as the top page)", () => {
  const top = win("https://bank.example/login");

  it("top frame on a web page: allowed", () => {
    expect(frameAllowed(top)).toBe(true);
  });

  it("same-origin iframe: allowed", () => {
    expect(frameAllowed(win("https://bank.example/auth/frame", top, ["https://bank.example"]))).toBe(true);
  });

  it("cross-origin iframe (ad, widget): not allowed", () => {
    expect(frameAllowed(win("https://ads.example.net/slot", "cross-origin", ["https://bank.example"]))).toBe(false);
  });

  it("same origin as top but nested inside a cross-origin frame: not allowed", () => {
    expect(frameAllowed(win("https://bank.example/inner", top, ["https://evil.example", "https://bank.example"]))).toBe(false);
  });

  it("subdomain iframe is a different origin: not allowed", () => {
    expect(frameAllowed(win("https://login.bank.example/", "cross-origin"))).toBe(false);
  });

  describe("Firefox (no location.ancestorOrigins): walks up the parents", () => {
    const blocked = (): FrameLike =>
      ({
        get location(): FrameLike["location"] {
          throw new DOMException("cross-origin", "SecurityError");
        },
        top: null,
      }) as FrameLike;
    /** A frame at `href` whose parent chain is `parents` (nearest first), ending at `topWin`. */
    const nested = (href: string, parents: FrameLike[], topWin: FrameLike): FrameLike => {
      const self = win(href, topWin);
      let child = self;
      for (const p of parents) {
        child.parent = p;
        child = p;
      }
      child.parent = topWin;
      return self;
    };
    const sameTop = win("https://bank.example/login");

    it("same-origin all the way up: allowed", () => {
      const middle = win("https://bank.example/outer", sameTop);
      expect(frameAllowed(nested("https://bank.example/inner", [middle], sameTop))).toBe(true);
      expect(frameAllowed(nested("https://bank.example/frame", [], sameTop))).toBe(true);
    });

    it("a cross-origin frame in between: not allowed, though the top is same-origin", () => {
      const middle = blocked();
      expect(frameAllowed(nested("https://bank.example/inner", [middle], sameTop))).toBe(false);
      const readable = win("https://evil.example/", sameTop);
      expect(frameAllowed(nested("https://bank.example/inner", [readable], sameTop))).toBe(false);
    });

    it("no way to reach the parent: not allowed", () => {
      const orphan = win("https://bank.example/inner", sameTop);
      expect(orphan.parent).toBeUndefined();
      expect(frameAllowed(orphan)).toBe(false);
    });
  });

  it("sandboxed / opaque-origin and non-web frames: not allowed", () => {
    const sandboxed: FrameLike = { location: { href: "https://bank.example/x", origin: "null" }, top };
    expect(frameAllowed(sandboxed)).toBe(false);
    expect(frameAllowed(win("about:srcdoc", top))).toBe(false);
    expect(frameAllowed(win("about:blank"))).toBe(false);
  });
});

describe("frame registry (where the popup / shortcut fill goes)", () => {
  it("prefers the focused login frame, then the top frame, and never a cross-origin one", () => {
    const r = new FrameRegistry();
    const tab = "https://site.example/login";
    r.update(1, 0, tab, true, false, 100);
    r.update(1, 5, "https://site.example/embedded", true, false, 100);
    r.update(1, 9, "https://evil.example/", true, true, 500);
    r.update(1, 3, "https://site.example/nologin", false, true, 600);
    expect(r.candidates(1, tab)).toEqual([0, 5]);
    r.update(1, 5, "https://site.example/embedded", true, true, 200);
    expect(r.candidates(1, tab)).toEqual([5, 0]);
  });

  it("a new top document clears frames of other origins; closing the tab clears all", () => {
    const r = new FrameRegistry();
    r.update(2, 0, "https://a.example/", true, false);
    r.update(2, 4, "https://a.example/f", true, false);
    r.update(2, 0, "https://b.example/", true, false);
    expect(r.candidates(2, "https://b.example/")).toEqual([0]);
    r.forgetTab(2);
    expect(r.candidates(2, "https://b.example/")).toEqual([]);
  });
});
