// @vitest-environment node
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
// @ts-expect-error plain .mjs tool without types
import { manifest } from "../tools/manifest.mjs";

/** Chrome's extension ID: SHA-256 of the DER public key, first 32 hex digits mapped 0-f -> a-p. */
function chromeId(keyB64: string): string {
  const hex = createHash("sha256").update(Buffer.from(keyB64, "base64")).digest("hex").slice(0, 32);
  return [...hex].map((c) => String.fromCharCode(97 + Number.parseInt(c, 16))).join("");
}

describe("manifests", () => {
  it("Chrome: the key gives the fixed ID the native host allows", () => {
    const m = manifest("chrome");
    expect(chromeId(m.key)).toBe("meiillcoaphofhdnfondgggbngckghog");
    expect(m.manifest_version).toBe(3);
    expect(m.background).toEqual({ service_worker: "background.js" });
    expect(m.permissions).toEqual(["nativeMessaging", "storage", "activeTab", "scripting"]);
    expect(m.permissions).not.toContain("tabs");
  });

  it("Firefox: event-page background, gecko id, no key, no scripting", () => {
    const m = manifest("firefox");
    expect(m.key).toBeUndefined();
    expect(m.background).toEqual({ scripts: ["background.js"] });
    expect(m.browser_specific_settings.gecko.id).toBe("hideos@omar0alaa.github.io");
    expect(m.permissions).toEqual(["nativeMessaging", "storage", "activeTab"]);
  });

  it("both: content script on all http(s) frames and the Ctrl+Shift+L command", () => {
    for (const t of ["chrome", "firefox"]) {
      const m = manifest(t);
      expect(m.content_scripts[0]).toMatchObject({ matches: ["http://*/*", "https://*/*"], all_frames: true });
      expect(m.host_permissions).toEqual(["http://*/*", "https://*/*"]);
      expect(m.commands["fill-login"].suggested_key.default).toBe("Ctrl+Shift+L");
      expect(m.web_accessible_resources).toBeUndefined();
    }
  });

  it("both: the passkey scripts run before the page's, one of them in the page's world", () => {
    for (const t of ["chrome", "firefox"]) {
      const m = manifest(t);
      const scripts = m.content_scripts as { js: string[]; run_at: string; world?: string; all_frames: boolean }[];
      expect(scripts.find((s) => s.js.includes("passkeys.js"))).toMatchObject({ run_at: "document_start", all_frames: true });
      expect(scripts.find((s) => s.js.includes("passkeys.js"))!.world).toBeUndefined();
      expect(scripts.find((s) => s.js.includes("webauthn.js"))).toMatchObject({ run_at: "document_start", world: "MAIN", all_frames: true });
    }
    // "world": "MAIN" needs Chrome 111 and Firefox 128.
    expect(Number(manifest("chrome").minimum_chrome_version)).toBeGreaterThanOrEqual(111);
    expect(Number.parseFloat(manifest("firefox").browser_specific_settings.gecko.strict_min_version)).toBeGreaterThanOrEqual(128);
  });
});
