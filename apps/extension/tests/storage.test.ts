import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { restrictStorage } from "../src/shared/api";

const src = join(__dirname, "..", "src");

describe("storage.local stays out of content scripts", () => {
  it("asks for trusted contexts only where the browser supports it", async () => {
    const setAccessLevel = vi.fn(async () => undefined);
    expect(await restrictStorage({ setAccessLevel })).toBe(true);
    expect(setAccessLevel).toHaveBeenCalledWith({ accessLevel: "TRUSTED_CONTEXTS" });
    // Firefox: no such API, nothing to do.
    expect(await restrictStorage({})).toBe(false);
    expect(await restrictStorage(undefined)).toBe(false);
    // A browser that refuses doesn't break the background.
    expect(await restrictStorage({ setAccessLevel: async () => Promise.reject(new Error("no")) })).toBe(false);
  });

  it("the background restricts it at startup", () => {
    const background = readFileSync(join(src, "background", "index.ts"), "utf8");
    expect(background).toMatch(/restrictStorage\(ext\.storage\.local/);
  });

  it("no content script reads storage itself", () => {
    for (const file of readdirSync(join(src, "content"))) {
      const text = readFileSync(join(src, "content", file), "utf8");
      expect(text, file).not.toMatch(/storage/i);
    }
  });
});
