// @vitest-environment node
// The mock host speaks real native-messaging framing over a child process's
// stdio. These tests check the framing and every op, and run the background's
// NativeClient + Controller against it end to end.

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Controller, type KeyValueStore } from "../src/background/controller";
import { NativeClient, type PortLike } from "../src/background/native";
// @ts-expect-error plain .mjs tool without types
import { encode, matches } from "../tools/mock-host.mjs";

const HOST = join(__dirname, "../tools/mock-host.mjs");
let dir: string;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "hideos-mock-"));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** A PortLike over a spawned host: what the browser does for connectNative. */
class ProcessPort implements PortLike {
  child: ChildProcessWithoutNullStreams;
  error: { message: string } | null = null;
  private onMsg: ((m: unknown) => void)[] = [];
  private onDisc: ((p: PortLike) => void)[] = [];
  private buf = Buffer.alloc(0);
  onMessage = { addListener: (f: (m: unknown) => void) => void this.onMsg.push(f) };
  onDisconnect = { addListener: (f: (p: PortLike) => void) => void this.onDisc.push(f) };

  constructor(env: Record<string, string>) {
    this.child = spawn(process.execPath, [HOST, "chrome-extension://meiillcoaphofhdnfondgggbngckghog/"], {
      env: { ...process.env, HIDEOS_MOCK_STATE: join(dir, "state.json"), HIDEOS_MOCK_PAIR_DELAY_MS: "30", ...env },
    });
    this.child.stdout.on("data", (chunk: Buffer) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      while (this.buf.length >= 4) {
        const len = this.buf.readUInt32LE(0);
        if (this.buf.length < 4 + len) break;
        const msg = JSON.parse(this.buf.subarray(4, 4 + len).toString("utf8"));
        this.buf = this.buf.subarray(4 + len);
        for (const f of this.onMsg) f(msg);
      }
    });
    this.child.on("exit", () => {
      this.error = { message: "Native host has exited." };
      for (const f of this.onDisc) f(this);
    });
  }
  postMessage(m: unknown): void {
    this.child.stdin.write(encode(m));
  }
  disconnect(): void {
    this.child.stdin.end();
  }
}

function setup(env: Record<string, string> = {}) {
  const ports: ProcessPort[] = [];
  const client = new NativeClient({
    connect: () => {
      const p = new ProcessPort(env);
      ports.push(p);
      return p;
    },
    timeoutMs: 5000,
    pairTimeoutMs: 5000,
    idleMs: 0,
  });
  return { client, ports, close: () => ports.forEach((p) => p.child.kill()) };
}

describe("mock host matching rules (docs: which logins match a page)", () => {
  it("follows the documented rules", () => {
    expect(matches("https://github.com", "https://github.com/login")).toBe(true);
    expect(matches("https://github.com", "https://www.github.com/")).toBe(true);
    expect(matches("https://github.com", "https://gist.github.com/")).toBe(true);
    expect(matches("https://a.example.com", "https://b.example.com/")).toBe(false);
    expect(matches("https://github.com", "https://github.com.evil.io/")).toBe(false);
    expect(matches("https://github.com", "http://github.com/")).toBe(false); // no downgrade
    expect(matches("http://localhost:3000", "http://localhost:3000/x")).toBe(true);
    expect(matches("http://localhost:3000", "http://localhost:3001/")).toBe(false);
    expect(matches("https://example.com:8443", "https://example.com/")).toBe(false);
  });
});

describe("mock host over real framing", () => {
  it("implements every op; pairing on its own port doesn't hold up the main one", { timeout: 20_000 }, async () => {
    const { client, close } = setup();
    const pairSide = setup({ HIDEOS_MOCK_PAIR_DELAY_MS: "400" });
    try {
      const hello0 = await client.request({ type: "hello" }, null);
      expect(hello0).toMatchObject({ paired: false, unlocked: true, enabled: true });

      // Like the real host, the mock answers one request at a time per port.
      // The background therefore sends `pair` on a second port.
      const order: string[] = [];
      const pairing = pairSide.client.request({ type: "pair", browserName: "Chrome", code: "123456" }, null).then((r) => (order.push("pair"), r));
      await client.request({ type: "hello" }, null).then(() => order.push("hello"));
      const { token } = await pairing;
      expect(order).toEqual(["hello", "pair"]);
      expect(typeof token).toBe("string");

      await expect(client.request({ type: "hello" }, token)).resolves.toMatchObject({ paired: true });
      await expect(client.request({ type: "list", url: "https://github.com/" }, "bogus")).rejects.toMatchObject({ code: "unpaired" });

      const { logins } = await client.request({ type: "list", url: "https://gist.github.com/" }, token);
      expect(logins.map((l) => l.id)).toEqual(["gh-1", "gh-2"]);
      expect(JSON.stringify(logins)).not.toContain("password");

      const fill = await client.request({ type: "fill", url: "https://github.com/login", id: "gh-1" }, token);
      expect(fill.username).toBe("omar0alaa");
      expect(fill.totp).toMatch(/^\d{6}$/);
      await expect(client.request({ type: "fill", url: "https://example.com/", id: "gh-1" }, token)).rejects.toMatchObject({ code: "mismatch" });
      await expect(client.request({ type: "fill", url: "https://github.com/", id: "nope" }, token)).rejects.toMatchObject({ code: "not_found" });

      const url = "https://new.example.org/login";
      await expect(client.request({ type: "check_save", url, username: "me", password: "a" }, token)).resolves.toEqual({ status: "new" });
      const saved = await client.request({ type: "save", url, username: "me", password: "a", title: "New" }, token);
      expect(saved.outcome).toBe("created");
      await expect(client.request({ type: "check_save", url, username: "me", password: "a" }, token)).resolves.toMatchObject({ status: "same" });
      await expect(client.request({ type: "check_save", url, username: "me", password: "b" }, token)).resolves.toEqual({ status: "changed", id: saved.id });
      await expect(client.request({ type: "save", url, username: "me", password: "b", id: saved.id }, token)).resolves.toEqual({ id: saved.id, outcome: "updated" });

      // 0.10: the code goes to the clipboard, not here; cards and identities.
      await expect(client.request({ type: "fill", url: "https://github.com/", id: "gh-1", copyTotp: true }, token)).resolves.toMatchObject({ totp: null, totpCopied: true });
      await expect(client.request({ type: "totp", url: "https://github.com/", id: "gh-1" }, token)).resolves.toMatchObject({ code: expect.stringMatching(/^\d{6}$/) });
      const { cards } = await client.request({ type: "card_list", url: "https://shop.example/" }, token);
      expect(cards[0]).toEqual({ id: "card-1", brand: "visa", last4: "4242", holder: "Omar Khater", needsApproval: false });
      expect(JSON.stringify(cards)).not.toContain("4242424242424242");
      await expect(client.request({ type: "card_fill", url: "http://shop.example/", id: "card-1" }, token)).rejects.toMatchObject({ code: "invalid" });
      const card = await client.request({ type: "card_fill", url: "https://shop.example/", id: "card-1" }, token);
      expect(card).toEqual({ holder: "Omar Khater", number: "4242424242424242", expiry: "04/29", cvv: "123", brand: "visa" });
      const { identities } = await client.request({ type: "identity_list", url: "https://shop.example/" }, token);
      const home = await client.request({ type: "identity_fill", url: "https://shop.example/", id: identities[0]!.id }, token);
      expect(home.city).toBe("Riyadh");

      const { password } = await client.request({ type: "generate", length: 32 }, token);
      expect(password).toHaveLength(32);
      await expect(client.request({ type: "open_app" }, null)).resolves.toEqual({});
      await expect(client.request({ type: "unpair" }, token)).resolves.toEqual({});
      await expect(client.request({ type: "hello" }, token)).resolves.toMatchObject({ paired: false });
    } finally {
      close();
      pairSide.close();
    }
  });

  it("locked / disabled / app not running switches", { timeout: 20_000 }, async () => {
    for (const [env, code] of [
      [{ HIDEOS_MOCK_LOCKED: "1" }, "locked"],
      [{ HIDEOS_MOCK_DISABLED: "1" }, "disabled"],
      [{ HIDEOS_MOCK_APP_DOWN: "1" }, "app_not_running"],
    ] as const) {
      const { client, close } = setup({ ...env, HIDEOS_MOCK_STATE: join(dir, `${code}.json`) });
      try {
        const { token } = code === "locked" ? await client.request({ type: "pair", browserName: "Firefox", code: "000000" }, null) : { token: "x" };
        await expect(client.request({ type: "list", url: "https://github.com/" }, token)).rejects.toMatchObject({ code });
      } finally {
        close();
      }
    }
  });

  it("end to end: controller pairs, lists, and the save flow works", { timeout: 20_000 }, async () => {
    const { client, ports, close } = setup({ HIDEOS_MOCK_STATE: join(dir, "e2e.json") });
    const mem = new Map<string, unknown>();
    const store: KeyValueStore = {
      get: async (k) => mem.get(k),
      set: async (k, v) => void mem.set(k, v),
      remove: async (k) => void mem.delete(k),
    };
    const controller = new Controller({ request: (op, token) => client.request(op, token), store, browserName: () => "Edge" });
    try {
      expect(await controller.refresh()).toEqual({ kind: "unpaired" });
      expect(await controller.startPairing().done).toEqual({ kind: "unlocked", appVersion: "0.10.0-mock" });
      expect(await controller.features()).toEqual({ totp: true, cards: true, identities: true });
      const { logins } = await controller.call({ type: "list", url: "https://the-internet.herokuapp.com/login" });
      expect(logins[0]?.username).toBe("tomsmith");

      const info = await controller.capture(1, "https://the-internet.herokuapp.com/login", "tomsmith", "changed!");
      expect(info).toEqual({ kind: "changed", username: "tomsmith", host: "the-internet.herokuapp.com" });
      expect(await controller.resolveBar(1, "save")).toEqual({ id: "hk-1", outcome: "updated" });
      expect(await controller.capture(1, "https://the-internet.herokuapp.com/login", "tomsmith", "changed!")).toBeNull(); // now "same"

      // The host dies; the next request starts a fresh one.
      ports[0]!.child.kill();
      await new Promise((r) => setTimeout(r, 200));
      expect((await controller.refresh()).kind).toBe("unlocked");
      expect(ports).toHaveLength(2);
    } finally {
      close();
    }
  });
});
