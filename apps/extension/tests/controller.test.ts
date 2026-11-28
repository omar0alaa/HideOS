import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CAPTURE_TTL_MS, Controller, LAST_FILLED_TTL_MS, NEVER_KEY, TOKEN_KEY, type KeyValueStore } from "../src/background/controller";
import type { Status } from "../src/shared/messages";
import { HideError, NOT_PAIRED_MESSAGE, type Op } from "../src/shared/protocol";

type Handler = (op: Op, token: string | null) => unknown;

class MemoryStore implements KeyValueStore {
  data = new Map<string, unknown>();
  async get(k: string) {
    return this.data.get(k);
  }
  async set(k: string, v: unknown) {
    this.data.set(k, v);
  }
  async remove(k: string) {
    this.data.delete(k);
  }
}

let store: MemoryStore;
let calls: { op: Op; token: string | null }[];
let handler: Handler;
let statuses: Status[];
let gone: number[];
let controller: Controller;

function make(): Controller {
  return new Controller({
    request: (async (op: Op, token: string | null) => {
      calls.push({ op, token });
      return handler(op, token);
    }) as never,
    store,
    browserName: () => "Chrome",
    randomCode: () => "482913",
    onStatus: (s) => statuses.push(s),
    onCaptureGone: (t) => gone.push(t),
  });
}

const hello = (h: Partial<{ paired: boolean; unlocked: boolean; enabled: boolean }>) => ({
  paired: true,
  unlocked: true,
  enabled: true,
  appVersion: "0.8.0",
  ...h,
});

beforeEach(() => {
  store = new MemoryStore();
  calls = [];
  statuses = [];
  gone = [];
  handler = () => {
    throw new Error("unexpected request");
  };
  controller = make();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("status state machine", () => {
  it("no token: hello says not paired -> unpaired", async () => {
    handler = () => hello({ paired: false });
    expect(await controller.refresh()).toEqual({ kind: "unpaired" });
    expect(calls[0]).toEqual({ op: { type: "hello" }, token: null });
  });

  it("paired and unlocked / locked / disabled", async () => {
    store.data.set(TOKEN_KEY, "tok");
    handler = () => hello({});
    expect(await controller.refresh()).toEqual({ kind: "unlocked", appVersion: "0.8.0" });
    expect(calls[0]!.token).toBe("tok");
    handler = () => hello({ unlocked: false });
    expect(await controller.refresh()).toEqual({ kind: "locked" });
    handler = () => hello({ enabled: false });
    expect(await controller.refresh()).toEqual({ kind: "disabled" });
  });

  it("a token the app no longer knows (revoked) is deleted", async () => {
    store.data.set(TOKEN_KEY, "revoked");
    handler = () => hello({ paired: false });
    expect(await controller.refresh()).toEqual({ kind: "unpaired" });
    expect(store.data.has(TOKEN_KEY)).toBe(false);
  });

  it("app not running / host missing", async () => {
    handler = () => {
      throw new HideError("app_not_running", "HideOS isn't running.");
    };
    expect(await controller.refresh()).toEqual({ kind: "app_not_running", hostMissing: false });
    handler = () => {
      throw new HideError("app_not_running", "not installed", "host_missing");
    };
    expect(await controller.refresh()).toEqual({ kind: "app_not_running", hostMissing: true });
  });

  it("concurrent refreshes share one hello", async () => {
    handler = () => hello({ paired: false });
    await Promise.all([controller.refresh(), controller.refresh(), controller.refresh()]);
    expect(calls).toHaveLength(1);
  });

  it("errors from ops move the state: locked, unpaired (token dropped), disabled", async () => {
    store.data.set(TOKEN_KEY, "tok");
    handler = () => {
      throw new HideError("locked", "HideOS is locked.");
    };
    await expect(controller.call({ type: "list", url: "https://github.com/" })).rejects.toMatchObject({ code: "locked" });
    expect(controller.status).toEqual({ kind: "locked" });

    handler = () => {
      throw new HideError("unpaired", NOT_PAIRED_MESSAGE);
    };
    await expect(controller.call({ type: "list", url: "https://github.com/" })).rejects.toMatchObject({ code: "unpaired" });
    expect(controller.status).toEqual({ kind: "unpaired" });
    expect(store.data.has(TOKEN_KEY)).toBe(false);
  });

  it("a pairing that failed HideOS's checks says why on the pairing screen", async () => {
    const why = "This pairing belongs to chrome.exe, which didn't send this request. Pair this browser again.";
    store.data.set(TOKEN_KEY, "tok");
    handler = () => {
      throw new HideError("unpaired", why);
    };
    await expect(controller.call({ type: "fill", url: "https://github.com/", id: "x" })).rejects.toMatchObject({ code: "unpaired" });
    expect(controller.status).toEqual({ kind: "unpaired", lastError: why });
    expect(store.data.has(TOKEN_KEY)).toBe(false);

    // The same from hello, when the popup opens.
    store.data.set(TOKEN_KEY, "tok");
    controller = make();
    handler = () => ({ ...hello({ paired: false }), problem: why });
    expect(await controller.refresh()).toEqual({ kind: "unpaired", lastError: why });
    expect(store.data.has(TOKEN_KEY)).toBe(false);
    // Without a token there's nothing to explain.
    handler = () => ({ ...hello({ paired: false }), problem: why });
    expect(await controller.refresh()).toEqual({ kind: "unpaired" });
  });

  it("a rate-limited pairing shows the app's message", async () => {
    handler = () => {
      throw new HideError("rate_limited", "Too many pairing requests. Wait a minute and try again.");
    };
    expect(await controller.startPairing().done).toEqual({
      kind: "unpaired",
      lastError: "Too many pairing requests. Wait a minute and try again.",
    });
  });

  it("token ops without a token fail locally as unpaired, without asking the app", async () => {
    await expect(controller.call({ type: "fill", url: "https://github.com/", id: "1" })).rejects.toMatchObject({ code: "unpaired" });
    expect(calls).toHaveLength(0);
    expect(controller.status.kind).toBe("unpaired");
  });

  it("a successful list proves unlocked", async () => {
    store.data.set(TOKEN_KEY, "tok");
    handler = () => ({ logins: [] });
    await controller.call({ type: "list", url: "https://github.com/" });
    expect(controller.status.kind).toBe("unlocked");
  });
});

describe("pairing", () => {
  it("shows the code, sends pair, stores the token and lands on unlocked", async () => {
    let approve!: (v: unknown) => void;
    handler = (op) => (op.type === "pair" ? new Promise((r) => (approve = r)) : hello({}));
    const { code, done } = controller.startPairing();
    expect(code).toBe("482913");
    expect(controller.status).toEqual({ kind: "pairing", code: "482913" });
    expect(calls[0]).toEqual({ op: { type: "pair", browserName: "Chrome", code: "482913" }, token: null });

    // Refresh while pairing doesn't send hello (the host may be busy with pair).
    await controller.refresh();
    expect(calls).toHaveLength(1);

    approve({ token: "new-token" });
    expect(await done).toEqual({ kind: "unlocked", appVersion: "0.8.0" });
    expect(store.data.get(TOKEN_KEY)).toBe("new-token");
    expect(calls[1]).toEqual({ op: { type: "hello" }, token: "new-token" });
    expect(statuses.map((s) => s.kind)).toEqual(["pairing", "unlocked"]);
  });

  it("denied and timed-out pairing go back to unpaired with a message", async () => {
    handler = () => {
      throw new HideError("denied", "Denied.");
    };
    expect(await controller.startPairing().done).toEqual({ kind: "unpaired", lastError: "Pairing was denied in HideOS." });
    handler = () => {
      throw new HideError("timeout", "Too slow.");
    };
    expect((await controller.startPairing().done).kind).toBe("unpaired");
    expect(store.data.has(TOKEN_KEY)).toBe(false);
  });

  it("cancel returns to unpaired; an approval that still arrives is kept, not orphaned", async () => {
    let approve!: (v: unknown) => void;
    handler = (op) => (op.type === "pair" ? new Promise((r) => (approve = r)) : hello({ unlocked: false }));
    const { done } = controller.startPairing();
    controller.cancelPairing();
    expect(controller.status).toEqual({ kind: "unpaired" });
    approve({ token: "late" });
    expect(await done).toEqual({ kind: "locked" });
    expect(store.data.get(TOKEN_KEY)).toBe("late");
  });

  it("cancel withdraws the request in the app with the same code", async () => {
    handler = (op) => (op.type === "pair" ? new Promise(() => {}) : {});
    const { code } = controller.startPairing();
    controller.cancelPairing();
    expect(calls.find((c) => c.op.type === "pair_cancel")).toEqual({ op: { type: "pair_cancel", code }, token: null });
    // Cancelling again (screen already hidden) sends nothing more.
    controller.cancelPairing();
    expect(calls.filter((c) => c.op.type === "pair_cancel")).toHaveLength(1);
  });

  it("Pair again after Cancel shows the same code instead of a second request the app would deny", async () => {
    let approve!: (v: unknown) => void;
    handler = (op) => (op.type === "pair" ? new Promise((r) => (approve = r)) : hello({}));
    const first = controller.startPairing();
    controller.cancelPairing();
    const again = controller.startPairing();
    expect(again.code).toBe(first.code);
    expect(controller.status).toEqual({ kind: "pairing", code: "482913" });
    expect(calls.filter((c) => c.op.type === "pair")).toHaveLength(1);
    approve({ token: "t" });
    expect(await again.done).toEqual({ kind: "unlocked", appVersion: "0.8.0" });
  });

  it("a cancelled request that is later denied stays quiet", async () => {
    let deny!: (e: unknown) => void;
    handler = (op) => (op.type === "pair" ? new Promise((_, rej) => (deny = rej)) : {});
    const { done } = controller.startPairing();
    controller.cancelPairing();
    deny(new HideError("denied", "no"));
    expect(await done).toEqual({ kind: "unpaired" });
  });

  it("unpair tells the app and forgets the token", async () => {
    store.data.set(TOKEN_KEY, "tok");
    handler = () => ({});
    await controller.unpair();
    expect(calls[0]).toEqual({ op: { type: "unpair" }, token: "tok" });
    expect(store.data.has(TOKEN_KEY)).toBe(false);
    expect(controller.status).toEqual({ kind: "unpaired" });
  });
});

describe("save capture", () => {
  const url = "https://github.com/login";
  beforeEach(() => {
    store.data.set(TOKEN_KEY, "tok");
  });

  it("new login: check_save, bar info, Save sends save, capture dropped", async () => {
    handler = (op) => (op.type === "check_save" ? { status: "new" } : { id: "e1", outcome: "created" });
    const info = await controller.capture(7, url, "omar0alaa", "p@ss");
    expect(info).toEqual({ kind: "new", username: "omar0alaa", host: "github.com" });
    expect(calls[0]!.op).toEqual({ type: "check_save", url, username: "omar0alaa", password: "p@ss" });
    expect(controller.pendingBar(7)).toEqual(info);

    expect(await controller.resolveBar(7, "save")).toEqual({ id: "e1", outcome: "created" });
    expect(calls[1]!.op).toEqual({ type: "save", url, username: "omar0alaa", password: "p@ss" });
    expect(controller.hasCapture(7)).toBe(false);
    expect(controller.pendingBar(7)).toBeNull();
  });

  it("changed password: Update sends save with the entry id", async () => {
    handler = (op) => (op.type === "check_save" ? { status: "changed", id: "e9" } : { id: "e9", outcome: "updated" });
    expect((await controller.capture(1, url, "omar0alaa", "new"))?.kind).toBe("changed");
    await controller.resolveBar(1, "save");
    expect(calls[1]!.op).toMatchObject({ type: "save", id: "e9", password: "new" });
  });

  it("same password: no bar", async () => {
    handler = () => ({ status: "same", id: "e1" });
    expect(await controller.capture(1, url, "omar0alaa", "same")).toBeNull();
    expect(controller.hasCapture(1)).toBe(false);
  });

  it("Never for this site: stored per site, later captures skip check_save", async () => {
    handler = () => ({ status: "new" });
    await controller.capture(1, url, "a", "b");
    expect(await controller.resolveBar(1, "never")).toBeNull();
    expect(store.data.get(NEVER_KEY)).toEqual(["github.com"]);
    calls = [];
    expect(await controller.capture(1, "https://www.github.com/session", "a", "c")).toBeNull();
    expect(calls).toHaveLength(0);
  });

  it("Not now drops the capture without saving", async () => {
    handler = () => ({ status: "new" });
    await controller.capture(1, url, "a", "b");
    expect(await controller.resolveBar(1, "not_now")).toBeNull();
    expect(calls).toHaveLength(1);
    expect(controller.hasCapture(1)).toBe(false);
  });

  it("the captured password is dropped after 2 minutes and the bar is hidden", async () => {
    vi.useFakeTimers();
    controller = make();
    handler = () => ({ status: "new" });
    await controller.capture(3, url, "a", "b");
    vi.advanceTimersByTime(CAPTURE_TTL_MS - 1);
    expect(controller.hasCapture(3)).toBe(true);
    vi.advanceTimersByTime(1);
    expect(controller.hasCapture(3)).toBe(false);
    expect(gone).toEqual([3]);
    await expect(controller.resolveBar(3, "save")).rejects.toMatchObject({ code: "not_found" });
  });

  it("a failed save keeps the capture for a retry; Not now then drops it", async () => {
    let locked = true;
    handler = (op) => {
      if (op.type === "check_save") return { status: "new" };
      if (locked) throw new HideError("locked", "HideOS is locked.");
      return { id: "e2", outcome: "created" };
    };
    await controller.capture(6, url, "a", "b");
    await expect(controller.resolveBar(6, "save")).rejects.toMatchObject({ code: "locked" });
    expect(controller.hasCapture(6)).toBe(true);
    locked = false;
    expect(await controller.resolveBar(6, "save")).toEqual({ id: "e2", outcome: "created" });
    expect(controller.hasCapture(6)).toBe(false);

    locked = true;
    await controller.capture(6, url, "a", "c");
    await expect(controller.resolveBar(6, "save")).rejects.toMatchObject({ code: "locked" });
    await controller.resolveBar(6, "not_now");
    expect(controller.hasCapture(6)).toBe(false);
  });

  it("closing the tab drops the capture", async () => {
    handler = () => ({ status: "new" });
    await controller.capture(4, url, "a", "b");
    controller.forgetTab(4);
    expect(controller.hasCapture(4)).toBe(false);
  });

  it("two-step login: the remembered username completes a password-only capture", async () => {
    handler = () => ({ status: "new" });
    controller.rememberUsername(5, "https://accounts.example.com/identifier", "omar@example.com");
    const info = await controller.capture(5, "https://accounts.example.com/challenge/pwd", "", "pw");
    expect(info?.username).toBe("omar@example.com");
    // but not for another site
    expect(await controller.capture(5, "https://other.example.org/", "", "pw")).toBeNull();
  });

  it("locked vault: no bar, nothing kept", async () => {
    handler = () => {
      throw new HideError("locked", "locked");
    };
    expect(await controller.capture(1, url, "a", "b")).toBeNull();
    expect(controller.hasCapture(1)).toBe(false);
  });

  it("passwords never reach storage", async () => {
    handler = (op) => (op.type === "check_save" ? { status: "new" } : { id: "x", outcome: "created" });
    await controller.capture(1, url, "user", "TOP-SECRET-PW");
    await controller.resolveBar(1, "never");
    await controller.capture(2, "https://example.org/", "user", "TOP-SECRET-PW");
    await controller.resolveBar(2, "save");
    expect(JSON.stringify([...store.data])).not.toContain("TOP-SECRET-PW");
  });
});

describe("what the app fills besides logins", () => {
  it("comes from hello; an app before 0.10 fills none of it", async () => {
    store.data.set(TOKEN_KEY, "tok");
    handler = () => ({ ...hello({}), totp: true, cards: true, identities: false });
    expect(await controller.features()).toEqual({ totp: true, cards: true, identities: false });
    expect(calls.filter((c) => c.op.type === "hello")).toHaveLength(1);
    // Known now: no second hello.
    await controller.features();
    expect(calls.filter((c) => c.op.type === "hello")).toHaveLength(1);

    const old = make();
    handler = () => hello({});
    expect(await old.features()).toEqual({ totp: false, cards: false, identities: false });
  });

  it("the login just filled in a tab comes first for its 2FA code, on that site only, for a while", () => {
    vi.useFakeTimers();
    controller = make();
    controller.noteFilled(7, "https://github.com/login", "gh-1");
    expect(controller.filledLogin(7, "https://github.com/sessions/two-factor")).toBe("gh-1");
    expect(controller.filledLogin(7, "https://gitlab.com/")).toBeNull();
    expect(controller.filledLogin(8, "https://github.com/")).toBeNull();
    vi.advanceTimersByTime(LAST_FILLED_TTL_MS + 1);
    expect(controller.filledLogin(7, "https://github.com/")).toBeNull();
    controller.noteFilled(7, "https://github.com/", "gh-2");
    controller.forgetTab(7);
    expect(controller.filledLogin(7, "https://github.com/")).toBeNull();
  });
});
