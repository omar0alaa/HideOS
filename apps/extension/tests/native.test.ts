import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NativeClient, PAIR_TIMEOUT_MS } from "../src/background/native";
import { HideError } from "../src/shared/protocol";
import { MockPort } from "./mock-port";

let ports: MockPort[];
let client: NativeClient;

function port(): MockPort {
  return ports[ports.length - 1]!;
}

beforeEach(() => {
  vi.useFakeTimers();
  ports = [];
  client = new NativeClient({
    connect: () => {
      const p = new MockPort();
      ports.push(p);
      return p;
    },
    timeoutMs: 1000,
    idleMs: 60_000,
  });
});

afterEach(() => {
  vi.useRealTimers();
});

async function rejection(p: Promise<unknown>): Promise<HideError> {
  try {
    await p;
  } catch (e) {
    return e as HideError;
  }
  throw new Error("expected a rejection");
}

describe("native client", () => {
  it("connects lazily, sends {id, token, op} and resolves by id", async () => {
    expect(ports).toHaveLength(0);
    const p = client.request({ type: "hello" }, "tok");
    expect(ports).toHaveLength(1);
    expect(port().last()).toEqual({ id: 1, token: "tok", op: { type: "hello" } });
    port().reply({ id: 1, result: { paired: true, unlocked: false, enabled: true, appVersion: "0.8.0" } });
    await expect(p).resolves.toEqual({ paired: true, unlocked: false, enabled: true, appVersion: "0.8.0" });
    expect(client.inFlight).toBe(0);
  });

  it("matches out-of-order replies on one port", async () => {
    const a = client.request({ type: "list", url: "https://a.example/" }, "t");
    const b = client.request({ type: "generate" }, "t");
    expect(ports).toHaveLength(1);
    const [ida, idb] = port().posted.map((m) => m.id);
    expect(ida).not.toBe(idb);
    port().reply({ id: idb, result: { password: "pw" } });
    port().reply({ id: ida, result: { logins: [] } });
    await expect(b).resolves.toEqual({ password: "pw" });
    await expect(a).resolves.toEqual({ logins: [] });
  });

  it("turns error replies into HideError with the wire code", async () => {
    const p = client.request({ type: "list", url: "https://x.example/" }, "t");
    port().reply({ id: port().last().id, error: { code: "locked", message: "HideOS is locked." } });
    const e = await rejection(p);
    expect(e).toBeInstanceOf(HideError);
    expect(e.code).toBe("locked");
  });

  it("times out ordinary requests and ignores the late reply", async () => {
    const p = client.request({ type: "hello" }, null);
    const id = port().last().id;
    vi.advanceTimersByTime(1000);
    expect((await rejection(p)).code).toBe("timeout");
    port().reply({ id, result: {} }); // late: ignored, nothing throws
    expect(client.inFlight).toBe(0);
  });

  it("gives pair the long (2 minute + slack) timeout", async () => {
    const p = client.request({ type: "pair", browserName: "Chrome", code: "123456" }, null);
    vi.advanceTimersByTime(60_000);
    expect(client.inFlight).toBe(1);
    vi.advanceTimersByTime(PAIR_TIMEOUT_MS - 60_000);
    expect((await rejection(p)).code).toBe("timeout");
  });

  it("gives fill the long timeout too: a first fill on a site waits for approval in HideOS", async () => {
    const p = client.request({ type: "fill", url: "https://github.com/", id: "x" }, "tok");
    vi.advanceTimersByTime(60_000);
    expect(client.inFlight).toBe(1);
    vi.advanceTimersByTime(PAIR_TIMEOUT_MS - 60_000);
    const e = await rejection(p);
    expect(e.code).toBe("timeout");
    expect(e.message).toBe("HideOS didn't answer in time.");
  });

  it("fails everything in flight with app_not_running when the host exits, then reconnects", async () => {
    const a = client.request({ type: "hello" }, null);
    const b = client.request({ type: "pair", browserName: "Chrome", code: "000001" }, null);
    port().drop("Native host has exited.");
    const [ea, eb] = [await rejection(a), await rejection(b)];
    expect(ea.code).toBe("app_not_running");
    expect(ea.detail).toBe("host_exited");
    expect(eb.code).toBe("app_not_running");
    expect(client.connected).toBe(false);

    const c = client.request({ type: "hello" }, null);
    expect(ports).toHaveLength(2);
    port().reply({ id: port().last().id, result: { paired: false, unlocked: false, enabled: true, appVersion: "x" } });
    await expect(c).resolves.toMatchObject({ paired: false });
  });

  it("reports a missing host registration as host_missing (Chrome and Firefox wording)", async () => {
    const a = client.request({ type: "hello" }, null);
    port().drop("Specified native messaging host not found.");
    expect((await rejection(a)).detail).toBe("host_missing");

    const b = client.request({ type: "hello" }, null);
    port().drop("No such native application com.hideos.native");
    expect((await rejection(b)).detail).toBe("host_missing");
  });

  it("reads Chrome's runtime.lastError when the port has no error field", async () => {
    let lastError: string | undefined;
    const c = new NativeClient({
      connect: () => {
        const p = new MockPort();
        ports.push(p);
        return p;
      },
      lastError: () => lastError,
    });
    const a = c.request({ type: "hello" }, null);
    lastError = "Access to the specified native messaging host is forbidden.";
    port().drop();
    expect((await rejection(a)).detail).toBe("host_missing");
  });

  it("ignores malformed host messages and unknown ids", async () => {
    const p = client.request({ type: "hello" }, null);
    const id = port().last().id;
    port().reply("garbage");
    port().reply({ id: 999, result: {} });
    port().reply(null);
    expect(client.inFlight).toBe(1);
    port().reply({ id, nonsense: true });
    expect((await rejection(p)).code).toBe("invalid");
  });

  it("closes an idle port and reopens on the next request", async () => {
    const p = client.request({ type: "hello" }, null);
    port().reply({ id: port().last().id, result: { paired: false, unlocked: false, enabled: true, appVersion: "" } });
    await p;
    expect(client.connected).toBe(true);
    vi.advanceTimersByTime(60_000);
    expect(client.connected).toBe(false);
    expect(ports[0]!.disconnected).toBe(true);
    void client.request({ type: "hello" }, null).catch(() => undefined);
    expect(ports).toHaveLength(2);
  });

  it("a connect() that throws becomes app_not_running", async () => {
    const c = new NativeClient({
      connect: () => {
        throw new Error("Specified native messaging host not found.");
      },
    });
    const e = await rejection(c.request({ type: "hello" }, null));
    expect(e.code).toBe("app_not_running");
    expect(e.detail).toBe("host_missing");
  });
});
