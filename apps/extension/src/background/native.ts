// One native messaging port to com.hideos.native, with request/response
// matching by `id`, per-request timeouts and reconnection.
//
// The browser does the 4-byte length framing; we post and receive plain JSON
// objects. The host is stateless, so "reconnect" simply means: when the port
// drops, every pending request fails with `app_not_running`, and the next
// request opens a fresh port. That avoids spawning the host in a loop when it
// isn't installed, and an idle extension holds no port at all after a drop.
//
// Nothing here logs message contents: `fill` replies carry passwords.

import { HideError, WAITING_OPS, type NativeReply, type Op, type OpType, type Results } from "../shared/protocol";

export interface PortLike {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(fn: (message: unknown) => void): void };
  onDisconnect: { addListener(fn: (port: PortLike) => void): void };
  /** Firefox reports the disconnect reason here. */
  error?: { message?: string } | null;
}

export interface NativeClientOptions {
  connect: () => PortLike;
  /** Chrome reports the disconnect reason in runtime.lastError. */
  lastError?: () => string | undefined;
  /** Timeout for ordinary requests. */
  timeoutMs?: number;
  /**
   * Timeout for ops that may wait for the user (`pair`, and `fill` the first
   * time on a site): the app waits up to 2 minutes, plus slack.
   */
  pairTimeoutMs?: number;
  /** Close the port after this long with nothing in flight (0 = never). The next request reopens it. */
  idleMs?: number;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

export const DEFAULT_TIMEOUT_MS = 15_000;
export const PAIR_TIMEOUT_MS = 2 * 60_000 + 10_000;
export const IDLE_MS = 10 * 60_000;

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: HideError) => void;
  timer: unknown;
}

const HOST_MISSING = /not found|no such native application|forbidden|not allowed|failed to start|invalid native messaging host/i;

export class NativeClient {
  private port: PortLike | null = null;
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();
  private idleTimer: unknown = null;
  private readonly opts: Required<Omit<NativeClientOptions, "lastError">> & Pick<NativeClientOptions, "lastError">;

  constructor(options: NativeClientOptions) {
    this.opts = {
      timeoutMs: DEFAULT_TIMEOUT_MS,
      pairTimeoutMs: PAIR_TIMEOUT_MS,
      idleMs: IDLE_MS,
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
      ...options,
    };
  }

  /** Number of requests waiting for a reply. */
  get inFlight(): number {
    return this.pending.size;
  }

  get connected(): boolean {
    return this.port !== null;
  }

  request<K extends OpType>(op: Extract<Op, { type: K }>, token: string | null): Promise<Results[K]> {
    let port: PortLike;
    try {
      port = this.ensurePort();
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      return Promise.reject(hostError(message));
    }
    this.cancelIdle();
    const id = this.takeId();
    const ms = WAITING_OPS.has(op.type) ? this.opts.pairTimeoutMs : this.opts.timeoutMs;
    return new Promise<Results[K]>((resolve, reject) => {
      const timer = this.opts.setTimer(() => {
        if (this.pending.delete(id)) {
          reject(new HideError("timeout", op.type === "pair" ? "Pairing wasn't approved in time." : "HideOS didn't answer in time."));
          this.armIdle();
        }
      }, ms);
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
      try {
        port.postMessage({ id, token, op });
      } catch (e) {
        // A port that died without telling us: forget it so the next request reconnects.
        if (this.port === port) this.port = null;
        this.settle(id, undefined, hostError(e instanceof Error ? e.message : String(e)));
      }
    });
  }

  /** Drops the port and fails everything in flight. */
  disconnect(): void {
    this.cancelIdle();
    const port = this.port;
    this.port = null;
    try {
      port?.disconnect();
    } catch {
      // already gone
    }
    this.failAll(new HideError("app_not_running", "Disconnected.", "host_exited"));
  }

  private takeId(): number {
    const id = this.nextId;
    this.nextId = this.nextId >= 0x7fff_ffff ? 1 : this.nextId + 1;
    return id;
  }

  private ensurePort(): PortLike {
    if (this.port) return this.port;
    const port = this.opts.connect();
    this.port = port;
    port.onMessage.addListener((message) => {
      if (this.port === port) this.onMessage(message);
    });
    port.onDisconnect.addListener((p) => {
      // Read the reason now: runtime.lastError is only valid inside this callback.
      const reason = p?.error?.message ?? port.error?.message ?? this.opts.lastError?.() ?? "";
      if (this.port !== port) return;
      this.port = null;
      this.failAll(hostError(reason));
    });
    return port;
  }

  private onMessage(message: unknown): void {
    if (!message || typeof message !== "object") return;
    const reply = message as Partial<NativeReply> & { result?: unknown; error?: { code?: unknown; message?: unknown } };
    if (typeof reply.id !== "number") return;
    if (reply.error && typeof reply.error === "object") {
      const code = typeof reply.error.code === "string" ? reply.error.code : "internal";
      const msg = typeof reply.error.message === "string" ? reply.error.message : code;
      this.settle(reply.id, undefined, new HideError(code, msg));
    } else if ("result" in reply && reply.result && typeof reply.result === "object") {
      this.settle(reply.id, reply.result);
    } else {
      this.settle(reply.id, undefined, new HideError("invalid", "Malformed reply from HideOS."));
    }
  }

  private settle(id: number, value: unknown, error?: HideError): void {
    const p = this.pending.get(id);
    if (!p) return; // late reply after a timeout, or an id we never sent
    this.pending.delete(id);
    this.opts.clearTimer(p.timer);
    if (error) p.reject(error);
    else p.resolve(value);
    this.armIdle();
  }

  private cancelIdle(): void {
    if (this.idleTimer !== null) this.opts.clearTimer(this.idleTimer);
    this.idleTimer = null;
  }

  private armIdle(): void {
    this.cancelIdle();
    if (!this.opts.idleMs || this.pending.size > 0 || !this.port) return;
    this.idleTimer = this.opts.setTimer(() => {
      this.idleTimer = null;
      if (this.pending.size === 0) this.disconnect();
    }, this.opts.idleMs);
  }

  private failAll(error: HideError): void {
    for (const [id, p] of [...this.pending]) {
      this.pending.delete(id);
      this.opts.clearTimer(p.timer);
      p.reject(error);
    }
  }
}

function hostError(reason: string): HideError {
  if (HOST_MISSING.test(reason)) {
    return new HideError("app_not_running", "The HideOS browser helper isn't installed or registered.", "host_missing");
  }
  return new HideError("app_not_running", "The HideOS browser helper stopped.", "host_exited");
}
