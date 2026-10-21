import type { PortLike } from "../src/background/native";

/** An in-memory stand-in for a runtime.Port from connectNative. */
export class MockPort implements PortLike {
  posted: { id: number; token: string | null; op: { type: string; [k: string]: unknown } }[] = [];
  error: { message?: string } | null = null;
  disconnected = false;
  private messageListeners: ((m: unknown) => void)[] = [];
  private disconnectListeners: ((p: PortLike) => void)[] = [];

  onMessage = { addListener: (fn: (m: unknown) => void) => void this.messageListeners.push(fn) };
  onDisconnect = { addListener: (fn: (p: PortLike) => void) => void this.disconnectListeners.push(fn) };

  postMessage(message: unknown): void {
    if (this.disconnected) throw new Error("Attempting to use a disconnected port object");
    this.posted.push(message as MockPort["posted"][number]);
  }

  disconnect(): void {
    this.disconnected = true;
  }

  /** The host writes a message to the browser. */
  reply(message: unknown): void {
    for (const fn of this.messageListeners) fn(message);
  }

  /** The host process exits / can't be started. */
  drop(reason?: string): void {
    this.disconnected = true;
    if (reason) this.error = { message: reason };
    for (const fn of this.disconnectListeners) fn(this);
  }

  last() {
    return this.posted[this.posted.length - 1]!;
  }
}
