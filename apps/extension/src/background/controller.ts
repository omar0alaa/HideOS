// The background's state: pairing token, connection status, pending save
// captures and the never-save list. Extension APIs are injected so this runs
// in tests against a mock native client.
//
// Status state machine (what the popup shows):
//
//   checking ─hello─► app_not_running   host missing, or the app isn't running
//                   ► disabled          turned off in Settings → Browser
//                   ► unpaired          no token, or the app doesn't know ours
//                   ► locked            paired, vault locked
//                   ► unlocked          paired, vault unlocked
//   unpaired ─startPairing─► pairing(code) ─token─► (hello) ─► locked / unlocked
//                                          ─denied / timeout / cancel─► unpaired
//   any ─error from any op─► app_not_running / disabled / unpaired / locked
//   any ─successful list/fill/check_save/save─► unlocked
//
// Secrets: the token lives in storage.local (the doc says so). Passwords
// never touch storage or logs; a captured login is held in memory for at most
// two minutes or until its save bar closes, whichever is first.

import type { Features, SaveBarInfo, Status } from "../shared/messages";
import { HideError, isHideError, NOT_PAIRED_MESSAGE, TOKENLESS_OPS, type Op, type OpType, type Results } from "../shared/protocol";
import { displayHost, randomPairingCode, siteKey } from "../shared/url";

export interface KeyValueStore {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
  remove(key: string): Promise<void>;
}

export type RequestFn = <K extends OpType>(op: Extract<Op, { type: K }>, token: string | null) => Promise<Results[K]>;

export interface ControllerDeps {
  request: RequestFn;
  store: KeyValueStore;
  browserName: () => string;
  randomCode?: () => string;
  onStatus?: (status: Status) => void;
  /** A capture expired or was resolved: hide the bar in that tab. */
  onCaptureGone?: (tabId: number) => void;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

export const CAPTURE_TTL_MS = 2 * 60_000;
export const TOKEN_KEY = "token";
export const NEVER_KEY = "neverSave";
/** Ops that only succeed while the vault is unlocked. */
const UNLOCKED_OPS: ReadonlySet<OpType> = new Set([
  "list",
  "fill",
  "check_save",
  "save",
  "passkey_list",
  "passkey_create",
  "passkey_get",
  "totp",
  "card_list",
  "card_fill",
  "identity_list",
  "identity_fill",
]);
/** How long the login just filled in a tab comes first in its 2FA code menu. */
export const LAST_FILLED_TTL_MS = 5 * 60_000;

interface Capture {
  url: string;
  username: string;
  password: string;
  id?: string;
  info: SaveBarInfo;
  timer: unknown;
}

interface RememberedUser {
  site: string;
  username: string;
  timer: unknown;
}

export class Controller {
  private _status: Status = { kind: "checking" };
  private _passkeys = false;
  private _features: Features = { totp: false, cards: false, identities: false };
  /** The login last filled in each tab (an id and its site, never a secret). */
  private readonly lastFilled = new Map<number, { id: string; site: string; timer: unknown }>();
  private token: string | null | undefined = undefined; // undefined: not loaded yet
  /** The `pair` request waiting in the app, if any. */
  private pairing: { code: string; done: Promise<Status> } | null = null;
  /** Whether the popup should show the pairing code. */
  private showingPairing = false;
  private refreshing: Promise<Status> | null = null;
  private readonly captures = new Map<number, Capture>();
  private readonly users = new Map<number, RememberedUser>();
  private readonly setTimer: (fn: () => void, ms: number) => unknown;
  private readonly clearTimer: (h: unknown) => void;

  constructor(private readonly deps: ControllerDeps) {
    this.setTimer = deps.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer = deps.clearTimer ?? ((h) => clearTimeout(h as ReturnType<typeof setTimeout>));
  }

  get status(): Status {
    return this._status;
  }

  /** The app said (in its last `hello`) that it takes the passkey ops. */
  get supportsPasskeys(): boolean {
    return this._passkeys;
  }

  /**
   * What the app fills besides logins, from its last `hello` (asked now if
   * there was none yet). All false for an app before 0.10, which then never
   * gets the new ops.
   */
  async features(): Promise<Features> {
    if (this._status.kind === "checking" || this._status.kind === "app_not_running") await this.refresh();
    return { ...this._features };
  }

  /** Remembers the login just filled in a tab, for its 2FA code menu. */
  noteFilled(tabId: number, url: string, id: string): void {
    const site = siteKey(url);
    if (!site) return;
    const old = this.lastFilled.get(tabId);
    if (old) this.clearTimer(old.timer);
    const timer = this.setTimer(() => this.lastFilled.delete(tabId), LAST_FILLED_TTL_MS);
    this.lastFilled.set(tabId, { id, site, timer });
  }

  /** The login last filled in this tab on this site, if recent. */
  filledLogin(tabId: number, url: string): string | null {
    const last = this.lastFilled.get(tabId);
    return last && last.site === siteKey(url) ? last.id : null;
  }

  /** Whether a pairing token is stored. */
  async hasToken(): Promise<boolean> {
    return (await this.loadToken()) !== null;
  }

  private setStatus(status: Status): void {
    const prev = JSON.stringify(this._status);
    this._status = status;
    if (JSON.stringify(status) !== prev) this.deps.onStatus?.(status);
  }

  private async loadToken(): Promise<string | null> {
    if (this.token === undefined) {
      const t = await this.deps.store.get(TOKEN_KEY);
      this.token = typeof t === "string" && t ? t : null;
    }
    return this.token;
  }

  private async storeToken(token: string | null): Promise<void> {
    this.token = token;
    if (token) await this.deps.store.set(TOKEN_KEY, token);
    else await this.deps.store.remove(TOKEN_KEY);
  }

  /** Asks the app for its state (`hello`). Concurrent calls share one request. */
  refresh(): Promise<Status> {
    // While the code is on screen, hello would only race the pairing outcome.
    if (this.showingPairing) return Promise.resolve(this._status);
    this.refreshing ??= this.doRefresh().finally(() => {
      this.refreshing = null;
    });
    return this.refreshing;
  }

  private async doRefresh(): Promise<Status> {
    const token = await this.loadToken();
    try {
      const hello = await this.deps.request({ type: "hello" }, token);
      if (this.showingPairing) return this._status; // pairing started meanwhile
      this._passkeys = hello.passkeys === true;
      this._features = { totp: hello.totp === true, cards: hello.cards === true, identities: hello.identities === true };
      if (!hello.enabled) this.setStatus({ kind: "disabled" });
      else if (!token || !hello.paired) {
        if (token) await this.storeToken(null);
        // E.g. the pairing failed HideOS's checks: say why it's needed again.
        const problem = token && typeof hello.problem === "string" && hello.problem ? hello.problem : null;
        this.setStatus(problem ? { kind: "unpaired", lastError: problem } : { kind: "unpaired" });
      } else if (!hello.unlocked) this.setStatus({ kind: "locked" });
      else this.setStatus({ kind: "unlocked", appVersion: String(hello.appVersion ?? "") });
    } catch (e) {
      await this.applyError(e);
    }
    return this._status;
  }

  /** Moves the state machine on an error from any op. */
  private async applyError(e: unknown): Promise<void> {
    if (!isHideError(e)) return;
    switch (e.code) {
      case "app_not_running":
        this.setStatus({ kind: "app_not_running", hostMissing: e.detail === "host_missing" });
        break;
      case "disabled":
        this.setStatus({ kind: "disabled" });
        break;
      case "unpaired":
        await this.storeToken(null);
        if (!this.showingPairing) {
          // Anything beyond "not paired" (a pairing that failed a check) is worth showing.
          const why = e.message && e.message !== NOT_PAIRED_MESSAGE ? e.message : null;
          this.setStatus(why ? { kind: "unpaired", lastError: why } : { kind: "unpaired" });
        }
        break;
      case "locked":
        this.setStatus({ kind: "locked" });
        break;
      default:
        break;
    }
  }

  /** Runs an op with the stored token, keeping the status in step with the outcome. */
  async call<K extends OpType>(op: Extract<Op, { type: K }>): Promise<Results[K]> {
    const token = await this.loadToken();
    if (!TOKENLESS_OPS.has(op.type) && !token) {
      const err = new HideError("unpaired", NOT_PAIRED_MESSAGE);
      await this.applyError(err);
      throw err;
    }
    try {
      const result = await this.deps.request(op, token);
      if (UNLOCKED_OPS.has(op.type)) {
        if (this._status.kind !== "unlocked") this.setStatus({ kind: "unlocked", appVersion: "" });
      }
      return result;
    } catch (e) {
      await this.applyError(e);
      throw e;
    }
  }

  // ---------------------------------------------------------------- pairing

  /**
   * Shows a code and sends `pair`; `done` resolves once the outcome is known.
   * If an earlier request is still waiting in the app (the user pressed
   * Cancel here but not in the app), its code is shown again instead of
   * sending a second request, which the app would deny while the first is open.
   */
  startPairing(): { code: string; done: Promise<Status> } {
    if (this.pairing) {
      this.showingPairing = true;
      this.setStatus({ kind: "pairing", code: this.pairing.code });
      return this.pairing;
    }
    const code = (this.deps.randomCode ?? randomPairingCode)();
    this.showingPairing = true;
    this.setStatus({ kind: "pairing", code });
    const done = this.deps.request({ type: "pair", browserName: this.deps.browserName(), code }, null).then(
      async ({ token }) => {
        this.pairing = null;
        this.showingPairing = false;
        // Even if the user cancelled here, they approved in the app: keep the
        // token rather than leave an orphaned pairing behind.
        if (typeof token !== "string" || !token) {
          this.setStatus({ kind: "unpaired", lastError: "HideOS sent no token." });
          return this._status;
        }
        await this.storeToken(token);
        return this.refresh();
      },
      async (e: unknown) => {
        const shown = this.showingPairing;
        this.pairing = null;
        this.showingPairing = false;
        if (!shown) return this._status; // cancelled here; nothing to report
        const code = isHideError(e) ? e.code : "internal";
        if (code === "denied") this.setStatus({ kind: "unpaired", lastError: "Pairing was denied in HideOS." });
        else if (code === "timeout") this.setStatus({ kind: "unpaired", lastError: "Pairing wasn't approved in time. Try again." });
        else if (code === "app_not_running" || code === "disabled") await this.applyError(e);
        else this.setStatus({ kind: "unpaired", lastError: isHideError(e) ? e.message : "Pairing failed." });
        return this._status;
      },
    );
    this.pairing = { code, done };
    return this.pairing;
  }

  /**
   * Hides the pairing screen and withdraws the request, so the app's dialog
   * closes too. The waiting `pair` then fails with `denied`, quietly.
   */
  cancelPairing(): void {
    if (!this.showingPairing) return;
    this.showingPairing = false;
    this.setStatus({ kind: "unpaired" });
    if (this.pairing) {
      this.deps.request({ type: "pair_cancel", code: this.pairing.code }, null).catch(() => {
        // The app or host went away; the dialog went with it.
      });
    }
  }
  async unpair(): Promise<void> {
    try {
      if (await this.loadToken()) await this.deps.request({ type: "unpair" }, this.token ?? null);
    } catch {
      // forget it locally regardless
    }
    await this.storeToken(null);
    this.setStatus({ kind: "unpaired" });
  }

  // ---------------------------------------------------------------- saving

  async neverList(): Promise<string[]> {
    const v = await this.deps.store.get(NEVER_KEY);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  }

  /** Step 1 of a two-step login: keep the username (not a secret) for step 2. */
  rememberUsername(tabId: number, url: string, username: string): void {
    const site = siteKey(url);
    if (!site || !username) return;
    const old = this.users.get(tabId);
    if (old) this.clearTimer(old.timer);
    const timer = this.setTimer(() => this.users.delete(tabId), CAPTURE_TTL_MS);
    this.users.set(tabId, { site, username, timer });
  }

  /**
   * A submitted login. Asks the app whether it is new or changed and, if so,
   * keeps it for the save bar. Returns what the bar should show, or null.
   */
  async capture(tabId: number, url: string, username: string, password: string): Promise<SaveBarInfo | null> {
    const site = siteKey(url);
    if (!site || !password) return null;
    if (!username) {
      const remembered = this.users.get(tabId);
      if (remembered && remembered.site === site) username = remembered.username;
    }
    if (!username) return null;
    if ((await this.neverList()).includes(site)) return null;

    let check: Results["check_save"];
    try {
      check = await this.call({ type: "check_save", url, username, password });
    } catch {
      return null; // locked, unpaired, not running: no bar
    }
    if (check.status === "same") return null;

    this.dropCapture(tabId, false);
    const info: SaveBarInfo = { kind: check.status === "changed" ? "changed" : "new", username, host: displayHost(url) };
    const timer = this.setTimer(() => this.dropCapture(tabId, true), CAPTURE_TTL_MS);
    const capture: Capture = { url, username, password, info, timer };
    if (check.status === "changed" && check.id) capture.id = check.id;
    this.captures.set(tabId, capture);
    return info;
  }

  /** What the bar in this tab should show, if a capture is pending. */
  pendingBar(tabId: number): SaveBarInfo | null {
    return this.captures.get(tabId)?.info ?? null;
  }

  hasCapture(tabId: number): boolean {
    return this.captures.has(tabId);
  }

  /** The user clicked a button on the bar. */
  async resolveBar(tabId: number, action: "save" | "not_now" | "never"): Promise<Results["save"] | null> {
    const capture = this.captures.get(tabId);
    if (!capture) {
      if (action === "save") throw new HideError("not_found", "That login is no longer waiting to be saved.");
      return null;
    }
    if (action !== "save") {
      const site = siteKey(capture.url);
      this.dropCapture(tabId, false);
      if (action === "never") {
        const list = await this.neverList();
        if (site && !list.includes(site)) await this.deps.store.set(NEVER_KEY, [...list, site].sort());
      }
      return null;
    }
    const op: Extract<Op, { type: "save" }> = {
      type: "save",
      url: capture.url,
      username: capture.username,
      password: capture.password,
    };
    // No title: the app names new logins after the page host and de-duplicates.
    if (capture.id) op.id = capture.id;
    // If saving fails (say the vault locked meanwhile), the bar stays up with
    // the error and the capture is kept for a retry, until the bar closes or
    // the 2-minute timer runs out.
    const result = await this.call(op);
    if (this.captures.get(tabId) === capture) this.dropCapture(tabId, false);
    return result;
  }
  /** Forgets a captured login (password included). */
  dropCapture(tabId: number, notify: boolean): void {
    const c = this.captures.get(tabId);
    if (!c) return;
    this.clearTimer(c.timer);
    c.password = "";
    this.captures.delete(tabId);
    if (notify) this.deps.onCaptureGone?.(tabId);
  }

  /** The tab closed: drop everything held for it. */
  forgetTab(tabId: number): void {
    this.dropCapture(tabId, false);
    const u = this.users.get(tabId);
    if (u) this.clearTimer(u.timer);
    this.users.delete(tabId);
    const f = this.lastFilled.get(tabId);
    if (f) this.clearTimer(f.timer);
    this.lastFilled.delete(tabId);
  }
}
