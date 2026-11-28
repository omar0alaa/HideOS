// Background (Chrome: service worker; Firefox: event page). Owns the native
// port and the token, and is the only part that talks to HideOS. All listeners
// are registered synchronously at top level so the browser can wake us for them.

import { browserName, ext, restrictStorage } from "../shared/api";
import type { CardListValue, ContentMessage, FillValue, IdentityListValue, ListValue, PopupMessage, Reply, Status, TabMessage } from "../shared/messages";
import { NATIVE_HOST, toWireError } from "../shared/protocol";
import { displayHost, isWebUrl, originOf, parseWebUrl, sameOrigin } from "../shared/url";
import { Controller, type KeyValueStore } from "./controller";
import { FrameRegistry } from "./frames";
import { NativeClient, type PortLike } from "./native";
import { Passkeys } from "./passkeys";
import { parseCreateRequest, parseGetRequest } from "../shared/passkey";

const connect = () => ext.runtime.connectNative(NATIVE_HOST) as unknown as PortLike;
const lastError = () => ext.runtime.lastError?.message;

// The port everything goes through.
const native = new NativeClient({ connect, lastError });

// `pair` gets a port (and so a host process) of its own: the host relays one
// request at a time, and `pair` waits up to 2 minutes for the user, which
// would otherwise hold up every other request behind it. Closed right after.
const pairNative = new NativeClient({ connect, lastError, idleMs: 1000 });

// The token must not be readable from content scripts running in web pages.
void restrictStorage(ext.storage.local as unknown as Parameters<typeof restrictStorage>[0]);

const store: KeyValueStore = {
  get: async (key) => (await ext.storage.local.get(key))[key],
  set: (key, value) => ext.storage.local.set({ [key]: value }),
  remove: (key) => ext.storage.local.remove(key),
};

const frames = new FrameRegistry();

const controller = new Controller({
  request: (op, token) => (op.type === "pair" ? pairNative : native).request(op, token),
  store,
  browserName: () => browserName(),
  onStatus: (status) => broadcast(status),
  onCaptureGone: (tabId) => void sendToFrame(tabId, 0, { type: "hide_save_bar" }),
});
const passkeys = new Passkeys(controller);

function broadcast(status: Status): void {
  ext.runtime.sendMessage({ type: "status_changed", status }).catch(() => undefined); // no popup open
}

function ok<T>(value: T): Reply<T> {
  return { ok: true, value };
}

function fail(e: unknown): Reply<never> {
  return { ok: false, error: toWireError(e), status: controller.status };
}

function invalid(message: string): Reply<never> {
  return { ok: false, error: { code: "invalid", message }, status: controller.status };
}

async function sendToFrame(tabId: number, frameId: number, message: TabMessage): Promise<unknown> {
  try {
    return await ext.tabs.sendMessage(tabId, message, { frameId });
  } catch {
    return undefined; // no content script there (navigating, or a page we don't run on)
  }
}

const isHttps = (url: string | undefined) => parseWebUrl(url)?.protocol === "https:";

/**
 * Fills a login, asking the app to copy its 2FA code to the clipboard (the
 * code never comes here), and remembers it for the tab's 2FA code menu.
 */
async function fillLogin(tabId: number, url: string, id: string): Promise<{ username: string; password: string; totpCopied: boolean }> {
  const { username, password, totpCopied } = await controller.call({ type: "fill", url, id, copyTotp: true });
  controller.noteFilled(tabId, url, id);
  return { username, password, totpCopied: totpCopied === true };
}

/** The fill rule, from the browser's own sender info: same origin as the tab, http(s) only. */
function allowedFrame(sender: chrome.runtime.MessageSender): sender is chrome.runtime.MessageSender & { tab: chrome.tabs.Tab & { id: number; url: string } } {
  const tab = sender.tab;
  if (!tab || typeof tab.id !== "number" || !isWebUrl(tab.url)) return false;
  return sameOrigin(sender.url, tab.url);
}

// ------------------------------------------------------------ content script

async function onContent(msg: ContentMessage, sender: chrome.runtime.MessageSender): Promise<unknown> {
  if (!allowedFrame(sender)) return invalid("This frame can't use HideOS.");
  const tabId = sender.tab.id;
  const url = sender.tab.url;
  const frameId = sender.frameId ?? 0;
  switch (msg.type) {
    case "frame_state":
      frames.update(tabId, frameId, sender.url ?? url, !!msg.hasLogin, !!msg.focused);
      return null;
    case "list":
      try {
        const { logins } = await controller.call({ type: "list", url });
        return ok<ListValue>({ logins, host: displayHost(url) });
      } catch (e) {
        return fail(e);
      }
    case "fill":
      // The user picked a login in the inline dropdown of this frame.
      if (typeof msg.id !== "string") return invalid("Missing id.");
      try {
        const { username, password, totpCopied } = await fillLogin(tabId, url, msg.id);
        return ok<FillValue>({ username, password, totpCopied });
      } catch (e) {
        return fail(e);
      }
    case "features":
      return controller.features();
    case "generate":
      // "Use a strong password" in a sign-up form of this frame.
      try {
        return ok(await controller.call({ type: "generate", length: 20 }));
      } catch (e) {
        return fail(e);
      }
    case "totp_list":
      try {
        const { logins } = await controller.call({ type: "list", url });
        const first = controller.filledLogin(tabId, url);
        // The login just filled in this tab first: its code is the one wanted.
        const withCodes = logins.filter((l) => l.hasTotp).sort((a, b) => Number(b.id === first) - Number(a.id === first));
        return ok<ListValue>({ logins: withCodes, host: displayHost(url) });
      } catch (e) {
        return fail(e);
      }
    case "totp_fill":
      if (typeof msg.id !== "string") return invalid("Missing id.");
      try {
        return ok(await controller.call({ type: "totp", url, id: msg.id }));
      } catch (e) {
        return fail(e);
      }
    case "card_list":
    case "card_fill":
      // Cards only on https pages, from an https frame.
      if (!isHttps(url) || !isHttps(sender.url)) return invalid("Cards are only filled on https pages.");
      try {
        if (msg.type === "card_list") {
          const { cards } = await controller.call({ type: "card_list", url });
          return ok<CardListValue>({ cards, host: displayHost(url) });
        }
        if (typeof msg.id !== "string") return invalid("Missing id.");
        return ok(await controller.call({ type: "card_fill", url, id: msg.id }));
      } catch (e) {
        return fail(e);
      }
    case "identity_list":
      try {
        const { identities } = await controller.call({ type: "identity_list", url });
        return ok<IdentityListValue>({ identities, host: displayHost(url) });
      } catch (e) {
        return fail(e);
      }
    case "identity_fill":
      if (typeof msg.id !== "string") return invalid("Missing id.");
      try {
        return ok(await controller.call({ type: "identity_fill", url, id: msg.id }));
      } catch (e) {
        return fail(e);
      }
    case "capture": {
      if (typeof msg.password !== "string" || typeof msg.username !== "string") return null;
      const info = await controller.capture(tabId, url, msg.username, msg.password);
      if (info) await sendToFrame(tabId, 0, { type: "show_save_bar", info });
      return null;
    }
    case "remember_username":
      if (typeof msg.username === "string") controller.rememberUsername(tabId, url, msg.username);
      return null;
    case "pending_save":
      return frameId === 0 ? controller.pendingBar(tabId) : null;
    case "save_bar":
      if (frameId !== 0) return invalid("Only the top frame shows the save bar.");
      try {
        return ok(await controller.resolveBar(tabId, msg.action));
      } catch (e) {
        return fail(e);
      }
    case "open_app":
      try {
        return ok(await controller.call({ type: "open_app" }));
      } catch (e) {
        return fail(e);
      }
    case "passkey_begin":
    case "passkey_create":
    case "passkey_get":
      return onPasskey(msg, sender.url);
    default:
      return invalid("Unknown message.");
  }
}

/**
 * Passkey messages from an allowed frame. The origin is the sending frame's
 * own, from the browser; the content script has already refused frames with
 * a cross-origin ancestor, which the sender info alone can't show.
 */
async function onPasskey(msg: Extract<ContentMessage, { type: `passkey_${string}` }>, frameUrl: string | undefined): Promise<unknown> {
  const origin = originOf(frameUrl);
  if (!origin) return msg.type === "passkey_begin" ? { state: "fallback" } : invalid("This frame can't use HideOS.");
  switch (msg.type) {
    case "passkey_begin": {
      const request = msg.kind === "create" ? parseCreateRequest(msg.request) : msg.kind === "get" ? parseGetRequest(msg.request) : null;
      return request ? passkeys.begin(origin, msg.kind, request) : { state: "fallback" };
    }
    case "passkey_create": {
      const request = parseCreateRequest(msg.request);
      return request ? passkeys.create(origin, request) : invalid("That passkey request isn't valid.");
    }
    case "passkey_get": {
      const request = parseGetRequest(msg.request);
      return request && typeof msg.id === "string" ? passkeys.get(origin, msg.id, request) : invalid("That passkey request isn't valid.");
    }
  }
}

// ------------------------------------------------------------ popup

async function tabUrl(tabId: number): Promise<string | null> {
  try {
    const tab = await ext.tabs.get(tabId);
    return isWebUrl(tab.url) ? tab.url! : null;
  } catch {
    return null;
  }
}

/** Sends credentials to one frame: the best same-origin login frame, else the top frame. */
async function deliver(tabId: number, url: string, creds: FillValue): Promise<boolean> {
  const message: TabMessage = { type: "do_fill", username: creds.username, password: creds.password, origin: originOf(url) ?? "" };
  if (creds.totpCopied) message.notice = "2FA code copied";
  const order = frames.candidates(tabId, url);
  if (!order.includes(0)) order.push(0);
  let topAnswered = false;
  for (const frameId of order) {
    const r = (await sendToFrame(tabId, frameId, message)) as { filled?: boolean } | undefined;
    if (r?.filled) return true;
    if (r === undefined) frames.remove(tabId, frameId);
    else if (frameId === 0) topAnswered = true;
  }
  // Chrome doesn't inject declared content scripts into tabs that were open
  // before the extension was installed. If the top frame has no content
  // script, inject it and retry once.
  const scripting = (ext as { scripting?: typeof chrome.scripting }).scripting;
  if (scripting && !topAnswered) {
    try {
      await scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] });
      await new Promise((r) => setTimeout(r, 150));
      const r = (await sendToFrame(tabId, 0, message)) as { filled?: boolean } | undefined;
      return !!r?.filled;
    } catch {
      return false;
    }
  }
  return false;
}

async function onPopup(msg: PopupMessage): Promise<unknown> {
  switch (msg.type) {
    case "status":
      return msg.refresh ? controller.refresh() : controller.status;
    case "start_pairing":
      controller.startPairing();
      return controller.status;
    case "cancel_pairing":
      controller.cancelPairing();
      return controller.status;
    case "popup_list": {
      const url = await tabUrl(msg.tabId);
      if (!url) return invalid("HideOS works on http and https pages.");
      try {
        const { logins } = await controller.call({ type: "list", url });
        return ok<ListValue>({ logins, host: displayHost(url) });
      } catch (e) {
        return fail(e);
      }
    }
    case "popup_fill": {
      const url = await tabUrl(msg.tabId);
      if (!url) return invalid("HideOS works on http and https pages.");
      try {
        const creds = await fillLogin(msg.tabId, url, msg.id);
        return ok({ filled: await deliver(msg.tabId, url, creds), totpCopied: creds.totpCopied });
      } catch (e) {
        return fail(e);
      }
    }
    case "generate":
      try {
        const length = Number.isInteger(msg.length) && msg.length >= 8 && msg.length <= 128 ? msg.length : 20;
        return ok(await controller.call({ type: "generate", length }));
      } catch (e) {
        return fail(e);
      }
    case "open_app":
      try {
        return ok(await controller.call({ type: "open_app" }));
      } catch (e) {
        return fail(e);
      }
    case "unpair":
      await controller.unpair();
      return controller.status;
    default:
      return invalid("Unknown message.");
  }
}

const extensionOrigin = ext.runtime.getURL("");

ext.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  if (sender.id !== ext.runtime.id || !message || typeof message !== "object" || !("type" in message)) return false;
  const fromExtensionPage = !sender.tab && typeof sender.url === "string" && sender.url.startsWith(extensionOrigin);
  const work = sender.tab ? onContent(message as ContentMessage, sender) : fromExtensionPage ? onPopup(message as PopupMessage) : null;
  if (!work) return false;
  work.then(sendResponse, (e) => sendResponse(fail(e)));
  return true;
});

// ------------------------------------------------------------ shortcut

async function fillFromShortcut(tab: chrome.tabs.Tab | undefined): Promise<void> {
  tab ??= (await ext.tabs.query({ active: true, currentWindow: true }))[0];
  if (!tab || typeof tab.id !== "number" || !isWebUrl(tab.url)) return;
  const url = tab.url!;
  try {
    const { logins } = await controller.call({ type: "list", url });
    const first = logins[0];
    if (!first) return;
    await deliver(tab.id, url, await fillLogin(tab.id, url, first.id));
  } catch {
    // Locked, unpaired or not running: open the popup so the user sees why.
    try {
      await (ext.action as { openPopup?: () => Promise<void> }).openPopup?.();
    } catch {
      // openPopup isn't allowed here in this browser
    }
  }
}

ext.commands.onCommand.addListener((command: string, tab?: chrome.tabs.Tab) => {
  if (command === "fill-login") void fillFromShortcut(tab);
});

// ------------------------------------------------------------ lifecycle

ext.tabs.onRemoved.addListener((tabId) => {
  frames.forgetTab(tabId);
  controller.forgetTab(tabId);
});

ext.runtime.onInstalled.addListener(() => {
  // Chrome only (Firefox injects declared content scripts into open tabs itself).
  const scripting = (ext as { scripting?: typeof chrome.scripting }).scripting;
  if (!scripting) return;
  void ext.tabs
    .query({ url: ["http://*/*", "https://*/*"] })
    .then((tabs) => {
      for (const tab of tabs) {
        if (typeof tab.id !== "number" || tab.discarded) continue;
        scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, files: ["content.js"] }).catch(() => undefined);
      }
    })
    .catch(() => undefined);
});
