// Builds manifest.json for each target. Both are Manifest V3.
//
// Permissions, and why each one is needed (keep this list minimal):
//
//   nativeMessaging  Talk to com.hideos.native, the only way the extension
//                    reaches the HideOS app. Nothing goes over the network.
//   storage          storage.local holds the pairing token and the
//                    "Never for this site" list. Never passwords.
//   activeTab        Lets the popup and the Ctrl+Shift+L shortcut read the
//                    current tab's URL and fill it even when the user has
//                    restricted the extension's site access to "on click".
//   scripting        Chrome only: inject the content script into tabs that
//                    were already open when the extension was installed or
//                    updated (Chrome doesn't do that itself; Firefox does).
//
//   host_permissions http://*/* and https://*/*: the content script runs on
//                    every web page to find login forms, and the background
//                    needs each sender's tab URL to ask the app for matches
//                    and to enforce the same-origin frame rule.
//
// Not requested: "tabs" (activeTab + host permissions already give the URL of
// the tabs we work with), "clipboardWrite" (the popup copies from a click),
// "webNavigation", "cookies", "webRequest", and no web_accessible_resources
// (the in-page UI is inline SVG in closed shadow roots, so pages can't probe
// for the extension).

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const chromeKey = JSON.parse(readFileSync(join(root, "chrome-key.json"), "utf8"));

export const FIREFOX_ID = "hideos@omar0alaa.github.io";
// 140 is the current ESR. It is also the first version that understands
// gecko.data_collection_permissions, which AMO now requires for new add-ons,
// and (like every version since 127) it grants MV3 host permissions at
// install time, so the content script works without per-site opt-in.
// Content scripts in the page's "MAIN" world (the passkey wrapper) need 128.
export const FIREFOX_MIN = "140.0";
// MV3 promise APIs everywhere, native ports keep the service worker alive
// (105+), and "world": "MAIN" content scripts (111+).
export const CHROME_MIN = "116";

const ICONS = { 16: "icons/16.png", 32: "icons/32.png", 48: "icons/48.png", 128: "icons/128.png" };

/** @param {"chrome" | "firefox"} target */
export function manifest(target) {
  const firefox = target === "firefox";
  const m = {
    manifest_version: 3,
    name: "HideOS",
    short_name: "HideOS",
    version: pkg.version,
    description: "Fill and save website logins from your HideOS vault. Your logins stay on this computer.",
    homepage_url: "https://github.com/omar0alaa/HideOS",
    icons: ICONS,
    action: {
      default_title: "HideOS",
      default_popup: "popup.html",
      default_icon: { 16: ICONS[16], 32: ICONS[32] },
    },
    background: firefox ? { scripts: ["background.js"] } : { service_worker: "background.js" },
    content_scripts: [
      {
        matches: ["http://*/*", "https://*/*"],
        js: ["content.js"],
        all_frames: true,
        run_at: "document_idle",
      },
      // Passkeys: the isolated-world side (the prompt, talking to the
      // background) and the page-world wrapper of navigator.credentials, both
      // in place before any page script runs.
      {
        matches: ["http://*/*", "https://*/*"],
        js: ["passkeys.js"],
        all_frames: true,
        run_at: "document_start",
      },
      {
        matches: ["http://*/*", "https://*/*"],
        js: ["webauthn.js"],
        all_frames: true,
        run_at: "document_start",
        world: "MAIN",
      },
    ],
    permissions: firefox ? ["nativeMessaging", "storage", "activeTab"] : ["nativeMessaging", "storage", "activeTab", "scripting"],
    host_permissions: ["http://*/*", "https://*/*"],
    commands: {
      "fill-login": {
        suggested_key: { default: "Ctrl+Shift+L", mac: "Command+Shift+L" },
        description: "Fill the first matching login",
      },
    },
    content_security_policy: {
      extension_pages: "script-src 'self'; object-src 'none'; base-uri 'none'",
    },
  };
  if (firefox) {
    m.browser_specific_settings = {
      gecko: {
        id: FIREFOX_ID,
        strict_min_version: FIREFOX_MIN,
        // Nothing leaves the computer; the only peer is the local HideOS app.
        data_collection_permissions: { required: ["none"] },
      },
    };
  } else {
    m.key = chromeKey.key;
    m.minimum_chrome_version = CHROME_MIN;
  }
  return m;
}

export { root };
