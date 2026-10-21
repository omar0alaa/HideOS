// pnpm mock-host:manifests: writes native messaging host manifests that point
// at tools/mock-host.cmd into .mock-host/, and prints the registry commands to
// register them. It does NOT touch the registry itself; run the printed
// commands yourself if you want to (see README.md, "Testing with the mock host").

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { FIREFOX_ID, root } from "./manifest.mjs";

const chromeId = JSON.parse(readFileSync(join(root, "chrome-key.json"), "utf8")).id;
const dir = join(root, ".mock-host");
const hostPath = join(root, "tools", "mock-host.cmd");
mkdirSync(dir, { recursive: true });

const base = { name: "com.hideos.native", description: "HideOS mock native host (development)", path: hostPath, type: "stdio" };
const chromeManifest = join(dir, "com.hideos.native.chrome.json");
const firefoxManifest = join(dir, "com.hideos.native.firefox.json");
writeFileSync(chromeManifest, JSON.stringify({ ...base, allowed_origins: [`chrome-extension://${chromeId}/`] }, null, 2));
writeFileSync(firefoxManifest, JSON.stringify({ ...base, allowed_extensions: [FIREFOX_ID] }, null, 2));

const keys = [
  ["Google\\Chrome", chromeManifest],
  ["Microsoft\\Edge", chromeManifest],
  ["Mozilla", firefoxManifest],
];
console.log(`Wrote\n  ${chromeManifest}\n  ${firefoxManifest}\n`);
console.log("To use the mock host, run these yourself (this overrides the real HideOS registration until the app re-registers at startup):\n");
for (const [browser, manifest] of keys) {
  console.log(`reg add "HKCU\\Software\\${browser}\\NativeMessagingHosts\\com.hideos.native" /ve /t REG_SZ /d "${manifest}" /f`);
}
console.log("\nTo undo, start HideOS (it rewrites these keys), or:\n");
for (const [browser] of keys) {
  console.log(`reg delete "HKCU\\Software\\${browser}\\NativeMessagingHosts\\com.hideos.native" /f`);
}
