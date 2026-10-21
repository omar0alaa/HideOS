// pnpm sign:firefox: signs dist/firefox as an unlisted (self-distributed)
// add-on with web-ext, so it stays installed in release Firefox.
//
// Credentials come only from the environment: WEB_EXT_API_KEY and
// WEB_EXT_API_SECRET (addons.mozilla.org > Developer Hub > Manage API Keys).
// web-ext reads them itself; this script never prints or passes them on the
// command line, where they'd show up in process listings.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { root } from "./manifest.mjs";

for (const name of ["WEB_EXT_API_KEY", "WEB_EXT_API_SECRET"]) {
  if (!process.env[name]) {
    console.error(`${name} isn't set. Create API keys at https://addons.mozilla.org/developers/addon/api/key/ and set both variables.`);
    process.exit(1);
  }
}

const source = join(root, "dist/firefox");
if (!existsSync(join(source, "manifest.json"))) {
  console.error("dist/firefox is missing; run `pnpm build` first.");
  process.exit(1);
}

// Run web-ext's own entry with this Node (no shell, so paths with spaces are safe).
const webExt = join(root, "node_modules/web-ext/bin/web-ext.js");
const result = spawnSync(
  process.execPath,
  [webExt, "sign", "--channel=unlisted", "--source-dir", source, "--artifacts-dir", join(root, "dist/signed")],
  { stdio: "inherit", cwd: root, env: process.env },
);
process.exit(result.status ?? 1);
