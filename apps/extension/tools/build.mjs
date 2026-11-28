// pnpm build: bundles the TypeScript with esbuild and writes dist/chrome and
// dist/firefox, each a complete unpacked extension. `--watch` rebuilds on change.

import { context, build } from "esbuild";
import { cpSync, existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { manifest, root } from "./manifest.mjs";

const watch = process.argv.includes("--watch");
const targets = /** @type {const} */ (["chrome", "firefox"]);

const entries = {
  background: join(root, "src/background/index.ts"),
  content: join(root, "src/content/index.ts"),
  passkeys: join(root, "src/content/passkeys-entry.ts"),
  webauthn: join(root, "src/page/webauthn.ts"),
  popup: join(root, "src/popup/popup.ts"),
};

function copyStatic(outdir, target) {
  mkdirSync(outdir, { recursive: true });
  cpSync(join(root, "src/popup/popup.html"), join(outdir, "popup.html"));
  cpSync(join(root, "src/popup/popup.css"), join(outdir, "popup.css"));
  const icons = join(root, "static/icons");
  if (!existsSync(join(icons, "128.png"))) throw new Error("static/icons is missing; run `pnpm icons` first");
  cpSync(icons, join(outdir, "icons"), { recursive: true });
  writeFileSync(join(outdir, "manifest.json"), JSON.stringify(manifest(target), null, 2) + "\n");
}

function options(target) {
  const outdir = join(root, "dist", target);
  return {
    entryPoints: entries,
    outdir,
    bundle: true,
    format: "iife",
    target: target === "firefox" ? ["firefox140"] : ["chrome116"],
    // Firefox gets readable output: AMO reviewers may read it (and may ask for
    // this source tree, which builds it reproducibly with `pnpm build`).
    minify: !watch && target === "chrome",
    sourcemap: watch ? "inline" : false,
    legalComments: "none",
    charset: "utf8",
    logLevel: "warning",
    define: { "process.env.NODE_ENV": '"production"' },
  };
}

if (watch) {
  for (const target of targets) {
    const outdir = join(root, "dist", target);
    copyStatic(outdir, target);
    const ctx = await context(options(target));
    await ctx.watch();
  }
  console.log("watching src/ (dist/chrome, dist/firefox)");
} else {
  rmSync(join(root, "dist"), { recursive: true, force: true });
  for (const target of targets) {
    const outdir = join(root, "dist", target);
    await build(options(target));
    copyStatic(outdir, target);
    console.log(`built dist/${target}`);
  }
}
