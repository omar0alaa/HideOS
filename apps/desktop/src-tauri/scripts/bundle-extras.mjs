// Builds what the installer carries beside the app, before `tauri build`
// (wired in as part of `beforeBuildCommand`; `dev` mode is part of
// `beforeDevCommand`):
//
// - hideos-native-host.exe, the browser extension's native messaging host.
//   `tauri build` bundles it as a sidecar (`bundle.externalBin`), which wants
//   it at src-tauri/binaries/hideos-native-host-<target triple>.exe and
//   installs it next to hideos-desktop.exe without the triple.
// - The unpacked Chrome/Opera/Edge extension, if apps/extension has been
//   built (apps/extension/dist/chrome), copied to src-tauri/extension-bundle/
//   and installed as the `extension` resource folder. Without it, a README
//   placeholder keeps the bundle config valid.
//
// `dev` only builds the host next to the debug app (target/debug), and never
// fails, so `pnpm tauri dev` still starts if the host is busy or broken.

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, rmSync, writeFileSync, copyFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const tauriDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const extensionDist = join(tauriDir, "..", "..", "extension", "dist", "chrome");
const dev = process.argv[2] === "dev";
const debug = dev || process.env.TAURI_ENV_DEBUG === "true";

function run(cmd, args) {
  return execFileSync(cmd, args, { cwd: tauriDir, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
}

function hostTriple() {
  const line = run("rustc", ["-vV"]).split("\n").find((l) => l.startsWith("host:"));
  if (!line) throw new Error("couldn't read the host target triple from `rustc -vV`");
  return line.slice("host:".length).trim();
}

function buildHost() {
  const host = hostTriple();
  const triple = process.env.TAURI_ENV_TARGET_TRIPLE || host;
  const args = ["build", "-p", "hide-native-host"];
  if (!debug) args.push("--release");
  if (triple !== host) args.push("--target", triple);
  console.log(`bundle-extras: cargo ${args.join(" ")}`);
  execFileSync("cargo", args, { cwd: tauriDir, stdio: "inherit" });

  const meta = JSON.parse(run("cargo", ["metadata", "--format-version", "1", "--no-deps"]));
  const exe = triple.includes("windows") ? ".exe" : "";
  const built = join(
    meta.target_directory,
    ...(triple !== host ? [triple] : []),
    debug ? "debug" : "release",
    `hideos-native-host${exe}`,
  );
  if (!existsSync(built)) throw new Error(`cargo didn't produce ${built}`);
  return { built, triple, exe };
}

function bundleHost({ built, triple, exe }) {
  const dir = join(tauriDir, "binaries");
  mkdirSync(dir, { recursive: true });
  const sidecar = join(dir, `hideos-native-host-${triple}${exe}`);
  copyFileSync(built, sidecar);
  console.log(`bundle-extras: native host -> ${sidecar}`);
}

function bundleExtension() {
  const out = join(tauriDir, "extension-bundle");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  if (existsSync(join(extensionDist, "manifest.json"))) {
    cpSync(extensionDist, out, { recursive: true });
    console.log(`bundle-extras: extension -> ${out}`);
  } else {
    writeFileSync(
      join(out, "README.txt"),
      "The browser extension wasn't built when this installer was made.\r\n" +
        "Build it in apps/extension (output: dist/chrome) and load that folder unpacked.\r\n",
    );
    console.log("bundle-extras: apps/extension/dist/chrome not found; bundling a placeholder");
  }
}

try {
  const host = buildHost();
  if (!dev) {
    bundleHost(host);
    bundleExtension();
  }
} catch (e) {
  if (dev) {
    console.warn(`bundle-extras: couldn't build the native host (${e.message}); the browser extension won't connect`);
  } else {
    console.error(`bundle-extras: ${e.message}`);
    process.exit(1);
  }
}
