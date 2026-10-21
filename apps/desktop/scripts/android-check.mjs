// `cargo check` (or clippy, with `clippy` as the first argument) of the app
// for Android, outside Gradle. Run through `pnpm android:check`, which sets
// ANDROID_HOME / NDK_HOME / JAVA_HOME first (scripts/android-env.ps1).
//
//   pnpm android:check                 # aarch64-linux-android
//   pnpm android:check clippy          # clippy -D warnings for the same target
//   pnpm android:check -- --target x86_64-linux-android

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

const MIN_SDK = 28;
const args = process.argv.slice(2).filter((a) => a !== "--");
const clippy = args[0] === "clippy";
if (clippy) args.shift();
const ti = args.indexOf("--target");
const target = ti >= 0 ? args.splice(ti, 2)[1] : "aarch64-linux-android";

const ndk = process.env.NDK_HOME;
if (!ndk || !existsSync(ndk)) {
  console.error("NDK_HOME isn't set; run this through `pnpm android:check`.");
  process.exit(1);
}
const host = process.platform === "win32" ? "windows-x86_64" : process.platform === "darwin" ? "darwin-x86_64" : "linux-x86_64";
const bin = join(ndk, "toolchains", "llvm", "prebuilt", host, "bin");
const clangTarget = target === "armv7-linux-androideabi" ? "armv7a-linux-androideabi" : target;
const ext = process.platform === "win32" ? ".cmd" : "";
const clang = join(bin, `${clangTarget}${MIN_SDK}-clang${ext}`);
const key = target.replaceAll("-", "_");

const env = {
  ...process.env,
  [`CC_${key}`]: clang,
  [`CXX_${key}`]: join(bin, `${clangTarget}${MIN_SDK}-clang++${ext}`),
  [`AR_${key}`]: join(bin, `llvm-ar${process.platform === "win32" ? ".exe" : ""}`),
  [`CARGO_TARGET_${key.toUpperCase()}_LINKER`]: clang,
};

const cargoArgs = clippy
  ? ["clippy", "-p", "hideos-desktop", "--target", target, ...args, "--", "-D", "warnings"]
  : ["check", "-p", "hideos-desktop", "--target", target, ...args];
console.log(`cargo ${cargoArgs.join(" ")}`);
const r = spawnSync("cargo", cargoArgs, { stdio: "inherit", env, shell: false });
process.exit(r.status ?? 1);
