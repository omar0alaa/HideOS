// Builds the Android app: `tauri android build`, with a fallback for Windows
// without Developer Mode. Run through `pnpm android:build`, which sets
// ANDROID_HOME / NDK_HOME / JAVA_HOME and the keystore properties path first.
//
//   pnpm android:build                          # signed release APK, arm64
//   pnpm android:build --debug                  # debug APK, arm64
//   pnpm android:build --universal              # release APK for all four ABIs
//   pnpm android:build --target aarch64 --target x86_64 --aab
//
// Why the fallback: the Tauri CLI symlinks the Rust library into
// gen/android/app/src/main/jniLibs, and Windows only lets ordinary accounts
// create symlinks in Developer Mode. If that's what fails, this builds each
// target with the CLI (which compiles everything and generates the Gradle
// inputs before it stops at the symlink), copies the libraries instead, and
// runs Gradle without its Rust tasks. With Developer Mode on, the CLI simply
// succeeds and nothing else happens.

import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const TARGETS = {
  aarch64: { triple: "aarch64-linux-android", abi: "arm64-v8a", arch: "arm64" },
  armv7: { triple: "armv7-linux-androideabi", abi: "armeabi-v7a", arch: "arm" },
  i686: { triple: "i686-linux-android", abi: "x86", arch: "x86" },
  x86_64: { triple: "x86_64-linux-android", abi: "x86_64", arch: "x86_64" },
};
const LIB = "libhideos_desktop_lib.so";

const appDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = join(appDir, "..", "..");
const androidDir = join(appDir, "src-tauri", "gen", "android");

const argv = process.argv.slice(2).filter((a) => a !== "--");
const debug = argv.includes("--debug");
const aab = argv.includes("--aab");
let targets = [];
for (let i = 0; i < argv.length; i++) if (argv[i] === "--target") targets.push(argv[++i]);
if (argv.includes("--universal")) targets = Object.keys(TARGETS);
if (!targets.length) targets = ["aarch64"];
for (const t of targets) if (!TARGETS[t]) fail(`unknown target ${t} (use ${Object.keys(TARGETS).join(", ")})`);

const profile = debug ? "debug" : "release";
const cap = (s) => s[0].toUpperCase() + s.slice(1);

function fail(message) {
  console.error(`android-build: ${message}`);
  process.exit(1);
}

/** Runs a command, echoing its output, and returns { status, output }. */
function run(cmd, args, cwd, shell = process.platform === "win32") {
  console.log(`\n> ${cmd} ${args.join(" ")}`);
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", shell, maxBuffer: 1 << 30 });
  process.stdout.write(r.stdout ?? "");
  process.stderr.write(r.stderr ?? "");
  return { status: r.status ?? 1, output: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

const symlinkRefused = (output) => output.includes("Creation symbolic link is not allowed");

function tauriBuild(forTargets) {
  const args = ["tauri", "android", "build", aab ? "--aab" : "--apk", "--ci"];
  if (debug) args.push("--debug");
  for (const t of forTargets) args.push("--target", t);
  return run("pnpm", args, appDir);
}

// 1. The normal way.
const first = tauriBuild(targets);
if (first.status === 0) {
  report();
  process.exit(0);
}
if (!symlinkRefused(first.output)) fail("`tauri android build` failed (see above).");
console.log("\nandroid-build: Windows refused the symlink (Developer Mode is off); copying the library instead.");

// 2. Each target through the CLI (it stops after compiling), then copy.
for (const [i, t] of targets.entries()) {
  const r = i === 0 ? first : tauriBuild([t]);
  if (r.status !== 0 && !symlinkRefused(r.output)) fail(`building ${t} failed (see above).`);
  const { triple, abi } = TARGETS[t];
  const lib = join(repoRoot, "target", triple, profile, LIB);
  if (!existsSync(lib)) fail(`${lib} wasn't built.`);
  const dest = join(androidDir, "app", "src", "main", "jniLibs", abi);
  mkdirSync(dest, { recursive: true });
  copyFileSync(lib, join(dest, LIB));
  console.log(`android-build: copied ${triple} → jniLibs/${abi}`);
}

// 3. Gradle without the Rust tasks (they'd try the symlink again).
const flavor = targets.length === 1 ? TARGETS[targets[0]].arch : "universal";
const task = `${aab ? "bundle" : "assemble"}${cap(flavor)}${cap(profile)}`;
// Only the targets in -PtargetList get a Rust task (buildSrc's RustPlugin).
const skip = [`rustBuildUniversal${cap(profile)}`, ...targets.map((t) => `rustBuild${cap(TARGETS[t].arch)}${cap(profile)}`)];
const gradleArgs = [
  task,
  ...skip.flatMap((s) => ["-x", s]),
  `-PtargetList=${targets.join(",")}`,
  `-ParchList=${targets.map((t) => TARGETS[t].arch).join(",")}`,
  `-PabiList=${targets.map((t) => TARGETS[t].abi).join(",")}`,
];
const gradle =
  process.platform === "win32"
    ? run("cmd.exe", ["/d", "/c", ".\\gradlew.bat", ...gradleArgs], androidDir, false)
    : run("./gradlew", gradleArgs, androidDir, false);
if (gradle.status !== 0) fail("Gradle failed (see above).");
report();

function report() {
  const out = join(androidDir, "app", "build", "outputs", aab ? "bundle" : "apk");
  const found = [];
  const walk = (d) => {
    if (!existsSync(d)) return;
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(apk|aab)$/.test(f)) found.push(p);
    }
  };
  walk(out);
  console.log("\nandroid-build: outputs");
  for (const f of found) console.log(`  ${f}  (${(statSync(f).size / 1048576).toFixed(1)} MB, ${statSync(f).mtime.toISOString()})`);
}
