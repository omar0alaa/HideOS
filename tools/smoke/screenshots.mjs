// Headless Edge + DevTools protocol: load pages, run a bit of JS, screenshot.
// Usage: node shoot.mjs <outDir> '<json array of {name,url,w,h,dark,wait,js[]}>'
// Each `js` string runs in the page, 700 ms apart, before the screenshot.
import { spawn } from "node:child_process";
import { writeFileSync, mkdtempSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [, , outDir, shotsJson] = process.argv;
const shots = JSON.parse(shotsJson);
mkdirSync(outDir, { recursive: true });
const edge = "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe";
// A random port, so several runs can go at once.
const port = 9300 + Math.floor(Math.random() * 600);
const proc = spawn(
  edge,
  ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${mkdtempSync(join(tmpdir(), "edge-"))}`, "--hide-scrollbars", "about:blank"],
  { stdio: "ignore" },
);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let targets;
for (let i = 0; i < 50; i++) {
  try {
    targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    if (targets.length) break;
  } catch {}
  await sleep(200);
}
const page = targets.find((t) => t.type === "page");
const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let n = 0;
const pending = new Map();
ws.onmessage = (m) => {
  const d = JSON.parse(m.data);
  if (d.id && pending.has(d.id)) {
    pending.get(d.id)(d);
    pending.delete(d.id);
  }
};
const send = (method, params = {}) =>
  new Promise((r) => {
    const id = ++n;
    pending.set(id, r);
    ws.send(JSON.stringify({ id, method, params }));
  });
await send("Page.enable");
try {
  for (const s of shots) {
    await send("Emulation.setDeviceMetricsOverride", { width: s.w ?? 1280, height: s.h ?? 860, deviceScaleFactor: 1, mobile: false });
    await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: s.dark ? "dark" : "light" }] });
    await send("Page.navigate", { url: s.url });
    await sleep(s.wait ?? 2500);
    for (const js of s.js ?? []) {
      const r = await send("Runtime.evaluate", { expression: js, awaitPromise: true });
      if (r.result?.exceptionDetails) console.log(s.name, "js error", JSON.stringify(r.result.exceptionDetails.exception?.description ?? r.result.exceptionDetails.text));
      await sleep(700);
    }
    const shot = await send("Page.captureScreenshot", { format: "png" });
    writeFileSync(join(outDir, `${s.name}.png`), Buffer.from(shot.result.data, "base64"));
    console.log("saved", join(outDir, `${s.name}.png`));
  }
} finally {
  ws.close();
  proc.kill();
}
