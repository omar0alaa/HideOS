// Styles for the in-page UI (inline icon, dropdown, save bar). They live in
// closed shadow roots, so page CSS can't reach in and ours can't leak out.
// Colours are the desktop app's Daylight / Midnight presets.

export const BASE_CSS = `
:host { all: initial; }
* { box-sizing: border-box; }
.theme {
  --bg: #eef1f7; --surface: #ffffff; --surface-2: #f6f8fc; --hover: #e7ebf3;
  --border: #e4e8f1; --border-strong: #ced5e3;
  --text: #10131b; --text-2: #474e5f; --muted: #5e6779;
  --accent: #4b56cf; --accent-hover: #3b46ba; --accent-soft: #e6e9fb; --accent-text: #ffffff;
  --shadow: 0 1px 2px rgb(18 24 44 / .06), 0 14px 34px -14px rgb(40 48 120 / .35);
  --edge: rgb(255 255 255 / .8);
  font: 13px/1.4 "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, sans-serif;
  color: var(--text);
  -webkit-font-smoothing: antialiased;
}
@media (prefers-color-scheme: dark) {
  .theme {
    --bg: #0a0e17; --surface: #131827; --surface-2: #1a2032; --hover: #242b40;
    --border: #232a3c; --border-strong: #374057;
    --text: #e9ecf5; --text-2: #b3bbd0; --muted: #8d96ad;
    --accent: #8f9bff; --accent-hover: #a7b1ff; --accent-soft: #232a4e; --accent-text: #0a0e17;
    --shadow: 0 1px 2px rgb(0 0 0 / .45), 0 16px 36px -16px rgb(0 0 0 / .85);
    --edge: rgb(255 255 255 / .06);
  }
}
button { font: inherit; color: inherit; margin: 0; }
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  height: 30px; padding: 0 14px; border-radius: 999px; cursor: pointer; white-space: nowrap;
  border: 1px solid var(--border-strong); background: var(--surface); color: var(--text);
  font-weight: 500; transition: background .15s, border-color .15s, box-shadow .15s;
}
.btn:hover { background: var(--hover); }
.btn.primary {
  border-color: transparent; color: var(--accent-text); font-weight: 600;
  background: linear-gradient(135deg, color-mix(in srgb, var(--accent) 82%, #fff), var(--accent) 60%);
  box-shadow: 0 8px 18px -10px color-mix(in srgb, var(--accent) 80%, transparent);
}
.btn.primary:hover { background: linear-gradient(135deg, var(--accent), var(--accent-hover)); }
.btn.ghost { border-color: transparent; background: transparent; }
.btn.ghost:hover { background: var(--hover); }
.btn.link { border: 0; background: none; padding: 0 6px; color: var(--muted); height: 30px; }
.btn.link:hover { color: var(--text); text-decoration: underline; }
.btn:focus-visible, .item:focus-visible, .x:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
`;

export const INLINE_CSS = `
${BASE_CSS}
.layer { position: fixed; inset: 0 auto auto 0; width: 0; height: 0; }
.icon {
  position: fixed; width: 22px; height: 22px; padding: 2px; border: 0; border-radius: 7px;
  background: transparent; cursor: pointer; pointer-events: auto; display: grid; place-items: center;
  opacity: .92; transition: transform .12s, opacity .12s, background .12s;
}
.icon:hover { opacity: 1; transform: scale(1.08); background: rgb(75 86 207 / .10); }
.icon svg { display: block; filter: drop-shadow(0 1px 1.5px rgb(30 36 90 / .25)); }
.menu {
  position: fixed; pointer-events: auto; min-width: 250px; max-width: 360px; max-height: 320px; overflow: auto;
  background: var(--surface); border: 1px solid var(--edge); border-radius: 14px; box-shadow: var(--shadow), 0 0 0 1px var(--border);
  padding: 6px; animation: pop .14s cubic-bezier(.2,.7,.3,1);
}
@keyframes pop { from { opacity: 0; transform: translateY(-4px) scale(.98); } to { opacity: 1; transform: none; } }
.head { display: flex; align-items: center; gap: 8px; padding: 6px 8px 8px; font-size: 12px; font-weight: 600; color: var(--muted); letter-spacing: .02em; }
.item {
  display: flex; align-items: center; gap: 10px; width: 100%; padding: 8px 10px; border: 0; border-radius: 10px;
  background: transparent; text-align: left; cursor: pointer;
}
.item:hover, .item:focus { background: var(--accent-soft); outline: none; }
.avatar {
  flex: none; width: 28px; height: 28px; border-radius: 9px; display: grid; place-items: center;
  font-weight: 700; font-size: 13px; color: var(--accent); background: color-mix(in srgb, var(--accent) 14%, transparent);
}
.lines { min-width: 0; display: grid; }
.title { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.user { color: var(--muted); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.msg { padding: 6px 10px 10px; color: var(--text-2); }
.msg .btn { margin-top: 10px; }
.msg.notice { color: var(--text); font-weight: 600; }
`;

export const BAR_CSS = `
${BASE_CSS}
.bar {
  position: fixed; top: 14px; right: 16px; width: min(400px, calc(100vw - 32px)); pointer-events: auto;
  display: grid; grid-template-columns: auto 1fr auto; gap: 4px 12px; align-items: start;
  padding: 14px 14px 12px 16px; border-radius: 18px;
  background: var(--surface); border: 1px solid var(--edge); box-shadow: var(--shadow), 0 0 0 1px var(--border);
  animation: slide .22s cubic-bezier(.2,.7,.3,1);
}
@keyframes slide { from { opacity: 0; transform: translateY(-10px); } to { opacity: 1; transform: none; } }
@media (prefers-reduced-motion: reduce) { .bar { animation: none; } }
.logo { grid-row: span 2; padding-top: 1px; }
.text { min-width: 0; }
.q { font-size: 14px; font-weight: 600; }
.sub { color: var(--muted); font-size: 12px; margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.x { border: 0; background: none; width: 26px; height: 26px; border-radius: 8px; cursor: pointer; color: var(--muted); font-size: 16px; line-height: 1; }
.x:hover { background: var(--hover); color: var(--text); }
.actions { grid-column: 2 / 4; display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-top: 8px; }
.spacer { flex: 1; }
.err { grid-column: 2 / 4; color: #c22f2f; font-size: 12px; }
`;

export const PASSKEY_CSS = `
${BAR_CSS}
.list { grid-column: 2 / 4; display: grid; gap: 2px; margin-top: 8px; max-height: 240px; overflow: auto; }
.item {
  display: flex; align-items: center; gap: 10px; width: 100%; padding: 8px 10px; border: 0; border-radius: 10px;
  background: transparent; text-align: left; cursor: pointer;
}
.item:hover, .item:focus-visible { background: var(--accent-soft); }
.item:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.item:disabled { cursor: default; opacity: .6; }
.avatar {
  flex: none; width: 28px; height: 28px; border-radius: 9px; display: grid; place-items: center;
  font-weight: 700; font-size: 13px; color: var(--accent); background: color-mix(in srgb, var(--accent) 14%, transparent);
}
.lines { min-width: 0; display: grid; }
.title { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.user { color: var(--muted); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.btn:disabled { cursor: default; opacity: .6; }
`;
