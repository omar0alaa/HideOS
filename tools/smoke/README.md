# End-to-end checks on a built app

These drive a release build of the Windows app the way a person and a browser would. Each run makes
its own vault, data folder (`HIDE_DATA_DIR`), agent pipe and WebView profile under a work folder you
give it, so it never touches your real vault, settings, PIN or pairings.

```
pnpm --dir apps/desktop tauri build          # with CARGO_TARGET_DIR=target\dist
cargo build --release -p hide-cli            # same target dir

# Unlock, PIN on the security chip, password change, recovery, key file, Trash,
# file encryption, the activity log; starts from a vault made by the 0.9.0 CLI.
node tools/smoke/app.mjs target/dist/release/hideos-desktop.exe <hide-0.9.0.exe> target/dist/release/hide.exe <work folder>

# Plays the browser extension's part through the real native host: pairing,
# first-fill approval, site matching, saving, passkeys (checked with
# @simplewebauthn/server, installed in the folder you pass).
node tools/smoke/browser-channel.mjs target/dist/release <work folder> <folder with node_modules>
```

`screenshots.mjs` takes screenshots of the mock-backend dev server (`pnpm dev`) with headless Edge:
`node tools/smoke/screenshots.mjs <out folder> '[{"name":"home","url":"http://127.0.0.1:1420/?unlocked"}]'`.

Notes:

- `app.mjs` makes a real key in the PC's TPM for the PIN check and removes it again. It makes no
  wrong-PIN tries against the chip.
- For the USB key, `app.mjs` maps a spare drive letter onto a folder in the work folder (`subst`)
  and removes the mapping again: plugging in and pulling out are real to the app, and nothing is
  written to a real drive.
- Both scripts start the app with a WebView2 debugging port; that only works with a WebView profile
  of its own, which they set (`WEBVIEW2_USER_DATA_FOLDER`).
