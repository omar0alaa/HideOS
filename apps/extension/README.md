# HideOS browser extension

Fills and saves website logins from the HideOS vault in Chrome, Edge, Opera and
Firefox. The protocol and the rules it follows are in
[`docs/browser-extension.md`](../../docs/browser-extension.md); this file is
about building, testing and the code layout.

## Commands

```sh
pnpm install
pnpm build          # dist/chrome (MV3 service worker, fixed ID) and dist/firefox (MV3 event page)
pnpm test           # vitest + jsdom
pnpm typecheck      # tsc --noEmit
pnpm lint:firefox   # web-ext lint on dist/firefox
pnpm zip            # build, then dist/hideos-chrome-<v>.zip and dist/hideos-firefox-<v>.zip
pnpm sign:firefox   # web-ext sign --channel=unlisted (needs WEB_EXT_API_KEY / WEB_EXT_API_SECRET)
pnpm icons          # regenerate static/icons from apps/desktop/src-tauri/icons/icon.png
pnpm watch          # rebuild both targets on change
```

## Installing a development build

- **Chrome, Edge, Opera:** open `chrome://extensions` (`edge://extensions`,
  `opera://extensions`), turn on developer mode, **Load unpacked**, pick
  `dist/chrome`. The `key` in the manifest pins the ID to
  `meiillcoaphofhdnfondgggbngckghog`, which is what the native host manifest allows.
- **Firefox:** `about:debugging` → This Firefox → **Load Temporary Add-on**, pick
  `dist/firefox/manifest.json` (gone after a restart), or install the signed
  `.xpi` from `pnpm sign:firefox`, which stays installed.

The extension needs HideOS running and its native host registered (the app does
that at startup and from Settings → Browser → Repair). Without the app, use the
mock host below.

## Testing with the mock host

`tools/mock-host.mjs` stands in for `hideos-native-host.exe` + the app. It speaks
native messaging on stdin/stdout and implements every op against sample logins
(GitHub, example.com, `localhost:3000`, and two public practice login pages:
<https://the-internet.herokuapp.com/login> with `tomsmith`, and
<https://practicetestautomation.com/practice-test-login/> with `student`).
Pairing is approved automatically after 1.5 s.

1. `pnpm mock-host:manifests` writes two host manifests into `.mock-host/`
   pointing at `tools/mock-host.cmd`, and **prints** the `reg add` commands. It
   doesn't change the registry; run the printed commands yourself, for example:

   ```bat
   reg add "HKCU\Software\Google\Chrome\NativeMessagingHosts\com.hideos.native" /ve /t REG_SZ /d "<path>\.mock-host\com.hideos.native.chrome.json" /f
   reg add "HKCU\Software\Mozilla\NativeMessagingHosts\com.hideos.native" /ve /t REG_SZ /d "<path>\.mock-host\com.hideos.native.firefox.json" /f
   ```

   This replaces the real app's registration for `com.hideos.native`. Starting
   HideOS (or Settings → Browser → Repair) writes the real one back. `node`
   must be on the PATH the browser sees.
2. Load the extension, click the toolbar button, **Pair with HideOS**. The code
   shows, and a second later the popup switches to the logins view.
3. Switches, in `%TEMP%\hideos-mock-host.json` (edit while the browser runs; each
   request re-reads it): `"locked": true`, `"disabled": true`, `"appDown": true`.
   Environment variables for the browser process do the same at first start:
   `HIDEOS_MOCK_LOCKED=1`, `HIDEOS_MOCK_DISABLED=1`, `HIDEOS_MOCK_APP_DOWN=1`,
   `HIDEOS_MOCK_DENY=1` (deny pairing), `HIDEOS_MOCK_PAIR_DELAY_MS`.
4. The mock writes op names and ids to stderr (Chrome: start it with
   `--enable-logging=stderr`); never passwords. Saved logins live in memory only.

Don't submit real passwords to real sites while the mock is registered: it keeps
whatever you save in memory until the browser closes the port.

## Layout

```
src/
  shared/      protocol types (the doc's messages), internal messages, URL helpers,
               the chrome/browser API pick, the inline SVG logo
  background/  native.ts      one native port, id matching, timeouts, reconnect, idle close
               controller.ts  token, status state machine, pairing, save captures, never-list
               frames.ts      which frame in a tab gets popup/shortcut fills
               index.ts       wiring: messages, Ctrl+Shift+L, tab cleanup, install-time injection
  content/     detect.ts      login form detection (pure DOM)
               visibility.ts  "visible field" rules (honeypots are not)
               scanner.ts     throttled MutationObserver rescans
               fill.ts        native value setter + input/change events
               capture.ts     submit / click / Enter capture
               inline.ts      field icon + dropdown, closed shadow root
               savebar.ts     save / update bar, closed shadow root, top frame only
               frames.ts      same-origin-as-top rule
               main.ts        wiring (APIs injected, so tests run it in jsdom)
  popup/       popup.html/css/ts
tools/         build, manifest generator (permissions explained there), icons, zip,
               sign, mock host
tests/         vitest suites and fixture pages
```

## Notes

- Nothing stores or logs passwords. The token is the only secret in
  `storage.local`; the never-save list is the only other thing there.
- The in-page UI is in closed shadow roots and uses inline SVG, so there are no
  `web_accessible_resources` for pages to probe.
- Picking a login in the inline menu is refused if the page faded the menu
  (opacity / blur on `<html>`) or covered the click point (clickjacking guard).
- Firefox's build is not minified, to make AMO review easier.
