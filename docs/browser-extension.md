# Browser extension: design and protocol

The HideOS browser extension fills and saves website logins in Chrome, Opera, Edge and Firefox.
It has no password store of its own: every login lives in the vault, so there is nothing to keep in
sync. The extension asks the desktop app for what it needs, request by request.

```
extension (Manifest V3)                native host                     desktop app
background ── native messaging ──► hideos-native-host.exe ── named pipe ──► agent server
 (stdio, length-prefixed JSON)       (thin relay, no state)   (agent protocol v2)
```

Nothing listens on a network port. The browser starts the native host itself, and the host connects
to the same per-user named pipe the `hide` CLI uses (`\\.\pipe\hideos-agent-<user>`, or
`HIDE_AGENT_PIPE`).

## Identifiers

| What | Value |
|---|---|
| Native host name | `com.hideos.native` |
| Chrome / Opera / Edge extension ID | `meiillcoaphofhdnfondgggbngckghog`, fixed by the `key` in `apps/extension/chrome-key.json` |
| Firefox add-on ID | `hideos@omar0alaa.github.io` |
| Native host binary | `hideos-native-host.exe`, installed next to `hideos-desktop.exe` |

## Native host registration (done by the desktop app)

At startup, and again from **Settings → Browser → Repair**, the app writes two host manifests to
`%LOCALAPPDATA%\HideOS\native-messaging\` and points these per-user registry keys (HKCU, so no
admin rights) at them:

| Browser | Registry key (default value = manifest path) | Manifest |
|---|---|---|
| Chrome, and Opera (which reads Chrome's key) | `Software\Google\Chrome\NativeMessagingHosts\com.hideos.native` | Chrome style |
| Chromium | `Software\Chromium\NativeMessagingHosts\com.hideos.native` | Chrome style |
| Edge | `Software\Microsoft\Edge\NativeMessagingHosts\com.hideos.native` | Chrome style |
| Firefox | `Software\Mozilla\NativeMessagingHosts\com.hideos.native` | Firefox style |

Chrome-style manifest: `{"name","description","path","type":"stdio","allowed_origins":["chrome-extension://meiillcoaphofhdnfondgggbngckghog/"]}`.
Firefox-style manifest: same, but `"allowed_extensions":["hideos@omar0alaa.github.io"]` instead of
`allowed_origins`. `path` is the absolute path of `hideos-native-host.exe`.

The files are `com.hideos.native.json` (Chrome style, shared by the three Chromium keys) and
`com.hideos.native.firefox.json`. Checked against the browsers' own docs: Opera's extension docs
name the Chrome key (`Software\Google\Chrome\NativeMessagingHosts`, which Chrome reads under HKCU
as well as HKLM), Edge falls back to the Chrome and Chromium keys when its own is missing, and
Firefox reads `HKCU\Software\Mozilla\NativeMessagingHosts\<name>`. The uninstaller removes the keys
and manifests. Setting `HIDE_SKIP_BROWSER_REGISTRATION=1` makes the app skip the startup
registration (for test builds that shouldn't repoint the browsers at themselves).

The host is a console program: Chrome-family browsers start console hosts hidden and Firefox starts
hosts with `CREATE_NO_WINDOW`, so no window appears.

## Framing

- **Browser ↔ host:** the standard native messaging framing: a 4-byte little-endian length, then
  that many bytes of UTF-8 JSON. Host-to-browser messages are capped at 1 MB by the browser.
- **Host ↔ app:** the existing agent protocol. One connection per request, a `RequestEnvelope`
  with `v: 2`, one `Response` back.

For each message from the browser the host opens the pipe, sends
`{"v":2,"request":{"type":"browser","browser":<string>,"token":<string|null>,"op":<op>}}`, waits for
the response and writes it back to the browser with the same `id`. Messages are handled
concurrently (a thread and a pipe connection each, up to 16 at once), so a `pair` waiting for the
user doesn't hold up other requests on the same port; replies go out whole, in the order they
finish, so match them by `id`. `browser` is what the host knows
about its caller: Chrome passes the calling origin (`chrome-extension://<id>/`) as the first
argument, which the host sends as is; Firefox passes the manifest path and the add-on ID, which the
host sends as `firefox:<add-on ID>`. The host never caches anything and exits when the browser
closes stdin, after giving open requests up to 5 seconds (the browsers stop it a few seconds after
closing stdin anyway). When the host's pipe connection for a waiting `pair` closes, the app drops
that pairing dialog.

The app answers `{"type":"browser","result":{"op":"<op>","data":{...}}}` or the usual
`{"type":"error","code":…,"message":…}`; the host forwards only `data` as `result`, so the
extension sees exactly the shapes below. A message over 1 MB from the browser is read and thrown
away and gets an `invalid` error, with its `id` if a numeric `"id"` appears in its first 4 KB (else
`id` null); the host carries on. Unparseable JSON or an unknown op gets `invalid` with the
message's `id` when it can be read.

If the app isn't running, the host answers `{"id":…,"error":{"code":"app_not_running",…}}`.

## Messages (extension → host → app)

Every request: `{"id": number, "token": string | null, "op": {"type": "...", ...}}`.
Every reply: `{"id": number, "result": {...}}` or `{"id": number, "error": {"code": string, "message": string}}`.

| op | Needs token | Request fields | Result |
|---|---|---|---|
| `hello` | no | | `{ paired, unlocked, enabled, appVersion }` (`paired`: the token is known) |
| `pair` | no | `browserName` (e.g. "Chrome"), `code` (6 digits the extension shows) | `{ token }` once the user approves in the app; error `denied` or `timeout` (2 minutes) |
| `pair_cancel` | no | `code` (of the `pair` to withdraw) | `{}`; closes that pairing dialog, and the waiting `pair` gets `denied`. `{}` too if nothing matches |
| `unpair` | yes | | `{}`; works while the vault is locked |
| `list` | yes | `url` (the page's top-level URL) | `{ logins: [{ id, title, username, hasTotp }] }`, matches only, never passwords |
| `fill` | yes | `url`, `id` | `{ username, password, totp }` (`totp` is the current code or null) |
| `check_save` | yes | `url`, `username`, `password` | `{ status: "new" \| "changed" \| "same", id? }`, compared inside the app |
| `save` | yes | `url`, `username`, `password`, optional `id` (update that entry), optional `title` | `{ id, outcome: "created" \| "updated" }` |
| `generate` | yes | optional `length` (default 20) | `{ password }` |
| `open_app` | no | | `{}`; shows and focuses the main window (e.g. to unlock) |

Error codes: `app_not_running`, `disabled` (turned off in Settings), `unpaired` (missing or unknown
token), `locked`, `denied`, `timeout`, `not_found`, `mismatch` (the entry doesn't belong to this
site), `invalid`, `internal`.

Details as implemented by the app:

- Login `id`s are UUID strings; a malformed one makes the whole message `invalid`, an unknown one
  gets `not_found`.
- `hello` always answers, even when the extension is turned off (`enabled: false`), so the popup can
  say so. Every other op gets `disabled` then.
- `pair`: `code` must be exactly 6 digits (`invalid` otherwise). Only one pairing waits at a time;
  a second one gets `denied` while the first is open. Pairing works while the vault is locked.
- `list` on a page that isn't `http:`/`https:` returns `{ logins: [] }`; `fill`, `check_save` and
  `save` get `invalid` for such a URL. Exact host matches come first, then the most recently used.
- `fill`: `totp` is null when the login has no 2FA secret.
- `check_save` matches the username trimmed and case-insensitively among this site's logins:
  `same` if one has this password, else `changed` (its `id`) if one has this username, else `new`.
- `save` without `id` titles the login after the page host (`github.com`, `localhost:3000`),
  adding ` (<username>)` or a number if that title is taken; the URL saved is the page origin
  (e.g. `https://www.github.com`). An empty password is `invalid`.
- `generate`: `length` 8 to 128, default 20; letters, digits and symbols.
- `pair_cancel` only withdraws a pairing with the same `code` from the same caller (the `browser`
  the host reported). Like `pair`, it gets `disabled` when the extension is turned off (which also
  denies any waiting pairing).

## Pairing

1. The extension makes a random 6-digit code and shows it in its popup, then sends `pair`.
2. The app shows a dialog: "Pair Chrome with HideOS? Make sure the browser shows 482 913." with
   **Pair** and **Deny**. Nothing is paired without that click.
3. On **Pair**, the app makes a 32-byte random token, stores only its SHA-256 with the browser name,
   pairing date and last-used date in `browsers.json` in the app config folder, and returns the
   token. The extension keeps it in `storage.local`.
4. **Settings → Browser** lists paired browsers with **Revoke**. A revoked or unknown token gets
   `unpaired`, and the extension shows the pairing screen again.

## Which logins match a page (decided by the app, never the extension)

- Only `http:` and `https:` pages. Only login entries, and only their stored URLs.
- Hosts are compared lower-cased, with a leading `www.` ignored.
- A login matches when the page host equals the entry host, or when the entry host is a registrable
  domain (public suffix list, eTLD+1) and the page host is a subdomain of it. So `github.com`
  matches `gist.github.com`, but `a.example.com` doesn't match `b.example.com`, and `github.com`
  never matches `github.com.evil.io`.
- IP addresses and `localhost` match exactly, port included.
- If the stored URL is `https:`, an `http:` page doesn't match (no downgrade). A stored URL without
  a scheme (`github.com/login`) counts as `https:`; stored URLs with other schemes never match.
- If the stored URL has an explicit port, the page must use the same port.
- `fill` and `save` with an `id` re-check the match, so a stale or forged id gets `mismatch`.

## Security rules

- Every op except `hello`, `pair`, `pair_cancel` and `open_app` needs a valid token, and everything
  but `hello`, `pair`, `pair_cancel`, `open_app`, `generate` and `unpair` needs the vault unlocked
  (`locked` otherwise).
- The app checks that the process on the other end of the pipe is the `hideos-native-host.exe` that
  sits next to the app's own executable. Anything else gets `denied` for browser ops.
- **Settings → Browser → Allow the browser extension** (on by default) turns every browser op into
  `disabled` when off.
- `fill` counts as user activity for auto-lock; `list` doesn't.
- Passwords only travel in `fill` replies and `save`/`check_save` requests. The extension never
  stores them: no caching, no `storage`, nothing in logs.
- The extension fills only on a user action: clicking the HideOS icon in a login field, choosing a
  login in the popup, or the keyboard shortcut (Ctrl+Shift+L). It never fills on page load.
- It fills only into frames whose origin is the same as the top-level page, and only into visible
  fields.

## Extension behaviour

- **Inline icon:** a small HideOS icon inside username and password fields on pages that have a
  login form. Clicking it opens a list of matching logins (title and username); picking one fills
  the username and password. Locked vault: the list says so and offers **Open HideOS**.
- **Shortcut:** Ctrl+Shift+L fills the first match into the focused form.
- **Saving:** when a form with a password field is submitted (submit event, a click on its submit
  button, or Enter in the password field), the content script captures the username and password
  and hands them to the background. The background asks `check_save` and shows a bar at the top of
  the page: "Save this login to HideOS?" for `new`, "Update the password for omar0alaa?" for
  `changed`, nothing for `same`. Buttons: **Save** or **Update**, **Not now**, and **Never for this
  site** (a per-site list in `storage.local`). The captured password is dropped after the bar
  closes or after 2 minutes.
- **Popup:** HideOS status (not running, not paired with the pairing code, locked, unlocked),
  matching logins for the current tab with **Fill** and **Copy username**, a password generator, and
  **Open HideOS**.
- **Look:** matches the desktop app (soft cards, pill buttons) and follows the system light/dark
  setting.

## Building and installing

- `apps/extension`: TypeScript, built with esbuild into `dist/chrome` (Manifest V3 service worker,
  with the `key` from `chrome-key.json`) and `dist/firefox` (Manifest V3 `background.scripts`,
  `browser_specific_settings.gecko.id`).
- Chrome, Opera, Edge: load `dist/chrome` with **Load unpacked** in developer mode.
- The desktop installer carries `hideos-native-host.exe` (a Tauri sidecar, installed next to
  `hideos-desktop.exe`) and, if `apps/extension/dist/chrome` was built beforehand, a copy of it in
  the install folder's `extension` resource folder, shown in **Settings → Browser** with a copy
  button. `apps/desktop/src-tauri/scripts/bundle-extras.mjs` prepares both before `tauri build`.
- Firefox: `pnpm sign:firefox` runs `web-ext sign --channel=unlisted` with `WEB_EXT_API_KEY` and
  `WEB_EXT_API_SECRET` from a Mozilla add-ons account, and produces a signed `.xpi` that stays
  installed.

### Extension

- Commands (in `apps/extension`): `pnpm build`, `pnpm test`, `pnpm typecheck`, `pnpm lint:firefox`,
  `pnpm zip` (both builds as `dist/hideos-<target>-<version>.zip`), `pnpm sign:firefox`.
- Permissions: `nativeMessaging`, `storage`, `activeTab`, and `scripting` (Chrome build only, to
  inject the content script into tabs that were open before install), plus host permissions for
  `http://*/*` and `https://*/*` (the content script runs on every page and the background needs
  each sender's tab URL). No `tabs`, no `web_accessible_resources`. Each one is explained in
  `apps/extension/tools/manifest.mjs`.
- Minimum versions: Chrome 116; Firefox 140 (current ESR, first with
  `gecko.data_collection_permissions`, which is set to `none`). Desktop only: native messaging
  doesn't exist on Android.
- Ports: one long-lived port for everything except `pair`, which goes on a second port of its own
  (closed right after). The host handles requests concurrently, so this is belt and braces: a
  `pair` waiting up to 2 minutes never holds up `hello`/`list`/`fill`. The main port closes after 10
  idle minutes and reopens on the next request; when the host exits, requests in flight fail with
  `app_not_running` and the next one starts a new host.
- Cancel on the pairing screen sends `pair_cancel` with the code, which closes the app's dialog; the
  waiting `pair` then fails with `denied`, quietly. Pressing **Pair** again before that answer
  arrives shows the same code instead of sending a second `pair`, which the app would deny.
- Unpaired, locked or not running: the extension never sends token ops without a token, and the
  status follows the last error code (`app_not_running`, `disabled`, `unpaired` (token deleted),
  `locked`). If the browser can't start `com.hideos.native` at all, the popup says the browser helper
  isn't set up and points at Settings → Browser → Repair.
- Frames: the content script runs in all frames but does nothing unless the frame's origin (and
  every ancestor's, where the browser exposes them) equals the top page's. The background checks
  the same thing from the browser's own sender info before answering `list` or `fill`. Popup and
  shortcut fills go to one frame: the most recently focused same-origin frame with a login form,
  else the top frame.
- Save capture: the save bar only ever receives the kind, username and site; the captured password
  stays in the background's memory. Two-step logins (username page, then password page): the
  username from step 1 is kept in memory for 2 minutes and used for the step-2 capture.
- Development without the app: `apps/extension/tools/mock-host.mjs` implements this protocol
  against sample data; see `apps/extension/README.md`.
