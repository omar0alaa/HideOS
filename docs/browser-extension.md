# Browser extension: design and protocol

The HideOS browser extension fills and saves website logins in Chrome, Opera, Edge and Firefox, and
also fills 2FA codes, strong passwords on sign-up forms, payment cards and addresses. It has no
store of its own: everything lives in the vault, so there is nothing to keep in sync. The extension
asks the desktop app for what it needs, request by request.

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
| `hello` | no | | `{ paired, unlocked, enabled, appVersion, problem?, passkeys, totp, cards, identities }` (`paired`: the token is accepted; `problem`: why a token the app has seen isn't, e.g. "…Pair this browser again."; `passkeys`, `totp`, `cards`, `identities`: the app takes those ops) |
| `pair` | no | `browserName` (e.g. "Chrome"), `code` (6 digits the extension shows) | `{ token }` once the user approves in the app; error `denied` or `timeout` (2 minutes) |
| `pair_cancel` | no | `code` (of the `pair` to withdraw) | `{}`; closes that pairing dialog, and the waiting `pair` gets `denied`. `{}` too if nothing matches |
| `unpair` | yes | | `{}`; works while the vault is locked |
| `list` | yes | `url` (the page's top-level URL) | `{ logins: [{ id, title, username, hasTotp, needsApproval }] }`, matches only, never passwords |
| `fill` | yes | `url`, `id`, optional `copyTotp` | `{ username, password, totp, totpCopied }` (`totp` is the current code or null, and always null with `copyTotp`; `totpCopied`: the app copied the code to the clipboard); the first fill on a site waits for approval (see below) |
| `check_save` | yes | `url`, `username`, `password` | `{ status: "new" \| "changed" \| "same", id? }`, compared inside the app |
| `save` | yes | `url`, `username`, `password`, optional `id` (update that entry), optional `title` | `{ id, outcome: "created" \| "updated" }` |
| `generate` | yes | optional `length` (default 20) | `{ password }` |
| `open_app` | no | | `{}`; shows and focuses the main window (e.g. to unlock) |
| `passkey_list` | yes | `origin`, optional `rpId`, optional `allowCredentials` (base64url ids) | `{ passkeys: [{ id, userName, userDisplayName }] }`, the passkeys this page may use, never keys |
| `passkey_create` | yes | `origin`, `crossOrigin`, optional `rpId`, `rpName`, `userId`, `userName`, `userDisplayName`, `challenge`, `excludeCredentials` | `{ credentialId, clientDataJSON, attestationObject, authenticatorData, publicKey, publicKeyAlgorithm }`; makes a Passkey entry |
| `passkey_get` | yes | `origin`, `crossOrigin`, optional `rpId`, `id` (the entry), `challenge`, optional `allowCredentials` | `{ credentialId, clientDataJSON, authenticatorData, signature, userHandle }` |
| `totp` | yes | `url`, `id` (a login of this site) | `{ code }`, the login's current 2FA code; approved like `fill` |
| `card_list` | yes | `url` | `{ cards: [{ id, brand, last4, holder, needsApproval }] }`, never numbers; `[]` on a page that isn't `https:` |
| `card_fill` | yes | `url` (`https:` only), `id` | `{ holder, number, expiry, cvv, brand }` (`expiry` is `MM/YY` or empty; never the PIN); the first card fill on a site waits for approval |
| `identity_list` | yes | `url` | `{ identities: [{ id, label }] }` (`label`: the title, else the name) |
| `identity_fill` | yes | `url`, `id` | `{ fullName, email, phone, company, address1, address2, city, region, postalCode, country }` |

Error codes: `app_not_running`, `disabled` (turned off in Settings), `unpaired` (missing or unknown
token, or a pairing that failed a check; the message then says to pair again), `locked`, `denied`,
`timeout`, `not_found`, `mismatch` (the entry doesn't belong to this site, or the page may not use
that passkey site id), `rate_limited` (too many `pair` or `open_app` requests), `exists` (a passkey
the page excluded is already in the vault), `invalid`, `internal`.

Added in 0.10, all additive: the three `passkey_*` ops, `passkeys` in `hello`, and `exists`. An
extension from before 0.10 never sends them and ignores `passkeys`. A 0.10 extension against an
older app sees no `passkeys: true` and leaves every passkey request to the browser; if one is sent
anyway, the host's answer for an op it doesn't know is `invalid` "This version of HideOS doesn't
know "passkey_get". Update HideOS." (from 0.10 on; an older host says "The request isn't valid.").

Also added in 0.10, the same way: `totp`, `card_list`, `card_fill`, `identity_list` and
`identity_fill`; `totp`, `cards` and `identities` in `hello`; `copyTotp` on `fill` and
`totpCopied` in its reply. An older extension never sends them, and its `fill` (without
`copyTotp`) gets the code in `totp` as before, with nothing copied. A newer extension against an
older app sees none of the three flags and puts no icon in code, card or address fields; an older
app ignores `copyTotp` (it sends `totp`, which the background drops) and leaves out `totpCopied`.
If a card or identity op reaches an app that doesn't know it, the menu shows the host's "This
version of HideOS doesn't know "card_list". Update HideOS."

Added in 0.9.1, all additive: `needsApproval` in `list`, `problem` in `hello`, and `rate_limited`.
An extension from 0.9.0 ignores the new fields, shows the message of an unknown code, and times a
`fill` waiting for approval out after 15 seconds with "HideOS didn't answer in time." A 0.9.1
extension against a 0.9.0 app sees no `needsApproval` and simply never waits.

Details as implemented by the app:

- Login `id`s are UUID strings; a malformed one makes the whole message `invalid`, an unknown one
  gets `not_found`.
- `hello` always answers, even when the extension is turned off (`enabled: false`), so the popup can
  say so. Every other op gets `disabled` then.
- `pair`: `code` must be exactly 6 digits (`invalid` otherwise). Only one pairing waits at a time;
  a second one gets `denied` while the first is open. Pairing works while the vault is locked, once
  HideOS has been unlocked since it started (`locked` "Unlock HideOS, then pair again." before
  that). At most 5 `pair` requests a minute and 10 `open_app` requests a minute, from all callers
  together; more get `rate_limited`.
- `unpair` only needs the token (no unlock, no caller check): forgetting a pairing lets nothing in.
- `list` on a page that isn't `http:`/`https:` returns `{ logins: [] }`; `fill`, `check_save` and
  `save` get `invalid` for such a URL. Exact host matches come first, then the most recently used.
- `fill`: `totp` is null when the login has no 2FA secret. See "First fill on a site" for when it
  waits for the user. With `copyTotp`, the app copies the code through its own clipboard code
  (flagged to stay out of Windows' clipboard history and cloud clipboard, cleared after the user's
  clipboard timeout and on lock) if **Settings → Browser → Copy the 2FA code after filling a
  login** is on (it is by default), and says so with `totpCopied: true`. `totp` is null either way:
  the code never reaches the extension for this.
- `totp`: `not_found` when the login has no 2FA secret; otherwise checked, approved and recorded
  like `fill` (the dialog says "Fill this 2FA code in Chrome?"; **Always allow** allows the login's
  site, as for a login).
- `card_list` and `card_fill`: only for `https:` pages (`card_fill` gets `invalid` "Cards are only
  filled on https pages." otherwise). Cards aren't tied to sites: any page may list them, by brand,
  last 4 digits and holder. A card's PIN is never sent. A non-card `id` gets `mismatch`.
- `identity_list` and `identity_fill`: any `http:`/`https:` page; no approval (an identity holds no
  secret), but paired, caller-checked, unlocked, and only after a click. A non-identity `id` gets
  `mismatch`.
- `check_save` matches the username trimmed and case-insensitively among this site's logins:
  `same` if one has this password, else `changed` (its `id`) if one has this username, else `new`.
- `save` without `id` titles the login after the page host (`github.com`, `localhost:3000`),
  adding ` (<username>)` or a number if that title is taken; the URL saved is the page origin, with
  its exact host and port (e.g. `https://www.github.com`, `http://localhost:3000`), so it matches
  only that host. An empty password is `invalid`.
- `generate`: `length` 8 to 128, default 20; letters, digits and symbols.
- `pair_cancel` only withdraws a pairing with the same `code` from the same caller (the `browser`
  the host reported). Like `pair`, it gets `disabled` when the extension is turned off (which also
  denies any waiting pairing).

## Pairing

1. The extension makes a random 6-digit code and shows it in its popup, then sends `pair`.
2. The app finds the browser program that started the native host (see "Which browser is asking")
   and shows a dialog: "Pair Chrome with HideOS? Make sure the browser shows 482 913.", with the
   program as Windows reports it (`chrome.exe in C:\Program Files\Google\Chrome\Application`), the
   extension address, a note that the name and address are what the caller claims (not verified),
   and **Pair** and **Deny**. Nothing is paired without that click. If no browser program can be
   found, the request gets `denied` without a dialog.
3. On **Pair**, the app makes a 32-byte random token, stores only its SHA-256 with the browser name,
   origin, browser program, pairing date and last-used date in `browsers.json` in the app config
   folder, and returns the token. The extension keeps it in `storage.local`.
4. **Settings → Browser** lists paired browsers with their program, what each may fill without
   asking in plain words ("fills logins on 3 sites and cards on 1 site without asking", or "asks
   before filling logins or cards on any site"), **Forget approved sites** (logins and cards) and
   **Revoke**. A revoked or unknown token gets `unpaired`, and the extension shows the pairing
   screen again.

### `browsers.json` can't be edited by other programs

Any program running as the user can write `browsers.json`, so each record carries an HMAC-SHA256
(`mac`) over everything but `lastUsedAt` (the sites approved for logins, `sites`, and for cards,
`cardSites`, included; `cardSites` is left out of the signed text while empty, so records signed by
0.9.1 still verify), keyed with `Vault::local_key(b"hideos browser pairings")`:
a secret in the vault that isn't synced or exported. The app learns the key on every unlock and
keeps it in memory until it quits, so tokens are checked while locked too. Every token check
verifies the record's MAC; a record that fails is ignored (`unpaired`, "HideOS can't verify this
browser's pairing. Pair this browser again.", and `hello.problem`) and shown in Settings as needing
a new pairing. Before the first unlock after the app starts, nothing can be verified: `hello` still
says `paired` for a known token, every other op but `unpair` gets `locked`.

Files from 0.9.0 have no MACs and no `version`. The first unlock adopts such a file once: every
record gets its MAC and the file gets `"version": 2`. That this happened is noted inside the vault
(`Vault::first_time`), not in the file, so stripping `version` from the file again doesn't get
anything adopted a second time: records without a valid MAC are then simply ignored.

### Which browser is asking

The pipe check proves the client is our native host, but anyone can start that host and write to
its stdin. So the app also reads the host's ancestors from Windows (parent PIDs from a process
snapshot, then each one's image path and start time): one of the nearest 3 must be the browser
program recorded at pairing (Chrome-family browsers start the host through `cmd.exe`, Firefox
directly). Same file name and the same install folder, ignoring case; a versioned sub-folder
(Opera's `Opera\115.0.5322.68\opera.exe`) is ignored, so browser updates keep the pairing. The walk
stops at the first "parent" that started after its child, as that PID was reused. A mismatch gets
`unpaired` with "This pairing belongs to chrome.exe, which didn't send this request. Pair this
browser again." Pairings made by 0.9.0 have no program yet and record it on their next use. The
decision is the pure function `browser::caller::check`, unit-tested with made-up chains; it can't
be tested against real browsers in CI.

### First fill on a site

The first time a pairing asks to `fill` a login on a site (the host of the stored URL that matched,
e.g. `github.com` or `localhost:3000`), the app asks: "Fill this login in Chrome?" with the login,
the site and the page, and **Deny**, **Fill once** and **Always allow**. The main window comes
forward like for pairing; other requests carry on meanwhile; up to 4 wait at once (more get
`denied`); unanswered ones get `timeout` after 2 minutes, and locking or turning the extension off
denies them. **Always allow** stores the site in that pairing's record (inside the MAC), so it's
per browser and site; **Forget approved sites** and revoking clear them. `list` marks logins whose
site isn't approved yet with `needsApproval: true`, so the extension can say "Approve in HideOS"
straight away. A denial gets `denied` "Filling was denied in HideOS." and fills nothing.

Cards work the same way, remembered apart from logins: the first `card_fill` by a pairing on a site
(the page's host, as cards have no site of their own) asks "Fill this card in Chrome?" with the
card's title and "Visa ending in 4242", the site, and a note that the PIN is never filled.
**Always allow** adds the site to the pairing's `cardSites`; allowing logins on a site doesn't allow
cards there, nor the other way round. `card_list` marks cards with `needsApproval` for the page's
site. Identities never ask.

The access log records each of these: **filled** (a login), **filled the 2FA code of**, **copied
the 2FA code of … after Chrome filled it**, **filled the card**, **filled the identity**, with the
browser, the entry's title and the page's site, and denials and timeouts as for logins. Filling
counts as user activity for auto-lock; listing doesn't.

## Passkeys

Sites can save a passkey in HideOS and sign in with it. The vault keeps the private key (an ES256
key pair from `hide_core::passkey`); the extension only ever receives the finished registration or
assertion, never a key.

```
page script (MAIN world) ── postMessage ──► content script (isolated) ── runtime message ──► background ── native ──► app
 wraps navigator.credentials                 prompt in a closed shadow root     origin from `sender`
```

**Page side.** `webauthn.js` runs in the page's own world at `document_start` in every frame
(manifest `"world": "MAIN"`, Chrome 111+, Firefox 128+) and replaces `CredentialsContainer.prototype`
`create` and `get`. For a request with `publicKey` it serialises the options (binary values as
base64url) and posts them to `passkeys.js`, the isolated content script, also at `document_start`.
The browser's original function gets the original arguments, untouched, whenever HideOS can't or
shouldn't answer:

- no `publicKey`, or other credential types asked for too (`password`, `federated`, …);
- `mediation: "conditional"` or `"silent"` (autofill-style sign-in isn't supported yet);
- `pubKeyCredParams` without ES256 (`alg: -7`; an empty list counts as the defaults, which have it),
  or `authenticatorAttachment: "cross-platform"` (the site wants a security key);
- values the page can't really mean (user id over 64 bytes, challenge over 1 KB, malformed ids), or
  an `allowCredentials` list with only non-`public-key` entries;
- no content script answering within 1.5 s (a frame we don't run in, an extension being updated);
- a frame with a cross-origin ancestor, an http page that isn't `localhost`;
- not paired, the app not running or turned off, an app before 0.10;
- `get` with no matching passkey in the vault;
- the vault is locked and the user dismisses, or the user picks **Use this device instead**.

The page's `AbortSignal` rejects with its reason and its `timeout` (clamped to 30 s to 10 minutes,
5 minutes by default) with `NotAllowedError`; either closes the prompt.

**Consent, in the page.** The content script shows HideOS's prompt, built like the fill UI: a closed
shadow root on `<html>` that stays the last element, buttons that only take `isTrusted` clicks, the
clickjacking checks in `clickguard.ts`, and clicks within 0.5 s of the prompt (or its content)
appearing are ignored, so a click aimed at the page can't land on it.

- `create`: "Save a passkey for GitHub (github.com) in HideOS?" with the user name, **Save** and
  **Use this device instead**.
- `get`: "Sign in with a passkey from HideOS?" and the matching passkeys by user name (display name
  below), and **Use this device instead**.
- Locked: "HideOS is locked. Unlock it to save a passkey for github.com." with **Unlock HideOS**
  (sends `open_app`, then asks again every second for up to 3 minutes) and **Use this device
  instead**. Once unlocked, the prompt carries on to Save or the list; unlocking isn't consent.

There is no dialog in the app for passkeys beyond pairing and unlocking.

**Trust.** The origin is the sending frame's own, from the background's `sender.url`; the background
also requires that frame to be same-origin with the tab (as for fills), and the content script
refuses frames with a cross-origin ancestor, which the sender info can't show. The ops always carry
`crossOrigin: false`, and the app refuses `true`. Everything else in a request is the page's own
data: the page can post the same messages as the page script, so nothing it sends is trusted, and
nothing happens without the click. The app then checks, in `browser/passkeys.rs`:

- the origin is `https:` on a domain name, or `http://localhost`; IP addresses never;
- `rpId` defaults to the origin's host, and otherwise must be that host or a parent domain of it that
  isn't a public suffix (`hide_core::passkey::rp_id_allowed` with the `psl` crate's list), else
  `mismatch` (the page's `SecurityError`);
- the challenge is 1 byte to 1 KB, the user id 1 to 64 bytes, each listed credential id up to 1023
  bytes and at most 256 of them (`invalid` otherwise); names are cut to 256 characters;
- `excludeCredentials` naming one of this site's passkeys is `exists` (`InvalidStateError`), only
  after the user clicked Save, so a page can't probe without consent;
- `allowCredentials`, when not empty, filters `passkey_list` and must contain the passkey given to
  `passkey_get` (`mismatch` otherwise); `passkey_get` re-checks the entry's site too;
- like `fill`: token, caller check and an unlocked vault (`locked`, recorded like a fill while
  locked).

**What the app keeps.** A Passkey entry titled after the site's name (or its `rpId`), de-duplicated
like logins, with the page's origin as a plain `URL` field for display. A new passkey for the same
site and user handle replaces the old one in its entry, as authenticators do. The sign counter stays
0 (the passkey lives on every synced device). The access log records **passkey created** and
**passkey used** with the browser, the entry and the site; using one counts as activity.

**What the page gets.** A `PublicKeyCredential` (its prototype, so `instanceof` holds) with `rawId`,
`id`, `type`, `authenticatorAttachment: "platform"`, `getClientExtensionResults()` (`credProps:
{ rk: true }` when asked for) and `toJSON()`, and an `AuthenticatorAttestationResponse` (with
`getTransports()` = `["internal"]`, `getPublicKey()`, `getPublicKeyAlgorithm()` = -7,
`getAuthenticatorData()`) or `AuthenticatorAssertionResponse` (`userHandle`). Errors are
`DOMException`s: `NotAllowedError`, `InvalidStateError`, `SecurityError`, or the page's own abort
reason.

**Known limits.** A page can notice that an element was added to `<html>` (not what it shows), so a
site could tell a HideOS prompt appeared. Tabs open before the extension was installed get the
wrapper after a reload. The end-to-end test (`tests/passkey-e2e.test.ts`) checks what the Rust ops
return with SimpleWebAuthn's server library; regenerate its fixture with
`HIDE_PASSKEY_VECTORS=<path to tests/fixtures/passkey-ops.json> cargo test -p hideos-desktop
passkey_vectors`.

## Which logins match a page (decided by the app, never the extension)

- Only `http:` and `https:` pages. Only login entries, and only their stored URLs.
- Hosts are compared lower-cased, without trailing dots; `www.example.com` and `example.com` are
  the same host.
- A login matches when the page host equals the entry host. The one widening: a stored URL that is
  just a registrable domain (public suffix list, eTLD+1) typed without scheme or path, like
  `github.com`, also matches its subdomains (`gist.github.com`); that's the user's explicit choice.
  `https://github.com` (what the extension saves, and what browsers export) stays on `github.com`.
  `a.example.com` never matches `b.example.com`, and nothing matches `github.com.evil.io`.
- IP addresses and `localhost` match exactly.
- Ports must be equal; a scheme's default port counts as no port (`https://example.com:443` is
  `https://example.com`).
- If the stored URL is `https:`, an `http:` page doesn't match (no downgrade). A stored URL without
  a scheme (`github.com/login`) counts as `https:`; stored URLs with other schemes never match.
- `fill` and `save` with an `id` re-check the match, so a stale or forged id gets `mismatch`.

## Security rules

- Private keys of passkeys never leave the app; see "Passkeys".
- Every op except `hello`, `pair`, `pair_cancel` and `open_app` needs a valid token, and everything
  but `hello`, `pair`, `pair_cancel`, `open_app`, `generate` and `unpair` needs the vault unlocked
  (`locked` otherwise).
- The app checks that the process on the other end of the pipe is the `hideos-native-host.exe` that
  sits next to the app's own executable. Anything else gets `denied` for browser ops. Token ops
  also need the host to have been started by the paired browser program, and the pairing record to
  pass its MAC (see "Pairing").
- A pairing may fill logins (or cards) on a site without asking only after the user chose **Always
  allow** for logins (or cards) there.
- Cards only on `https:` pages, in the top frame or same-origin frames: the content script shows no
  card icon elsewhere, the background refuses `card_*` from a page or frame that isn't `https:`,
  and the app refuses `card_fill` for a non-`https:` URL. A card's PIN never leaves the app.
- **Settings → Browser → Allow the browser extension** (on by default) turns every browser op into
  `disabled` when off.
- `fill` counts as user activity for auto-lock; `list` doesn't.
- Passwords only travel in `fill` and `generate` replies and `save`/`check_save` requests, 2FA codes
  only in `totp` replies (and in `fill` replies to an extension that doesn't send `copyTotp`), card
  numbers and security codes only in `card_fill` replies. The extension never stores them: no
  caching, no `storage`, nothing in logs. The background keeps only the id of the login last filled
  in each tab (5 minutes), to list its 2FA code first.
- The background calls `storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })` where the
  browser has it (Chrome), so content scripts can't read the token. No content script reads storage.
- Clickjacking: clicking the inline icon or a login in its menu is refused if the page could be
  painting over them: `<html>` or our host faded, clipped or masked, our host's position or
  z-index changed, anything but our host hit-tested at the centre or near a corner
  (`elementsFromPoint`), any element after our host at the end of `<html>` overlapping (that catches
  `pointer-events: none` overlays, which hit testing skips), or anything in the top layer (modal
  dialogs, open popovers, fullscreen) overlapping. The host moves itself back to the end of
  `<html>` when the page appends after it.
- The extension fills only on a user action: clicking the HideOS icon in a field and picking from
  its menu, choosing a login in the popup, or the keyboard shortcut (Ctrl+Shift+L). It never fills
  on page load.
- It fills only into frames whose origin is the same as the top-level page, and only into visible
  fields. Cards, identities, codes and generated passwords are checked again field by field just
  before filling (`isFillable` in `visibility.ts`): visible (not `display: none`, `hidden`,
  invisible, transparent, clipped, tiny or off-screen), enabled, not read-only, and with layout not
  cut off by an ancestor that hides its overflow nor beyond the page's scrollable area. A page can't
  collect a card or an address through fields the user can't see.

## Extension behaviour

- **Inline icon:** a small HideOS icon inside username and password fields on pages that have a
  login form. Clicking it opens a list of matching logins (title and username); picking one fills
  the username and password. Locked vault: the list says so and offers **Open HideOS**. A login
  that needs approval (or a fill that takes over 0.7 s) turns the menu into "Approve in HideOS…"
  until the app answers; a denial or timeout is shown there. The popup's **Fill** button reads
  "Approve in HideOS" meanwhile. `fill` gets the same long timeout as `pair`.
- **2FA codes:** every login fill (icon, popup, shortcut) sends `copyTotp`; when the app copied the
  code, the page shows "2FA code copied" by the field for a moment. A one-time-code field
  (`autocomplete="one-time-code"`; a field labelled like one, such as "Verification code" or
  "Authentication code"; a field named "code", "token" or "pin" that takes six digits; or a row of
  4 to 8 one-character boxes, whose icon sits right of the last box) gets an icon listing this
  site's logins that have a 2FA code, the one just filled in this tab first. Picking one sends
  `totp` and fills the code, one digit per box for a row. Shown only when `hello` says `totp`.
- **Sign-up:** the new password field of a sign-up form (`autocomplete="new-password"`, or a
  password with a confirmation next to it) or of a change-password form gets an icon offering **Use
  a strong password**: the extension sends `generate` (20 characters) and fills the password and its
  confirmation, never the current password. Nothing is saved then; submitting the form brings up
  the usual save bar.
- **Cards:** fields with `autocomplete` `cc-name`, `cc-given-name`, `cc-family-name`, `cc-number`,
  `cc-exp`, `cc-exp-month`, `cc-exp-year`, `cc-csc` or `cc-type` (also after `section-…`,
  `shipping` or `billing`), and next to a card number, fields whose name, id, placeholder or label
  is unmistakable ("card number", "name on card", "CVC", "MM / YY", "expiry month"…). A payment
  form needs a card number. Its icons list the vault's cards as "Visa •••• 4242" and the holder;
  picking one sends `card_fill` and fills: the holder (split into given and family names where the
  form asks so), the number, the expiry in the shape each field wants (one field in the format its
  placeholder shows, `MM/YY` by default, `MMYY` for 4 characters, `MM/YYYY` for 7, `YYYY-MM` for
  `type=month`; month and year fields with 2 or 4 digits; `<select>`s matched by `04`, `4`, `April`,
  `Apr`, `2029` or `29`), the security code and the card type. Shown only on `https:` pages and
  when `hello` says `cards`.
- **Identities:** fields with `autocomplete` `name`, `given-name`, `additional-name`,
  `family-name`, `email`, `tel`, `tel-national`, `organization`, `street-address`,
  `address-line1` to `3`, `address-level2`, `address-level1`, `postal-code`, `country` or
  `country-name` (also after `section-…`, `shipping`, `billing`), plus plain names and labels
  ("first name", "street address", "town / city", "postcode"…). A group counts with an
  autocomplete token and a second kind of field, or with three kinds from names alone, one of them
  an address; fields of login forms (a login's email) and payment forms are left out. Its icons list
  identities by label; picking one sends `identity_fill` and fills: the name split into given,
  middle and family names (the last word is the family name, with particles like "van" or "bin"
  before it and "Jr." after it; "Last, First" read as written; without a middle-name field the
  middle names go with the given name), the street in one field or two, and `<select>`s for the
  country (by code or English name) and the state (by name, or US state code). Shown only when
  `hello` says `identities`.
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
  `gecko.data_collection_permissions`, which is set to `none`). Both are past what `"world":
  "MAIN"` content scripts need (Chrome 111, Firefox 128). Desktop only: native messaging doesn't
  exist on Android.
- Content scripts: `content.js` (fill, save; `document_idle`), and for passkeys `passkeys.js`
  (isolated world) and `webauthn.js` (page world), both at `document_start`. All run in every
  http(s) frame.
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
- Frames: the content script runs in all frames but does nothing unless the frame's origin and
  every ancestor's equal the top page's: from `location.ancestorOrigins` in Chrome; Firefox lacks
  it, so the script walks `window.parent` up to the top, and a parent it can't read counts as
  cross-origin. The background checks
  the same thing from the browser's own sender info before answering `list` or `fill`. Popup and
  shortcut fills go to one frame: the most recently focused same-origin frame with a login form,
  else the top frame.
- Save capture: the save bar only ever receives the kind, username and site; the captured password
  stays in the background's memory. Two-step logins (username page, then password page): the
  username from step 1 is kept in memory for 2 minutes and used for the step-2 capture.
- Development without the app: `apps/extension/tools/mock-host.mjs` implements this protocol
  against sample data; see `apps/extension/README.md`.
- What the app fills besides logins: the content script asks the background (`features`) once a
  page has a code field, a payment form (on `https:`) or an address form; the background answers
  from its last `hello`. An answer of "nothing" is asked again after 15 seconds at the earliest, in
  case HideOS was started or updated meanwhile.
- Known limits: payment fields inside a payment provider's cross-origin frame (Stripe Elements,
  Braintree hosted fields, Adyen) are out of reach, like any cross-origin frame. Field detection is
  heuristic and only checked against sample markup in tests (`tests/forms.test.ts`).
