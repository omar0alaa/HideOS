# HideOS

A local-first encrypted vault for passwords, API keys (Claude, OpenAI, …), tokens (GitHub, …), 2FA secrets and notes. There's a desktop app and a `hide` CLI, and both share one Rust core and one vault file.

- **Encryption:** Argon2id → XChaCha20-Poly1305, with a random vault key wrapped by your master password
- **No server:** the vault is a single file at `%APPDATA%\HideOS\vault.hide` (`~/.local/share/HideOS/vault.hide` on Linux; override with `HIDE_VAULT`)
- **Clipboard:** copied secrets clear after 30 s (adjustable) and stay out of Windows clipboard history
- **Quick search:** press **Ctrl+Shift+Space** anywhere to search and copy without opening the app (configurable)
- **2FA codes:** stores TOTP secrets and shows live codes on their own tab, like an authenticator app; import them by pasting a QR screenshot
- **Quick unlock:** optionally unlock with a 6-digit PIN (master password again every 3 days) or Windows Hello (every 14 days)
- **System tray:** closing the window keeps HideOS running in the tray, so the CLI and quick search keep working
- **Security checks:** weak, reused and old passwords, keys due for rotation, expiry reminders, breach checks and "does this key still work?"
- **More than one value per entry:** credentials that come in pairs, like an OAuth client ID and client secret, live in one entry
- **Logins by website:** list logins flat or grouped by site
- **Themes:** light, dark or follow Windows, with five colour presets each
- **Developer mode:** profiles and the CLI settings stay hidden until you turn it on

See [PLAN.md](PLAN.md) for the roadmap.

## Layout

| Path | What |
|---|---|
| `crates/hide-core` | Vault format, crypto, entries, generator |
| `crates/hide-clipboard` | Clipboard copy and clear, shared by the CLI and the app |
| `crates/hide-agent` | Named-pipe protocol between the app and the CLI |
| `crates/hide-net` | The only code that reaches the internet: breach lookups and key validation, run on request |
| `crates/hide-sync` | Wi-Fi sync with phones on the local network: pairing, the Noise channel, the protocol |
| `crates/hide-cli` | The `hide` command |
| `apps/desktop` | Tauri 2 + SvelteKit desktop app |

## CLI

```bash
cargo install --path crates/hide-cli
```

```bash
hide init
hide add api-key "Claude"        # sk-ant-… is recognised: provider + env var filled in
hide add password "GitHub" -u omar --url https://github.com --generate
hide add token "GitHub PAT" -p github --env GITHUB_TOKEN --expires 90d
hide list
hide get claude                 # copies to the clipboard, cleared after 30 s
hide get claude --print         # prints to stdout for scripts
hide show "GitHub PAT" --reveal
hide edit "GitHub PAT" --new-secret
hide gen --passphrase --words 6
hide add totp "AWS root" --secret-stdin < otpauth-uri.txt   # base32 secret or otpauth:// URI
hide add password "Bank" -u omar --totp     # prompts for the login's 2FA secret too
hide totp "AWS root"                        # current 6-digit code
hide providers                              # the key formats HideOS recognises
hide passwd
```

For scripts, `--password-stdin` reads the master password from the first line of stdin, and `--secret-stdin` reads the secret from the rest of it.

### Injecting secrets into dev tools

A **profile** groups entries under env var names. `hide run` passes them to one command only, so no `.env` file ever touches disk.

```bash
hide profile create hideos-dev
hide profile add hideos-dev Claude                  # uses the entry's env var name
hide profile add hideos-dev "GitHub PAT" --as GH_TOKEN
hide run --profile hideos-dev -- pnpm dev
hide run --with OPENAI_API_KEY=OpenAI -- python app.py
```

A **`.hideos` file** in a project names what that project needs. It holds names only, never secrets, so it's safe to commit:

```bash
hide project init --profile hideos-dev    # writes .hideos
hide project trust                        # once, pinned to the file's contents
hide run -- pnpm dev                      # finds .hideos in this folder or a parent
```

**With the desktop app unlocked**, `hide get`, `hide run` and `hide env` ask the app instead of prompting for your master password. Each request shows up in the app with the requesting program, the folder, the command and the exact variables, and waits for your approval: Deny, Allow once, or Allow until locked. `hide agent` shows whether the app is reachable, and `--no-agent` (or `HIDE_NO_AGENT=1`) skips it.

### Import, export and backups

```bash
hide import "Chrome Passwords.csv" --delete-source   # Chrome/Edge/Brave/Firefox CSV
hide import bitwarden_export.json                    # Bitwarden unencrypted JSON
hide import keepass.csv                              # KeePassXC / KeePass 2 CSV or XML
hide import .env --profile my-app                    # secret-looking vars + a profile
hide import "HideOS backup.hide"                     # restore or merge a backup
hide export backup.hide                              # encrypted backup with its own password
hide export everything.json --format json --plaintext
```

Imports show a preview first. Duplicates (same title, type and secret) are skipped, and title clashes get a number. `--delete-source` overwrites the plaintext export before deleting it. The desktop app has the same import and backup under **Settings → Backup & import**.

#### Apple and Google passwords

Neither Apple Passwords (iCloud Keychain) nor Google Password Manager has an API for other apps, so logins move as their CSV files, both ways:

```bash
hide import "Google Passwords.csv" --delete-source   # name,url,username,password,note
hide import Passwords.csv --delete-source            # Apple: Title,URL,Username,Password,Notes,OTPAuth
hide export hideos-for-google.csv --format google-csv --plaintext
hide export hideos-for-apple.csv --format apple-csv --plaintext
```

- **Getting a file:** Google: passwords.google.com → Settings → Export passwords. Apple: Passwords app on a Mac → File → Export All Passwords to File; iPhone/iPad (iOS 18.2+): Settings → Apps → Safari → Export; Windows: iCloud Passwords → select accounts → Export Passwords. Both are detected by their header row (`--format apple-csv` forces Apple's).
- **Importing:** Apple's `OTPAuth` (`otpauth://…`) becomes the login's 2FA. Rows for the same login on several websites become one entry with several URLs; repeated rows are imported once.
- **Exporting:** logins only (not keys, tokens or notes), one row per website. The Apple file includes 2FA as `otpauth://` URIs; Google's has no column for it. Logins without a website are written too, but Google and Apple may skip them. Then import at passwords.google.com → Settings → Import passwords, or in the Passwords app on a Mac with File → Import Passwords from File.
- The files are unencrypted. Values are written exactly as stored, so a password starting with `=`, `+`, `-` or `@` stays intact, which also means a spreadsheet app could treat it as a formula: don't open these files in one, and delete them once imported (the desktop app offers to do it for you).

### Entries with more than one secret

Some credentials aren't a single string. A Google Drive API credential has a client ID *and* a
client secret; AWS has an access key ID *and* a secret access key. Any entry can carry extra named
fields beside its main secret, each marked secret (masked until revealed) or not (a client ID is
not worth hiding).

```bash
hide add api-key "Google Drive API" --plain-field "Client ID=4815162342-x.apps.googleusercontent.com"
hide edit "Google Drive API" --set-field "Refresh token=1//0g-..."
hide get "Google Drive API" --field "Client ID"
hide show "Google Drive API"          # lists every field; secret ones need --reveal
```

A profile variable can point at a specific field, so one entry can supply several variables:

```bash
hide profile add google-app "Google Drive API" --as GOOGLE_CLIENT_ID --field "Client ID"
hide profile add google-app "Google Drive API" --as GOOGLE_CLIENT_SECRET
hide run --profile google-app -- python upload.py
```

In the desktop app the same fields appear under **Extra fields** when adding or editing an entry,
and known providers offer their companion values (Google OAuth suggests *Client ID*, Stripe
suggests *Publishable key* and *Webhook signing secret*) as one-click chips.

### Security checks

```bash
hide check                   # weak, reused, old and expiring secrets (offline)
hide check --breach          # + Have I Been Pwned; only 5-character hash prefixes are sent
hide check --validate        # + ask each key's own provider whether it still works
hide scan                    # leaked keys in this folder (respects .gitignore, includes .env)
hide scan --git              # ...in every commit of the repository's history
hide scan --staged           # ...in staged changes; exits 1 on a hit, so it works as a pre-commit hook
hide scan --match-vault      # also find your exact vault secrets, not just known key formats
```

Mark a deliberate fixture with `hide:allow` on the same line to skip it.

Key checks ask each provider a cheap, read-only question at a fixed HTTPS address, so a key is only ever sent to the company that issued it. Supported providers:

- **AI:** Anthropic, OpenAI, OpenRouter, Groq, Mistral, xAI, Google API keys (Gemini), DeepSeek, Together AI, Fireworks AI, Replicate, ElevenLabs, Cohere, Hugging Face
- **Code and hosting:** GitHub, GitLab, npm, Vercel, Netlify, Render, Heroku, DigitalOcean, Cloudflare, Supabase, Sentry, CircleCI, AWS access keys
- **Messaging and email:** Slack, Discord bots, Telegram bots, Twilio, SendGrid, Mailgun, Resend, Postmark
- **Other:** Stripe, Notion, Linear, Dropbox, Google OAuth clients

Credentials that come in parts are checked with the entry's companion field when it's there: *Client ID* for a Google OAuth client secret, *Account SID* for a Twilio auth token, and *Secret access key* (plus *Session token* for temporary `ASIA…` keys) for an AWS access key ID. Without it the check says which field to add and sends nothing. Key checks with GitHub and GitLab also save the token's real expiry date. The desktop app has the same report under **Security** and sends Windows notifications 14, 7 and 1 days before something expires.

`hide env --profile p` prints variables as dotenv, PowerShell or JSON when a tool can't be wrapped in `hide run`.

`hide passwd` gives the vault a new key, re-encrypts the backups next to the vault, and turns off PIN, Windows Hello and fingerprint unlock until you set them up again.

### Trash and backups

`hide rm` moves an entry to the Trash. It stays there for 30 days on this device. Entries removed by a sync land there too.

```bash
hide rm "Old key"
hide trash                      # lists what's in the Trash
hide trash restore "Old key"
hide trash empty
```

The vault also keeps copies of itself next to the vault file: the last 10 saves, plus one "before sync" copy per day for 30 days.

```bash
hide backups                    # lists the copies
hide backups restore <file>     # brings back what's missing
hide backups restore <file> --replace   # goes back to that copy
```

`<file>` is the copy's file name, as `hide backups` shows it. Without `--replace`, only entries the vault no longer has come back. Either way, the current vault is kept as a backup first.

### Recovery code

A recovery code can replace a forgotten master password.

```bash
hide recovery new       # prints a 30-character code
hide recovery use       # asks for the code and a new password
```

The code is 150 random bits. Anyone with it and the vault files can get in, so keep it on paper, away from the PC. `hide recovery show`, `off` and `status` do what they say.

### Key file

A key file makes the vault need that file as well as the master password.

```bash
hide keyfile new vault.key
hide list --key-file vault.key
```

Instead of `--key-file` you can set `HIDE_KEY_FILE`. If you lose the file, only a recovery code opens the vault. `hide keyfile status` shows whether the vault needs one, and `hide keyfile remove` stops requiring it.

### Encrypting files

`hide encrypt` turns a file or folder into one file with its own password, separate from your master password. The result shows no name, type or contents and can't be told apart from random data. It uses Argon2id and XChaCha20-Poly1305 in 64 KiB chunks, and the size is rounded up. The original is left untouched.

```bash
hide encrypt "Tax documents"
hide decrypt <file> -o restored      # -o is the folder to put the result in
```

## Desktop app

```bash
pnpm --dir apps/desktop install
```

```bash
pnpm --dir apps/desktop tauri dev
```

```bash
pnpm --dir apps/desktop tauri build
```

Running `pnpm --dir apps/desktop dev` in a regular browser loads a mock backend with sample data, which is handy for UI work. The mock is stripped from release builds.

### Linux

The desktop build targets Windows first, but it compiles and runs on Linux. On Arch/Omarchy:

```bash
sudo pacman -S --needed base-devel webkit2gtk-4.1 gtk3 librsvg libayatana-appindicator nodejs rust
```

```bash
pnpm --dir apps/desktop install
pnpm --dir apps/desktop tauri build --bundles deb
apps/desktop/scripts/install-linux.sh        # installs under ~/.local, no sudo
```

The installer also puts the `hide` CLI in `~/.local/bin`. Pass `--app-only` to skip it.

A few Windows-only pieces stay off on Linux, and the app says so where it matters:

- **Quick unlock** (PIN, Windows Hello, USB key): each needs an OS-held device secret; there's no equivalent wired up, so the vault opens with the master password only.
- **Auto-type, the CLI agent and the SSH agent** talk over Windows named pipes. `hide` still works, it just asks for the master password instead of asking the running app.
- **Browser extension:** the native messaging host is Windows-only in this build, so the Browser tab is hidden.
- **Quick search hotkey:** Wayland doesn't allow global shortcuts; open quick search from the tray menu. The rest of the app (vault, TOTP, clipboard, sync with phones, backups) works normally.

### Quick unlock: PIN or Windows Hello

**Settings → Security → Quick unlock** picks one way to skip typing the master password: Off, a
6-digit PIN, or Windows Hello. Turning one on turns the other off. The PIN works for 3 days after
you last entered your master password; after that the app asks for the password once, and the PIN
works again. Five wrong PINs in a row remove the PIN, so the master password is needed. PINs like
`111111` or `123456` are turned down. On a PC with a security chip (TPM), the chip limits how fast
PINs can be tried.

A 6-digit PIN is only a million guesses, so it never protects the vault key on its own. The vault
key is sealed under Argon2id(device secret ‖ PIN), where the device secret is 32 random bytes
encrypted with Windows DPAPI for your Windows account. `%LOCALAPPDATA%\com.hideos.desktop\pin.json`
copied to another PC or account is useless. The wrong-PIN count and the password date sit in a
second sealed part (keyed from the device secret alone), so editing the file breaks it. Malware
already running as you can ask DPAPI for the device secret and then try PINs offline, so a PIN is
weaker than the master password against that; turn quick unlock off if that worries you.

### USB key unlock

**Settings → Security → Quick unlock → USB key** turns any USB stick into a physical key. With the
stick plugged in, HideOS unlocks at a click; without it, that way in isn't there and you type the
master password. It's the fourth choice of the same one-at-a-time group, so turning it on turns the
PIN and Windows Hello off. This is for the PC only.

Nothing on the stick is erased or formatted. HideOS adds one small file in a `HideOS key` folder:
a random secret, encrypted under a key only this PC has, so on any other computer it's noise. The
other half stays on the PC, protected by Windows DPAPI for your account, and the vault key is
sealed under both halves plus the stick's volume serial number. So the stick does nothing without
this PC and this Windows account, the PC does nothing without the stick, and a copy of the file on
another stick doesn't work. Like Windows Hello, it stands in for the master password for 14 days at
a time.

Pulling the stick out locks HideOS if it was unlocked with the key; **Lock HideOS when the key is
unplugged** turns that off. Turning USB key unlock off removes the file from the stick if it's
plugged in; otherwise the file stays but no longer opens anything.

### System tray

Closing the main window hides it to the tray (the first time, a notification says so). Click the
tray icon to show or hide the window; its menu has **Open HideOS**, **Quick search**, **Lock** and
**Quit HideOS**. A CLI approval request brings the window back. To quit on close instead, turn off
**Settings → General → Keep running in the system tray when closed**.

### Settings

Settings is a page with tabs: **General** (tray, quick search shortcut, vault file), **Appearance**,
**Security** (quick unlock, auto-lock after 1 minute to 1 hour, clipboard clearing after 10 seconds
to 2 minutes, master password), **Backup & import**, **Developer** and **About**. Timeouts are saved
in `settings.json` in the app's config folder, next to the quick search shortcut.

### Developer mode

Profiles, the `hide` CLI status and trusted project files are for developers, so they're hidden
until **Settings → Developer → Developer mode** is on. Everything keeps working while it's off:
the CLI and `hide run` don't depend on it.

### Themes

**Settings → Appearance** picks light, dark or follow-Windows, plus a colour preset: five for light
and five for dark. The choice applies instantly to every window, including the quick-search palette,
and is remembered between runs. Every preset is checked against WCAG contrast ratios, so body text
stays readable.

### More kinds of entries

Beside logins, API keys, tokens, 2FA codes and notes, you can store payment cards, identities (name
and address), SSH keys, passkeys and file keys. Any entry can hold attachments: up to 1 MiB each, 10
per entry and 25 MiB per vault.

### Trash and restoring a backup

Deleting an entry moves it to the Trash, where it stays for 30 days. Entries removed by a sync land
there too. To use one of the copies the vault keeps of itself, go to
**Settings → Backup & import → Restore from a backup**.

### Activity

Activity is a log of every time a secret left the vault for a browser, a program or another device,
plus unlocks and failed tries. It's kept on this device and encrypted. No secret values are recorded.

### Files

Encrypt a file or folder with its own password, or with a key kept in the vault, so there's nothing
to remember. Decrypt tries the vault's keys first.

### Recovery code and emergency kit

**Settings → Security** sets up a recovery code and prints the emergency kit. A new vault offers
one right after you choose its master password. If you forget your master password, choose
**Forgot your master password?** on the unlock screen.

### Forgot the master password and have no recovery code

Nobody can open the vault then, HideOS included: that is what the encryption is for. **Forgot your
master password?** offers to **start over with an empty vault**. The old vault is set aside, still
encrypted, in `vault.hide.forgotten` beside where it was, and deleted after 30 days. Until you
create the new vault, the unlock screen offers to bring the old one back, in case the password
comes to mind. Quick unlock and every paired browser, phone and PC are forgotten at once, since
they belonged to the old vault.

### Key file

**Settings → Security** can also require a key file besides the master password. This is for the PC
only.

### Auto-type

In quick search, **Ctrl+Shift+Enter** types the selected login into the window you were in. A custom
field named `autotype` on an entry changes the sequence. It understands `{USERNAME}`, `{PASSWORD}`,
`{TOTP}`, `{TAB}`, `{ENTER}` and `{DELAY 500}`. It never types into HideOS itself or into a window running as administrator.

### SSH agent

**Settings → Developer → SSH agent** is off by default. When it's on, `ssh` and `git` sign with the
SSH keys in the vault, and HideOS asks the first time each program uses each key. It listens on
`\\.\pipe\hideos-ssh-agent`, and also on Windows' default `\\.\pipe\openssh-ssh-agent` when that is
free. If it isn't free, point your tools at HideOS:

```powershell
$env:SSH_AUTH_SOCK = '\\.\pipe\hideos-ssh-agent'
```

## Browser extension

The HideOS extension (`apps/extension`) fills and saves website logins in Chrome, Opera, Edge and
Firefox. It keeps nothing itself: it asks the desktop app for each login through
`hideos-native-host.exe`, a small relay installed next to the app that talks to the same named pipe
as the CLI. Nothing listens on a network port. The design and protocol are in
[docs/browser-extension.md](docs/browser-extension.md).

- **Install:** in Chrome, Opera or Edge open `chrome://extensions` (or `opera://extensions`,
  `edge://extensions`), turn on Developer mode, choose **Load unpacked** and pick the extension
  folder shown in **Settings → Browser**. In Firefox, install the signed `.xpi`.
- **Pair:** click the HideOS icon in the toolbar and choose Pair. HideOS asks you to confirm the
  6-digit code the extension shows. Paired browsers are listed in **Settings → Browser**, each with
  **Revoke**.
- **What it can do:** list the logins for the site you're on (the app decides which logins match,
  using the public suffix list, and never sends passwords to `http:` pages for `https:` logins),
  fill one when you ask, offer to save or update a login after you sign in, and generate passwords.
  Listing, filling and saving need HideOS unlocked.
- **Which logins are offered:** a login is offered only on the exact host it was saved for. `www.`
  counts as the same host, and ports must match. To offer a login on every subdomain, set its website
  to just the domain, for example `example.com`.
- **Asking first:** the first fill on each site, per browser, asks once in the HideOS window:
  **Fill once** or **Always allow**.
- **Passkeys:** sites can save a passkey in HideOS and sign in with it. **Use this device instead**
  hands the request to the browser.
- **Cards and identities:** it fills payment cards and identities. A card asks once per site in the
  app, never fills the PIN, and doesn't fill inside payment frames from another site, such as
  Stripe's.
- **2FA and new passwords:** after filling a login it can copy the 2FA code (**Settings → Browser**),
  it fills one-time-code fields when you click them, and it offers a strong password on sign-up forms.
- **Registration:** at every start, and from **Settings → Browser → Repair**, the app writes the
  native host manifests to `%LOCALAPPDATA%\HideOS\native-messaging` and points the browsers'
  per-user registry keys at them. **Allow the browser extension** in the same tab turns it all off.
- **Building the installer:** `pnpm tauri build` in `apps/desktop` first runs
  `src-tauri/scripts/bundle-extras.mjs`, which builds `hideos-native-host.exe` and copies it to
  `src-tauri/binaries/` for the bundler, and copies `apps/extension/dist/chrome` into the installer
  if it has been built (`pnpm --dir apps/extension build`). In development, `pnpm tauri dev` builds
  the host into `target/debug` next to the app.

## Sync with your phone

The desktop app can keep HideOS on your phone in sync over your Wi-Fi: no cloud, no account, and
everything end-to-end encrypted (Noise protocol) with keys exchanged once through a QR code. The PC
is the hub; phones connect to it. The design is in [docs/sync.md](docs/sync.md).

- **Turn it on:** **Settings → Devices → Sync with phones** (off by default). HideOS then listens on
  port 48217 (changeable there) and announces itself on the local network. Windows Firewall asks
  once to allow it on private networks.
- **Pair:** **Pair a phone** shows a QR code that works once, for 5 minutes. On the phone open
  HideOS → Sync with PC → Scan. The PC asks you to approve the phone; check that both show the same
  four words.
- **Syncing:** the phone syncs when it opens and after each change. Edits on both sides are merged
  per entry; if both changed the same password, the other version is kept in its history. Deletions
  carry over. Your PC must be unlocked for a phone to sync; the master password never leaves either
  device.
- **Remove a phone:** **Settings → Devices → Remove**. It can't connect again until paired anew.
- **Without a phone yet:** `cargo run -p hide-sync --example phone -- <dir> pair "<QR code text>"` acts as
  one, for testing.

A paired device can delete entries by syncing. Those land in the Trash, and a copy from before each
day's first sync is kept for 30 days.

### Between PCs: a cloud folder

**Settings → Devices → Cloud folder** keeps one encrypted file, `HideOS sync.hide`, in a folder your
cloud app syncs, such as OneDrive, Google Drive, Dropbox or Syncthing. The file has its own
passphrase. On the second PC, pick the same folder and enter the passphrase. This is for PCs only;
the phone keeps syncing with a PC over Wi-Fi.

## Tests

```bash
cargo test --workspace
```

```bash
pnpm --dir apps/desktop check
```

Set `HIDE_DATA_DIR` together with `HIDE_VAULT` to run the app against a test vault without touching your real settings, PIN or pairings.
