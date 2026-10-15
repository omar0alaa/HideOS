# HideOS

A local-first encrypted vault for passwords, API keys (Claude, OpenAI, …), tokens (GitHub, …), 2FA secrets and notes. There's a desktop app and a `hide` CLI, and both share one Rust core and one vault file.

- **Encryption:** Argon2id → XChaCha20-Poly1305, with a random vault key wrapped by your master password
- **No server:** the vault is a single file at `%APPDATA%\HideOS\vault.hide` (override with `HIDE_VAULT`)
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
| `crates/hide-net` | The only networked code: breach lookups and key validation, run on request |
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

### Quick unlock: PIN or Windows Hello

**Settings → Security → Quick unlock** picks one way to skip typing the master password: Off, a
6-digit PIN, or Windows Hello. Turning one on turns the other off. The PIN works for 3 days after
you last entered your master password; after that the app asks for the password once, and the PIN
works again. Five wrong PINs in a row remove the PIN, so the master password is needed. PINs like
`111111` or `123456` are turned down.

A 6-digit PIN is only a million guesses, so it never protects the vault key on its own. The vault
key is sealed under Argon2id(device secret ‖ PIN), where the device secret is 32 random bytes
encrypted with Windows DPAPI for your Windows account. `%LOCALAPPDATA%\com.hideos.desktop\pin.json`
copied to another PC or account is useless. The wrong-PIN count and the password date sit in a
second sealed part (keyed from the device secret alone), so editing the file breaks it. Malware
already running as you can ask DPAPI for the device secret and then try PINs offline, so a PIN is
weaker than the master password against that; turn quick unlock off if that worries you.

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

## Tests

```bash
cargo test --workspace
```

```bash
pnpm --dir apps/desktop check
```
