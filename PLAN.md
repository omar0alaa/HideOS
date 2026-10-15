# HideOS — Plan

A local-first vault for passwords, API keys (Claude, OpenAI, …), tokens (GitHub PAT, …), TOTP seeds and secure notes.
Desktop app (Tauri 2) and CLI (`hide`) are built together on one shared Rust core.

## Decisions

| Area | Choice |
|---|---|
| Stack | Tauri 2 + Rust core, Svelte + TypeScript UI (pnpm) |
| Form | Core library + CLI + desktop GUI developed in parallel |
| Platform | Windows 11 first (Windows Hello, DPAPI, named pipes) |
| Storage | Single encrypted vault file, no server |

## Repository layout

```
HideOS/
├─ Cargo.toml              # workspace
├─ crates/
│  ├─ hide-core/           # vault format, crypto, entries, import, health checks
│  ├─ hide-agent/          # IPC protocol (named pipe) shared by GUI and CLI
│  └─ hide-cli/            # `hide` binary
└─ apps/desktop/
   ├─ src/                 # Svelte UI
   └─ src-tauri/           # Tauri commands → hide-core
```

The UI never sees the vault key. It calls narrow Tauri commands (`list_entries`, `copy_secret`, `reveal_secret`) and the Rust side does the work.

## Security design

- **KDF:** Argon2id (`argon2` crate), random 16-byte salt, starting at m=256 MiB, t=3, p=4. Calibrate to ~0.5–1 s on this machine and store the params in the header.
- **Cipher:** XChaCha20-Poly1305 (`chacha20poly1305` crate), random 24-byte nonce for each write.
- **Key hierarchy:** master password → KEK (Argon2id) → wraps a random 256-bit **vault key** → encrypts the payload. A master-password change only re-wraps the vault key.
- **File format (`vault.hide`):** `magic "HIDE" | version | kdf params | salt | wrapped vault key + nonce | payload nonce | ciphertext`. The header is bound as AEAD associated data, so tampering with it fails decryption.
- **Writes:** write to a temp file, fsync, then atomic rename. Keep the last N encrypted backups. Hold a file lock while writing.
- **Memory:** `zeroize`/`secrecy` for keys and plaintext secrets. Auto-lock on idle, on Windows lock/sleep, and via a panic hotkey.
- **Clipboard:** auto-clear after 30 s (only if the clipboard still holds our value). Mark copies as excluded from Windows clipboard history and cloud sync.
- **Threat model:** protects against a stolen disk or vault file and casual snooping. Does **not** protect against malware running as the user while the vault is unlocked.
- **Rule:** no custom crypto, only vetted RustCrypto primitives.

## Entry model

Common fields: `id`, `type`, `title`, `tags`, `favorite`, `notes`, `created`, `updated`, `last_used`, `expires_at?`, `history[]` (previous secret values).

| Type | Extra fields |
|---|---|
| Password | username, password, urls[], totp? |
| API key | provider, key, env_var_name (e.g. `ANTHROPIC_API_KEY`), scopes |
| Token | provider, token, env_var_name, scopes, expires_at |
| TOTP | issuer, account, secret, digits, period |
| Secure note | body |

**Key templates** recognise prefixes (`sk-ant-`, `ghp_`, `github_pat_`, `sk-`, `xoxb-`, …), auto-fill provider and env var name, and link to the provider's key management page.

## CLI ↔ GUI: the agent

The desktop app runs an **agent** on a per-user named pipe (`\\.\pipe\hideos-<user-sid>`, ACL restricted to the current user).

- If the GUI is unlocked, `hide get` / `hide run` ask the agent, and the GUI can show an "allow `hide run` for project X?" prompt (remembered per profile).
- If no agent is running, the CLI prompts for the master password and opens the vault itself.

CLI commands:
```
hide init | unlock | lock | status
hide add <type> | edit <name> | rm <name> | list [--tag t] | search <q>
hide get <name> [--field f] [--copy]
hide gen [--length 24] [--passphrase]
hide totp <name>
hide profile create|add|list|show <profile>
hide run --profile <p> -- <command...>    # inject env vars into this process only
hide env --profile <p> > .env             # explicit export (warns: plaintext)
hide import <bitwarden|keepass|csv|dotenv> <file>
hide check [--expiry] [--breach] [--health] [--validate]
hide scan <path>                          # find secrets leaked in files/git history
```

## Features

### Env injection & profiles
- Profiles group entries for a project (e.g. `hideos-dev` → `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`).
- `hide run` spawns the child with the vars set. Nothing is written to disk.
- Optional `.hideos` file in a project root naming its profile, so `hide run -- pnpm dev` picks it up automatically.

### Windows Hello & global hotkey
- After the first master-password unlock in a session, allow Hello (PIN/fingerprint/face) re-unlock. Implementation: a Hello-backed key (`KeyCredentialManager`) wraps a copy of the vault key. The master password is still required after reboot, or after N days.
- Global hotkey (`Ctrl+Shift+Space`, configurable, via `tauri-plugin-global-shortcut`) opens a quick-search palette: type, Enter copies, Shift+Enter copies the username.

### Expiry & health checks
- `expires_at` on tokens, with reminders 14/7/1 days ahead (`tauri-plugin-notification`) and a list of what's expiring soon.
- **Validity check** (opt-in, per entry): call the provider's own endpoint. Anthropic `GET /v1/models`, GitHub `GET /user` (also reads token expiry and scopes from the response headers).
- **Breach check:** HIBP Pwned Passwords k-anonymity API. Only the first 5 characters of the SHA-1 hash are sent.
- **Health report:** weak (zxcvbn score), reused and old passwords, plus keys not rotated in more than 90 days.

### TOTP & import
- TOTP codes (`totp-rs`) with a countdown. Add by pasting an `otpauth://` URI or scanning a QR image from the clipboard or screen.
- Import: browser CSV (Chrome/Edge/Firefox), Bitwarden JSON (unencrypted export), KeePass XML/CSV, `.env` files. Includes a preview, de-duplication and tagging. Offers to securely delete the source export afterwards.
- Export: encrypted backup (`.hide`), plus a plaintext JSON/CSV export behind an extra confirmation.

### Baseline (MVP)
Create, unlock and lock the vault; change the master password; CRUD; search, tags and favourites; reveal/copy with clipboard auto-clear; password and passphrase generator; auto-lock; encrypted backup and restore.

## Phases

1. **Foundation:** workspace scaffold, `hide-core` vault format and crypto, entry CRUD. Tests: round-trip, wrong password fails, tampered header/payload fails, atomic-write crash safety.
2. **CLI + GUI MVP (parallel):** `hide init/add/get/list/gen`; desktop unlock screen, entry list, detail view, copy/reveal, generator, auto-lock.
3. **Agent + env injection:** named-pipe agent, `hide run`, profiles, `.hideos` project files, per-profile approval prompts.
4. **Convenience:** global hotkey palette, key templates, TOTP, Windows Hello unlock.
5. **Checks:** expiry reminders, validity checks, HIBP breach check, health report, `hide scan`.
6. **Import/export & hardening:** importers, encrypted backups, clipboard-history exclusion, fuzz the vault parser, dependency audit (`cargo audit`), signed release build.

## Later
- Sync through a user-chosen folder (OneDrive/Dropbox) with conflict merging per entry
- Browser extension for autofill
- Shared vaults (age/X25519 recipients)
