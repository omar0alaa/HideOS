# HideOS

A local-first encrypted vault for passwords, API keys (Claude, OpenAI, …), tokens (GitHub, …), 2FA secrets and notes. There's a desktop app and a `hide` CLI, and both share one Rust core and one vault file.

- **Encryption:** Argon2id → XChaCha20-Poly1305, with a random vault key wrapped by your master password
- **No server:** the vault is a single file at `%APPDATA%\HideOS\vault.hide` (override with `HIDE_VAULT`)
- **Clipboard:** copied secrets clear after 30 s and stay out of Windows clipboard history

See [PLAN.md](PLAN.md) for the roadmap.

## Layout

| Path | What |
|---|---|
| `crates/hide-core` | Vault format, crypto, entries, generator |
| `crates/hide-clipboard` | Clipboard copy and clear, shared by the CLI and the app |
| `crates/hide-cli` | The `hide` command |
| `apps/desktop` | Tauri 2 + SvelteKit desktop app |

## CLI

```bash
cargo install --path crates/hide-cli
```

```bash
hide init
hide add api-key "Claude" --provider anthropic --env ANTHROPIC_API_KEY
hide add password "GitHub" -u omar --url https://github.com --generate
hide add token "GitHub PAT" -p github --env GITHUB_TOKEN --expires 90d
hide list
hide get claude                 # copies to the clipboard, cleared after 30 s
hide get claude --print         # prints to stdout for scripts
hide show "GitHub PAT" --reveal
hide edit "GitHub PAT" --new-secret
hide gen --passphrase --words 6
hide passwd
```

For scripts, `--password-stdin` reads the master password from the first line of stdin, and `--secret-stdin` reads the secret from the rest of it.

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

## Tests

```bash
cargo test --workspace
```

```bash
pnpm --dir apps/desktop check
```
