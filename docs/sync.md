# Wi-Fi sync between the PC and phones

HideOS on Android keeps its own encrypted vault and syncs it with the desktop app over the local
network. There is no server and no cloud: the desktop app is the hub, phones connect to it while
both are on the same network, and every byte between them is end-to-end encrypted and
authenticated with keys exchanged once, in person, through a QR code.

## Pieces

| Piece | Where |
|---|---|
| Deletion records and the per-entry merge | `crates/hide-core` (`merge` module) |
| Pairing, the encrypted channel, the sync protocol (server and client) | `crates/hide-sync` |
| Sync server, pairing QR, paired devices | desktop app (`src-tauri/src/sync.rs`, Settings → Devices) |
| Sync client, QR scanner, "Sync now" | the same Tauri app built for Android |

`cargo run -p hide-sync --example phone` is a stand-in phone for testing against the desktop app
until the Android build exists.

## Vault changes (hide-core)

- The vault payload gets a `vault_id` (random UUID: new vaults get one on create, older vaults on
  their first save) and deletion records `deleted` (entries) and `deleted_profiles`, all
  `#[serde(default)]` so old files still open. The file header is unchanged.
- A deletion record is `Tombstone { id, deleted_at, rev, updated }`: when, plus the `rev` and
  `updated` of the version that was deleted. `Vault::remove` / `remove_profile` record one.
  Re-adding a deleted id (e.g. restoring from a backup) drops its record and bumps `rev`, so the
  restore wins everywhere. Records older than 180 days are pruned.
- `Entry.updated` stays "when it last changed". To survive clock skew, entries and profiles also get
  `rev: u64` (`#[serde(default)]`), bumped by every `Vault::update` / `update_profile`, and by
  `remove` for profiles that lose a variable. `mark_used` doesn't bump it: `last_used` is a local
  usage stat, and sync keeps the later of the two.
- App settings, trusted project files, quick unlock, paired browsers and paired devices never sync.
  `Vault::replica()` / `apply_replica()` are the synced part (`hide_core::Replica`).

### Merge rule (pure function, `hide_core::merge::merge`)

For every id present on either side (entries and profiles alike):

1. **Deletion.** A deletion wins over the version it deleted. A live version wins over a deletion
   only if it was edited past it: a higher `rev`, or the same `rev` with a different `updated` (an
   edit made on the other device at the same time, not the deleted version). Then the deletion
   record is dropped. No clocks are compared, so a phone with a wrong clock can neither bring a
   deleted entry back nor delete an edited one. The price: if one side edited an entry twice and
   then deleted it while the other side edited it once, the delete wins.
   (An earlier draft compared `updated <= deleted_at`; that breaks under clock skew.)
2. **Both sides have it.** The higher `rev` wins; equal `rev` → later `updated`; still equal → the
   higher SHA-256 of the record's JSON (deterministic). The loser's main secret and its history are
   folded into the winner's `history` (deduplicated, ordered by time then value, capped at 20, the
   newest kept), so no password is lost to a conflict. `last_used` is the later of the two. If that
   makes a version neither side had, it gets `rev = max + 1`, so it also beats both originals on a
   third device that still has one of them.
3. **One side has it.** It's copied to the other.

Then: profile variables that point at entries that no longer exist are dropped (`rev + 1`); two
different profiles with the same name (each device made a `dev`) keep the older one's name and the
other becomes `dev-2` (`rev + 1`); deletion records older than the cut-off are pruned (after they
deleted what they had to). Output is sorted (records by `created`, then id).

`merge(local, remote, options) -> (merged, report)` is commutative in result (both sides end up
identical), idempotent (syncing twice changes nothing), and different `vault_id`s are an error; a
side without one (a phone pairing with an empty vault) takes the other's. The report, seen from
`local`, also counts `entries_removed` (local entries the other side deleted) and
`entries_replaced` (local entries whose content the other side's version replaced; a different
`last_used` alone doesn't count). The tests include
property tests over random edits on three devices (PC + two phones) checking convergence, and with
no deletes, that every secret ever set survives.

## Pairing

1. Desktop: **Settings → Devices → Pair a phone** (vault unlocked). The app turns sync on if it's
   off, starts the listener, and shows a QR code for
   `hideos-pair:1?h=<LAN IPv4>&p=<port>&k=<desktop static public key>&s=<16-byte one-time secret>&n=<PC name>`
   (`k`, `s`: unpadded base64url; `n`: percent-encoded UTF-8, at most 64 characters). Parsing is
   strict: every field exactly once, no others, canonical forms only. The secret is valid for 5
   minutes and one use; closing the QR code or locking the vault withdraws it.
2. Phone: scans it, connects to `h:p`, and runs `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` with
   `SHA-256("hideos-sync-pairing-psk-v1" || secret)` as the PSK. It aborts unless the desktop's
   static key equals `k`, before sending its own. The PC only learns the phone is genuine when the
   third handshake message decrypts (the PSK); a wrong secret fails there and doesn't use up the
   real one. The first success uses it up.
3. Phone → `PairRequest { protocol, device_name }`. Desktop: shows "Pair {phone name}?" with the
   4-word fingerprint of the phone's key (which the phone also shows) and this PC's fingerprint.
   Deny is the default; unanswered requests, or a phone that hangs up, are denied after 2 minutes.
   On approval it stores the phone's static public key, name and dates in `devices.json` (see
   "Paired devices" below), answers `PairAnswer { approved }`, and runs a normal sync in the same
   session, which sends the phone the whole vault.
4. The phone pairs into an empty store (`hide_sync::MemoryStore`), then creates its vault from that
   snapshot, protected by a master password chosen on the phone (it suggests using the same one),
   and stores the desktop's static key, last address and `vault_id` (`PairedDesktop`). If the first
   sync fails (e.g. the PC locked meanwhile) the pairing still stands; the phone syncs later. A
   phone without a vault yet pairs with a key it keeps in memory; that key and the paired PC are
   written (sealed and signed, below) only once the vault exists, so backing out leaves nothing.

Fingerprints are 4 words from the EFF short word list #1 (1296 words, about 41 bits) over
`SHA-256("hideos-sync-fingerprint-v1" || key)`. The list is embedded unchanged from eff.org and is
© EFF under CC BY 3.0 US. (Note: the `eff-wordlist` crate hide-core uses for passphrases is
AGPL-3.0 as packaged; hide-sync doesn't use it.)

After pairing, every connection uses `Noise_KK_25519_ChaChaPoly_BLAKE2s`: both sides already know
each other's static keys, so an unknown device simply can't complete the handshake. The phone
doesn't name itself in the clear; the PC tries each paired key on the first handshake message and
only the right one decrypts.

Each side's static key lives outside the vault, in `sync-key.json` (desktop: the app's local data
folder; Android: the app's private folder), sealed twice: XChaCha20-Poly1305 under the vault's
local key (`Vault::local_key(b"hideos sync identity")`, a per-vault secret that isn't synced or
exported and survives a master-password change), then DPAPI (current user, its own entropy) or the
Android Keystore. So code running as the user can't use it while the vault is locked, and it's
only in memory while a handshake needs it. File version 2; 0.9.0's version 1 (DPAPI or Keystore
only) is sealed on the first unlock, keeping the same key. A key file the vault can't open
(another vault, tampered with) is replaced by a new key the next time Settings or pairing needs
one, and the pairings go with it.

While the PC's vault is locked it has no usable key, so it can't complete a handshake. It reads the
phone's first handshake message, answers with an empty frame (no handshake message is ever empty)
and hangs up; the phone reports `SyncError::Locked` ("Your PC is locked or can't be reached right
now…") and retries later. A locked PC gives every connection this answer, paired or not. A 0.9.0 phone doesn't know
the empty frame and shows "The encrypted connection failed" until the PC is unlocked; it isn't told
it was removed.

### Paired devices

Who may receive the vault is decided by two small files outside it, so both carry an HMAC-SHA256
under the vault's local key:

- PC: `devices.json` (version 2). Each phone's record has a `mac` over its id, public key, name
  and pairing date (`b"hideos sync devices"`); when it last synced and from where aren't covered.
  Only records that check out against the open vault may connect. Others (added by another
  program, or changed) can't sync; Settings → Devices shows them as "Not trusted" with Remove.
- Phone: `paired-desktop.json` (version 2) has a `mac` over the PC's key and pairing date
  (`b"hideos sync paired desktop"`); the PC's name and address change freely. A record that
  doesn't check out isn't used, and Settings says to pair again.

Both 0.9.0 files are adopted once, as they are, on the first unlock after the update, so nobody
has to pair again. That each was adopted is noted inside the vault (`Vault::first_time`, one note
per file).
After that a file changed outside HideOS doesn't check out, whatever its `version` says. Limits:
whoever can write these files before that first unlock gets adopted too, and an older copy of a
signed file (say, with a phone that was removed since) still checks out if put back, since nothing
outside the vault can tell old from new.

Revoking a device on the desktop deletes its key; the phone then gets a handshake failure
(`SyncError::Rejected`) and says "This phone was removed from HideOS on your PC".

## Finding the PC

- The phone remembers the address it last reached the PC at and tries it first.
- The desktop also advertises `_hideos-sync._tcp` over mDNS (instance: the PC name) with TXT records
  `kh=<16 hex digits: first 8 bytes of SHA-256 of its static key>` and `v=1`, so a phone can find it
  after the PC's IP changes. Best effort: a network without multicast still works by address.
- Manual "PC address" entry as a last resort (`hide_sync::sync` takes any address).
- Default port 48217 (1024–65535), changeable in Settings → Devices. Windows Firewall asks once to
  allow the app on private networks; the UI says so. The listener binds `0.0.0.0` only while **Sync
  with phones** is on (off by default).

## Protocol (inside the Noise transport)

On the wire: the phone first sends an 8-byte preamble, `hideos` + version byte `1` + mode (`P`
pairing, `S` sync), which selects the handshake and is also the Noise prologue (so altering it
breaks the handshake). Then every Noise message is a frame: 2-byte big-endian length + message (at
most 65535 bytes). Nothing else is ever sent in the clear, except a locked PC's empty frame.

Each application message is one JSON object (JSON rather than CBOR: the vault is JSON already and
record hashes are over it) with a `type` field, split into chunks that each fit one transport
message: `[u32 BE chunk number from 0][u8 1 = last, 0 = more][data]`. A message may be at most
64 MiB. The transport's nonces reject tampered, reordered, dropped and replayed messages; a recorded
session can't be replayed either, since keys depend on fresh ephemerals.

1. Phone → `Hello { protocol: 2, device_name, vault_id }` (`vault_id: null` only from an empty store
   while pairing). PC → `Hello { protocol, device_name, vault_id, time }`, or `Locked` if its vault
   locked since the handshake (the phone says the PC is locked and retries later), or `Error { code: different_vault | unsupported_protocol | … }`. Syncing never needs the
   master password on the wire.

   Protocol 2 (0.10) adds cards, identities, SSH keys, passkeys, file keys and attachments, which a
   version 1 device (0.9) can't read. Both sides refuse any other version at this hello, before a
   record travels, so the user sees "update HideOS on the other device" rather than a parse error. A
   refusal from 2 on carries `protocol` (the sender's version) so the message names the device to
   update; one without it comes from 1. Attachments are capped by count (10 per entry) and size
   (a full 1 MiB file in base64) rather than by the 1 MiB text limit, and count toward the 64 MiB.
2. Both send a `Manifest { entries: [{ id, rev, updated, hash }], profiles: [...], deleted_entries,
   deleted_profiles }` (deletion records travel whole: they're small and hold nothing secret).
   Phone first, then PC.
3. Each sends `Records { entries, profiles }`: the full records the other lacks or has in another
   version (by hash). Phone first, then PC. Each side rebuilds the other's full replica from its
   manifest, the records received and its own copies of the identical ones, refusing anything that
   doesn't match its hash, isn't listed, or doesn't look like a valid vault: more than 200,000
   records or deletion records, a text over 1 MiB, a list (tags, URLs, scopes, history, profile
   variables) over 1,000 items, over 64 MiB of text in all, a deletion record dated more than a day
   past the PC's `time` (it would never be pruned), or a `rev` far beyond ours.
4. Both run the same `merge`, pruning deletion records older than the PC's `time` minus 180 days, so
   they prune the same ones.
5. The PC saves first and sends `Done { vault_hash, settled }`; the phone saves and answers
   `Done { vault_hash }`. `vault_hash` is SHA-256 of the saved replica in id order. If the PC's (or
   the phone's) vault changed during the sync, that change is merged in rather than overwritten, the
   hashes differ (`settled: false`), and the phone syncs again (up to 3 attempts, then
   `SyncError::Mismatch`). A mismatch is logged on the PC without secrets.

The first sync after pairing is the same flow with an empty phone vault.

On the desktop, syncs read and write the vault through the same session lock and
refresh-from-disk-then-save path as every other change, without counting as user activity (a phone
syncing doesn't keep the PC unlocked). After a sync the app emits `vault-synced` and the open UI
reloads its entries.

A save that writes what a sync merged in also keeps the file it replaces as that day's "before
sync" copy in the backups folder (`Vault::apply_replica`), and every entry the merged result no
longer has goes to this device's Trash (`VaultData.trash`, not part of the replica, so no device
can empty another's). A restore from the Trash or from a backup gives the entry a `rev` past its
tombstone, so it wins the next sync. When a sync removed entries on this device or replaced their
content with the other side's version, both apps say so in a toast and a system notification,
e.g. "Sync with Pixel 9 removed 3 entries. Removed entries are in the Trash." (`vault-synced`
carries `removed`, `replaced` and that `notice`).

## When it syncs

- Phone: when the app opens or resumes and is unlocked, after every change made on the phone (a
  couple of seconds later, batched), and from a **Sync now** button. Android background sync is
  out of scope for now.
- Desktop: passive; it answers phones.

## Sync through a cloud folder (PC to PC)

Two PCs, or one at home and one at work, can stay in step away from the same Wi-Fi through a
folder the user's own cloud client syncs (OneDrive, Google Drive, Dropbox, Syncthing). HideOS
never talks to the cloud itself; it reads and writes one file in that folder and leaves the
copying to the cloud client. Windows desktop only for now: the phone shows nothing, keeps syncing
with a PC over Wi-Fi, and that PC carries its changes to the folder.

| Piece | Where |
|---|---|
| The run, setting up, conflict copies (no Tauri, tested over temp folders) | `src-tauri/src/cloud/engine.rs` |
| Background task, commands, events | `src-tauri/src/cloud.rs` |
| Checks on what another device wrote | `hide_sync::check_replica` (shared with Wi-Fi sync) |
| Settings › Devices › Cloud folder | `components/settings/CloudSyncSettings.svelte` |

### The file

`HideOS sync.hide` is an ordinary vault file (same format, `Vault::create` / `open`) holding only
what syncs (the `Replica`; its own trash is emptied on every write), encrypted under a passphrase
of its own, never the master password. A file in a cloud account can be copied and attacked
offline for years, so:

- the default passphrase is generated: 7 words from the EFF large list (about 90 bits). The user
  may type their own instead: at least 12 characters, with a rough strength meter;
- its Argon2id costs more than the vault's: 512 MiB, 3 passes, 4 lanes. The key is derived once per
  unlock and kept in memory (the open cloud vault) until the PC locks; later runs reread the file
  with it.

Its rolling backups are off (`set_backup_count(0)`), and the save's lock file is removed after each
write, so the folder holds just the one file.

Each PC keeps the folder path and the passphrase in its own vault (`Vault::set_local_value`:
encrypted with it, never synced or exported). The passphrase is shown once while setting up (with
an "I've saved it" step) and again from **Show passphrase**, behind the master password.

### Setting up and joining

- **First PC**: Settings › Devices › Cloud folder › Choose a folder. An empty folder makes the file
  from this PC's vault (it refuses a folder that already has one: join it instead).
- **Other PCs**: choose the same folder; it already has a file, so HideOS asks for its passphrase.
  Joining is a run that adopts the file's vault id, like a phone pairing with a PC that has a vault
  (`adopt`): this PC's own entries are kept and merged in, and its vault takes the file's id.
  Phones paired with that PC then belong to another vault and have to pair again.
- **Stop using this folder** forgets the path and passphrase on this PC. The file stays for the
  other PCs; the UI says so.

### A run

1. Open the file: reread it with the key kept from earlier runs, or open it with the passphrase.
   Always the whole file, never "same revision, nothing to do": a cloud client may put another PC's
   file in place under the same revision number. Files over 256 MiB aren't read.
2. Conflict copies: every sibling `HideOS sync*.hide` (`HideOS sync (1).hide`,
   `HideOS sync-DESKTOP-ABC.hide`, `… (conflicted copy …).hide`, Syncthing's
   `….sync-conflict-….hide`) that opens with the file's key or the passphrase is merged in too.
   Ones that don't open, hold another vault or fail the checks are left alone, and not tried again
   until they change.
3. Under the session lock (the same refresh-then-save path as every other change, not counted as
   user activity): each replica from the folder goes through `hide_sync::check_replica`, exactly
   what a phone's replica gets (size caps, valid names, no duplicate ids, no deletion dated more
   than a day ahead, no `rev` far beyond ours). Then `merge::merge(local, file)` and the copies, with
   tombstones pruned at this PC's clock minus 180 days, and `apply_replica` + save, which keeps the
   day's "before sync" backup and moves removed entries to this PC's Trash.
4. Write the result back only if it differs from the file (ignoring deletion records the merge
   pruned, so a PC whose clock runs a little ahead doesn't rewrite the file just for those). The
   vault's save writes a temp file and renames it, and refuses if the file's revision changed since
   step 1 (`Error::Conflict`: another PC wrote meanwhile). Then it starts over from step 1, up to 3
   times; after that it's "busy, try again later". Nothing is lost either way: this PC's vault
   already holds the merge.
5. Delete the conflict copies that were merged, now that the file holds them.

Every PC keeps everything it has in its own vault and merges again whenever the file changes, so
even a cloud client that silently keeps the last writer converges: the PC whose write was dropped
sees the file change, finds its changes missing and writes them again.

### When it runs

On unlock; 3 seconds after a change on this PC (batched; it compares a hash of the replica with the
one after the last run, so a save that changes nothing syncable doesn't count); when the file's
size or modified time changes (checked every 30 seconds while unlocked); and on **Sync now**. A
failure worth retrying (folder or file missing, unreadable, busy, a write error) is retried on each
30-second check. After a run that changed this PC's vault the app emits `vault-synced` (device
"Cloud folder"); one that removed or replaced entries also shows a toast and a notification ("Sync
with your cloud folder removed 2 entries. Removed entries are in the Trash."). Settings gets
`cloud-sync-status`.

### When it can't

None of these stops the app or changes anything; each has its own state and message in Settings:

| State | Meaning | What happens |
|---|---|---|
| `folder_missing` | The folder isn't there (drive unplugged, cloud client not running) | Retried every 30 s |
| `file_missing` | The folder is there, the file isn't | Retried; **Make it again** recreates it from this PC |
| `unreadable` | Any read or decrypt failure: mid-download, locked, cut short | Never overwritten; retried |
| `wrong_passphrase` | The passphrase doesn't open it (changed on another PC, or the file was made again) | Asks for the new passphrase; retried when the file changes |
| `different_vault` | The file holds another vault | Stop using the folder or pick another |
| `refused` | It opened but failed the checks | Nothing merged; retried when the file changes |
| `busy` | Another PC kept writing it | Retried |

### Tests

`cloud::engine` tests run two "PCs" (two vault files) through a temp folder: they converge; an edit
and a delete travel, the delete landing in the other PC's Trash; joining adopts the vault id;
conflict copies are merged and removed while a foreign one is left alone; a cut-short, half-written,
empty or zeroed file changes nothing on either side, with or without the kept key; a wrong
passphrase changes nothing; a file made again under a new passphrase asks for it; a hostile file (a
`rev` of `u64::MAX`) is refused, and one deleting everything leaves every entry in the Trash with a
"before sync" backup; another PC writing between our read and our write is merged rather than
overwritten. Not tested against real cloud clients: their conflict-copy names and partial files
are simulated.

## Client API (for the Android build)

```rust
let keys = hide_sync::StaticKeypair::generate()?;                 // once; store private_bytes() in the Keystore
let keys = hide_sync::StaticKeypair::from_private(stored_bytes);  // later
keys.public().fingerprint_text();                                 // show while pairing

hide_sync::pair(uri: &str, phone_name: &str, keys: &StaticKeypair, store: &dyn SyncStore)
    -> Result<Paired { desktop: PairedDesktop, sync: Result<SyncReport, SyncError> }, SyncError>
hide_sync::sync(addr: SocketAddr, desktop_key: &PublicKey, phone_name: &str,
                keys: &StaticKeypair, store: &dyn SyncStore) -> Result<SyncReport, SyncError>
// `pair_with` / `sync_with` take `&ClientOptions` (timeouts, attempts).

trait SyncStore {
    fn snapshot(&self) -> Result<Option<Replica>, StoreError>;          // None = locked
    fn update(&self, f: &mut dyn FnMut(&Replica) -> Replica)
        -> Result<Option<Replica>, StoreError>;                         // atomic read-modify-save
}
// Provided: MemoryStore (pairing into memory, tests) and VaultStore (an unlocked hide_core::Vault).
```

Blocking calls; run them off the UI thread. `SyncError::is_transient()` tells retry-later errors
(`Locked`, network, `Mismatch`) from ones that need the user (`Rejected`, `DifferentVault`, …).
The PC side is `hide_sync::Server::start(listener, Arc<impl SyncHost>, ServerConfig)`.

## Security notes

- The listener only accepts Noise handshakes; anything else is dropped. No plaintext protocol
  exists.
- One-time pairing secret + key pinning from the QR = no trust-on-first-use over the network.
- The desktop never sends anything to an unpaired key, and a paired phone gets data only while the
  desktop vault is unlocked.
- Failures are rate-limited per source IP: after 10 in a minute, its connections are closed unread
  until the oldest failure is a minute old. A failed handshake counts, and so does a connection
  that fails after it: a replayed first KK message still decrypts, so the PC answers it, but the
  next message doesn't.
- The whole handshake, up to the phone's first encrypted message, must finish within 10 seconds
  however slowly it trickles in (then 20 seconds per read). At most 8 connections are served at
  once, and 3 from one address.
- Records from a phone are checked against their manifest hashes, for basic validity (unique ids
  and profile names, valid names) and against the size limits above before merging.
- The paired-device files are authenticated and the sync keys sealed under the vault (above): code
  running as the user can't add a phone or point a phone at another PC, and can't use either
  device's key while its vault is locked.
- Debug builds have a test hook (`HIDE_SYNC_E2E_DIR`, see `sync.rs`) that unlocks from a file and can
  auto-approve pairing; it isn't compiled into release builds.
