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
side without one (a phone pairing with an empty vault) takes the other's. The tests include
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
   On approval it stores the phone's static public key, name and dates in `devices.json`, answers
   `PairAnswer { approved }`, and runs a normal sync in the same session, which sends the phone the
   whole vault.
4. The phone pairs into an empty store (`hide_sync::MemoryStore`), then creates its vault from that
   snapshot, protected by a master password chosen on the phone (it suggests using the same one),
   and stores the desktop's static key, last address and `vault_id` (`PairedDesktop`). If the first
   sync fails (e.g. the PC locked meanwhile) the pairing still stands; the phone syncs later.

Fingerprints are 4 words from the EFF short word list #1 (1296 words, about 41 bits) over
`SHA-256("hideos-sync-fingerprint-v1" || key)`. The list is embedded unchanged from eff.org and is
© EFF under CC BY 3.0 US. (Note: the `eff-wordlist` crate hide-core uses for passphrases is
AGPL-3.0 as packaged; hide-sync doesn't use it.)

After pairing, every connection uses `Noise_KK_25519_ChaChaPoly_BLAKE2s`: both sides already know
each other's static keys, so an unknown device simply can't complete the handshake. The phone
doesn't name itself in the clear; the PC tries each paired key on the first handshake message and
only the right one decrypts. Each side's static key lives in its own keystore-protected settings,
never in the vault: desktop `sync-key.json` in the app's local data folder, the private key
DPAPI-wrapped (current user, with its own entropy); Android: Keystore-wrapped.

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
most 65535 bytes). Nothing else is ever sent in the clear.

Each application message is one JSON object (JSON rather than CBOR: the vault is JSON already and
record hashes are over it) with a `type` field, split into chunks that each fit one transport
message: `[u32 BE chunk number from 0][u8 1 = last, 0 = more][data]`. A message may be at most
64 MiB. The transport's nonces reject tampered, reordered, dropped and replayed messages; a recorded
session can't be replayed either, since keys depend on fresh ephemerals.

1. Phone → `Hello { protocol: 1, device_name, vault_id }` (`vault_id: null` only from an empty store
   while pairing). PC → `Hello { protocol, device_name, vault_id, time }`, or `Locked` if its vault is
   locked (the phone shows "Unlock HideOS on your PC to sync" and retries later), or
   `Error { code: different_vault | unsupported_protocol | … }`. Syncing never needs the master
   password on the wire.
2. Both send a `Manifest { entries: [{ id, rev, updated, hash }], profiles: [...], deleted_entries,
   deleted_profiles }` (deletion records travel whole: they're small and hold nothing secret).
   Phone first, then PC.
3. Each sends `Records { entries, profiles }`: the full records the other lacks or has in another
   version (by hash). Phone first, then PC. Each side rebuilds the other's full replica from its
   manifest, the records received and its own copies of the identical ones, refusing anything that
   doesn't match its hash, isn't listed, or doesn't look like a valid vault.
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

## When it syncs

- Phone: when the app opens or resumes and is unlocked, after every change made on the phone (a
  couple of seconds later, batched), and from a **Sync now** button. Android background sync is
  out of scope for now.
- Desktop: passive; it answers phones.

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
- Failed handshakes are rate-limited per source IP: after 10 in a minute, its connections are closed
  unread until the oldest failure is a minute old. At most 8 connections are served at once.
- Records from a phone are checked against their manifest hashes and for basic validity (unique
  ids and profile names, valid names) before merging.
- Debug builds have a test hook (`HIDE_SYNC_E2E_DIR`, see `sync.rs`) that unlocks from a file and can
  auto-approve pairing; it isn't compiled into release builds.
