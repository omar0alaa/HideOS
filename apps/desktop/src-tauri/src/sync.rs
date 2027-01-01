//! Wi-Fi sync with phones (`docs/sync.md`). The PC is the hub: while "Sync
//! with phones" is on, it listens on the chosen port, advertises itself over
//! mDNS and serves paired phones through `hide-sync`.
//!
//! Syncs read and write the vault through the session lock and the same
//! refresh-from-disk-then-save path as every other change (`mutate_quiet`,
//! so a phone syncing doesn't keep the PC unlocked). A locked vault answers
//! `Locked`; the master password never crosses the network.
//!
//! The PC's static Noise key is made once and kept in `sync-key.json`, sealed
//! under the vault's local key and then DPAPI-protected, so it can only be
//! used while the vault is unlocked: a locked PC answers phones "locked" and
//! closes. Paired phones are in `devices.json`, each with an HMAC under the
//! vault's local key; only those that check out may connect. Both files from
//! 0.9.0 are adopted on the first unlock since ([`unlocked`]).

mod devices;

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    ops::RangeInclusive,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use hide_core::{Replica, Uuid, crypto::Key};
use hide_sync::{
    PairingRequest, PairingSecret, PairingUri, PublicKey, SERVICE_TYPE, Server, ServerConfig,
    StaticKeypair, StoreError, SyncHost, SyncReport, SyncStore, TXT_KEY_HASH, pairing::PAIRING_TTL,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State, UserAttentionType};
#[cfg(windows)]
use windows::core::w;

use devices::Renamed;
pub(crate) use devices::{Devices, PairedDevice};

use crate::{
    AppState,
    activity::{Event, Kind},
    dto::{CmdResult, CommandError},
    palette,
    phone_sync::{
        IDENTITY_CONTEXT, hex, local_key, notify_sync, open_identity, seal_identity, sync_notice,
        unhex, with_local_key,
    },
    pin,
};

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
/// Ports a user may pick; below 1024 are system ports.
const PORT_RANGE: RangeInclusive<u16> = 1024..=65535;
/// Sealed under the vault's local key inside DPAPI.
const KEY_FILE_VERSION: u32 = 2;
/// 0.9.0: DPAPI only. Read once, then sealed.
const LEGACY_KEY_FILE_VERSION: u32 = 1;
/// Extra DPAPI entropy, so the PIN's blob and this one can't be swapped.
const DPAPI_ENTROPY: &[u8] = b"hideos-sync-static-key-v1";
/// For [`hide_core::Vault::local_key`]: the paired phones' HMACs.
const DEVICES_CONTEXT: &[u8] = b"hideos sync devices";

struct Runtime {
    server: Option<Server>,
    mdns: Option<mdns_sd::ServiceDaemon>,
    /// Why the listener isn't running although sync is on.
    error: Option<String>,
}

struct ActivePairing {
    secret: PairingSecret,
    expires: Instant,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePairRequest {
    request_id: u64,
    /// The name the phone gave, e.g. "Pixel 9".
    name: String,
    /// The phone's key as 4 words; the phone shows the same.
    fingerprint: Vec<String>,
    /// This PC's key as 4 words, also shown on the phone.
    desktop_fingerprint: Vec<String>,
    address: String,
}

struct PendingPair {
    request: DevicePairRequest,
    tx: mpsc::Sender<bool>,
}

pub(crate) struct SyncState {
    enabled: AtomicBool,
    port: AtomicU16,
    runtime: Mutex<Runtime>,
    /// This PC's public key once known, for mDNS and Settings. The private
    /// key is never kept: it's opened from the sealed file when needed.
    public_key: Mutex<Option<PublicKey>>,
    /// One reader or maker of the key file at a time.
    identity_lock: Mutex<()>,
    devices: OnceLock<Devices>,
    pairing: Mutex<Option<ActivePairing>>,
    pending: Mutex<Option<PendingPair>>,
    next_id: AtomicU64,
}

impl Default for SyncState {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            port: AtomicU16::new(hide_sync::DEFAULT_PORT),
            runtime: Mutex::new(Runtime {
                server: None,
                mdns: None,
                error: None,
            }),
            public_key: Mutex::new(None),
            identity_lock: Mutex::new(()),
            devices: OnceLock::new(),
            pairing: Mutex::new(None),
            pending: Mutex::new(None),
            next_id: AtomicU64::new(0),
        }
    }
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl SyncState {
    /// Locking withdraws the pairing QR code; it's only valid while unlocked.
    pub(crate) fn on_lock(&self) {
        *guard(&self.pairing) = None;
    }

    fn devices(&self) -> CmdResult<&Devices> {
        self.devices
            .get()
            .ok_or_else(|| CommandError::Failed("HideOS has no config folder.".into()))
    }
}

fn describe(e: CommandError) -> String {
    match e {
        CommandError::Locked => "the vault is locked".into(),
        CommandError::WrongPassword => "wrong password".into(),
        CommandError::Invalid(m) | CommandError::Failed(m) => m,
    }
}

// --- Files -----------------------------------------------------------------

fn config_dir(app: &AppHandle) -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(dir) = e2e::dir() {
        return Some(dir);
    }
    crate::config_dir(app).ok()
}

fn key_path(app: &AppHandle) -> CmdResult<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(dir) = e2e::dir() {
        return Ok(dir.join("sync-key.json"));
    }
    crate::local_data_dir(app)
        .map(|d| d.join("sync-key.json"))
        .map_err(|e| CommandError::Failed(e.to_string()))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyFile {
    version: u32,
    public_key: PublicKey,
    /// Hex of the DPAPI-protected private key, sealed under the vault's
    /// local key first (version 2) or not (version 1).
    private_key: String,
}

fn read_key_file(path: &Path) -> Option<KeyFile> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

/// Windows seals the sync key with DPAPI too; elsewhere the vault's local key
/// is the only layer, so the file is still useless while the vault is locked.
#[cfg(windows)]
fn protect_key(data: &[u8], protect: bool) -> CmdResult<zeroize::Zeroizing<Vec<u8>>> {
    pin::dpapi_with(data, protect, DPAPI_ENTROPY, w!("HideOS sync key"))
}

#[cfg(not(windows))]
fn protect_key(data: &[u8], _protect: bool) -> CmdResult<zeroize::Zeroizing<Vec<u8>>> {
    Ok(zeroize::Zeroizing::new(data.to_vec()))
}

/// The key in `file`, and whether it's a 0.9.0 one that should be sealed.
/// `None` if it can't be opened: another Windows account or vault, or tampered.
fn open_key(file: &KeyFile, local: &Key) -> Option<(StaticKeypair, bool)> {
    let plain = protect_key(&unhex(&file.private_key)?, false).ok()?;
    let keys = match file.version {
        KEY_FILE_VERSION => open_identity(local, &file.public_key, &plain)?,
        LEGACY_KEY_FILE_VERSION => StaticKeypair::from_private(plain.as_slice().try_into().ok()?),
        _ => return None,
    };
    (*keys.public() == file.public_key).then_some((keys, file.version == LEGACY_KEY_FILE_VERSION))
}

fn write_key(path: &Path, keys: &StaticKeypair, local: &Key) -> CmdResult<()> {
    let protected = protect_key(&seal_identity(local, keys)?, true)?;
    let file = KeyFile {
        version: KEY_FILE_VERSION,
        public_key: *keys.public(),
        private_key: hex(&protected),
    };
    let fail = |e: std::io::Error| CommandError::Failed(format!("Couldn't save the sync key: {e}"));
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes =
        serde_json::to_vec_pretty(&file).map_err(|e| CommandError::Failed(e.to_string()))?;
    fs::write(&tmp, bytes).map_err(fail)?;
    fs::rename(&tmp, path).map_err(fail)
}

/// The PC's static key. It's sealed under the vault, so this needs the vault
/// unlocked ([`CommandError::Locked`] otherwise); a 0.9.0 key file gets sealed
/// here. With `make`, a missing key is made (and the vault's local secret if
/// need be), and so is a new one if the file can't be opened (copied from
/// another Windows account or vault, or tampered with), forgetting the paired
/// phones, which are pinned to the old key anyway. Without `make` (a phone
/// connecting) a missing or unreadable key is just unavailable.
fn identity(app: &AppHandle, make: bool) -> CmdResult<StaticKeypair> {
    let state = app.state::<AppState>();
    let _g = guard(&state.sync.identity_lock);
    let path = key_path(app)?;
    let file = read_key_file(&path);
    if !make && file.is_none() {
        return Err(CommandError::Locked);
    }
    let local = if make {
        with_local_key(&state, IDENTITY_CONTEXT, |_, _| Ok(()))?;
        local_key(&state, IDENTITY_CONTEXT)
    } else {
        local_key(&state, IDENTITY_CONTEXT)
    }
    .ok_or(CommandError::Locked)?;
    let keys = match file.as_ref().and_then(|f| open_key(f, &local)) {
        Some((keys, legacy)) => {
            if legacy {
                write_key(&path, &keys, &local)?;
            }
            keys
        }
        None if !make => {
            return Err(CommandError::Failed(
                "the sync key couldn't be opened".into(),
            ));
        }
        None => {
            if path.exists() {
                eprintln!("[sync] the sync key couldn't be opened; making a new one");
                if let Ok(devices) = state.sync.devices() {
                    let _ = devices.clear();
                }
            }
            let keys =
                StaticKeypair::generate().map_err(|e| CommandError::Failed(e.to_string()))?;
            write_key(&path, &keys, &local)?;
            keys
        }
    };
    *guard(&state.sync.public_key) = Some(*keys.public());
    Ok(keys)
}

/// This PC's public key if known: from memory, else from the key file (not
/// checked until the vault opens it; only for mDNS).
fn known_public_key(app: &AppHandle) -> Option<PublicKey> {
    let state = app.state::<AppState>();
    let known = *guard(&state.sync.public_key);
    known.or_else(|| Some(read_key_file(&key_path(app).ok()?)?.public_key))
}

/// After any unlock. On the first unlock of a vault that has no local secret
/// yet (the first since 0.9.1), the paired phones in `devices.json` are
/// trusted as they are, once, and a 0.9.0 sync key is sealed under the vault:
/// nobody has to pair again. Later a list changed outside HideOS doesn't
/// check out, whatever its version says.
pub(crate) fn unlocked(app: &AppHandle) {
    let state = app.state::<AppState>();
    let adopted = with_local_key(&state, DEVICES_CONTEXT, |key, first| {
        match state.sync.devices() {
            Ok(devices) if first => devices
                .adopt(key)
                .map_err(|e| CommandError::Failed(format!("couldn't adopt paired phones: {e}"))),
            _ => Ok(0),
        }
    });
    match adopted {
        Ok(0) => {}
        Ok(n) => eprintln!("[sync] kept {n} paired phone(s) from before"),
        Err(e) => eprintln!("[sync] {}", describe(e)),
    }
    match identity(app, false) {
        Ok(_) | Err(CommandError::Locked) => {}
        Err(e) => eprintln!("[sync] {}", describe(e)),
    }
}

/// The vault is being replaced: the paired phones and this PC's sync key were
/// made for the old one, and the new vault must not adopt them.
pub(crate) fn forget(app: &AppHandle) {
    if let Ok(devices) = app.state::<AppState>().sync.devices() {
        let _ = devices.clear();
    }
    if let Ok(path) = key_path(app) {
        let _ = fs::remove_file(path);
    }
}

/// The open vault's key for the paired phones' HMACs.
fn devices_key(state: &AppState) -> Option<Key> {
    local_key(state, DEVICES_CONTEXT)
}

fn save_settings(app: &AppHandle, edit: impl FnOnce(&mut palette::Settings)) -> CmdResult<()> {
    #[cfg(debug_assertions)]
    if e2e::dir().is_some() {
        return Ok(()); // A test run leaves the real settings alone.
    }
    let mut settings = palette::load_settings(app);
    edit(&mut settings);
    palette::save_settings(app, &settings)
        .map_err(|e| CommandError::Failed(format!("Couldn't save settings: {e}")))
}

// --- Network -----------------------------------------------------------------

/// Where the listener binds: every interface, since phones are elsewhere on
/// the network. Debug builds can pin it (e.g. to 127.0.0.1 for a test run,
/// which Windows Firewall doesn't ask about).
fn bind_ip() -> IpAddr {
    #[cfg(debug_assertions)]
    if let Some(ip) = std::env::var("HIDE_SYNC_BIND")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        return ip;
    }
    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
}

/// This PC's address on the local network, for the QR code: the interface
/// the system would route through. No packet is sent.
fn lan_ipv4() -> Option<Ipv4Addr> {
    if let IpAddr::V4(ip) = bind_ip()
        && !ip.is_unspecified()
    {
        return Some(ip);
    }
    for probe in ["8.8.8.8:53", "224.0.0.251:5353"] {
        let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        if socket.connect(probe).is_err() {
            continue;
        }
        if let Ok(SocketAddr::V4(addr)) = socket.local_addr() {
            let ip = *addr.ip();
            if !ip.is_unspecified() && !ip.is_loopback() {
                return Some(ip);
            }
        }
    }
    None
}

fn pc_name() -> String {
    let name = computer_name()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "HideOS PC".into());
    hide_sync::pairing::clean_name(&name)
}

/// The computer's host name, as Windows reports it.
fn computer_name() -> Option<String> {
    #[cfg(windows)]
    {
        use windows::{
            Win32::System::SystemInformation::{
                ComputerNamePhysicalDnsHostname, GetComputerNameExW,
            },
            core::PWSTR,
        };
        let mut len = 0u32;
        // SAFETY: with no buffer this only reports the size needed.
        let _ = unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, None, &mut len) };
        if len == 0 || len > 1024 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` holds `len` UTF-16 units, as `len` tells the call.
        unsafe {
            GetComputerNameExW(
                ComputerNamePhysicalDnsHostname,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
            )
        }
        .ok()?;
        let name = String::from_utf16_lossy(buf.get(..len as usize)?);
        return (!name.trim().is_empty()).then_some(name);
    }
    #[cfg(not(windows))]
    {
        let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .or_else(|| std::env::var("HOSTNAME").ok())?;
        let name = name.trim().trim_end_matches('.');
        (!name.is_empty()).then(|| name.to_owned())
    }
}

/// A DNS label from the PC name, for the mDNS host name.
fn host_label(name: &str) -> String {
    let label: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(63)
        .collect();
    let label = label.trim_matches('-');
    if label.is_empty() {
        "hideos-pc".into()
    } else {
        label.to_ascii_lowercase()
    }
}

/// Best effort: a network without multicast still syncs by address.
fn advertise(key: &PublicKey, port: u16, bind: IpAddr) -> Option<mdns_sd::ServiceDaemon> {
    if bind.is_loopback() {
        return None;
    }
    let daemon = mdns_sd::ServiceDaemon::new().ok()?;
    let name = pc_name();
    let props = [(TXT_KEY_HASH, key.key_hash()), ("v", "1".to_owned())];
    let info = mdns_sd::ServiceInfo::new(
        SERVICE_TYPE,
        &name,
        &format!("{}.local.", host_label(&name)),
        "",
        port,
        &props[..],
    )
    .ok()?
    .enable_addr_auto();
    if daemon.register(info).is_err() {
        let _ = daemon.shutdown();
        return None;
    }
    Some(daemon)
}

fn start_listener(app: &AppHandle) -> Result<(), String> {
    let state = app.state::<AppState>();
    let mut rt = guard(&state.sync.runtime);
    if rt.server.is_some() {
        return Ok(());
    }
    let port = state.sync.port.load(Ordering::Relaxed);
    let bind = bind_ip();
    let listener = TcpListener::bind((bind, port)).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            format!("Port {port} is in use by another app. Pick another port.")
        } else {
            format!("Couldn't listen on port {port}: {e}")
        }
    })?;
    let host = Arc::new(DesktopHost {
        app: app.clone(),
        name: pc_name(),
    });
    let server =
        Server::start(listener, host, ServerConfig::default()).map_err(|e| e.to_string())?;
    // Without a key yet there's nothing to find; pairing makes one.
    rt.mdns = known_public_key(app).and_then(|key| advertise(&key, port, bind));
    rt.server = Some(server);
    rt.error = None;
    Ok(())
}

/// Starts advertising once the PC has a key, if the listener runs without.
fn advertise_if_needed(app: &AppHandle, key: &PublicKey) {
    let state = app.state::<AppState>();
    let mut rt = guard(&state.sync.runtime);
    if rt.mdns.is_none()
        && let Some(port) = rt.server.as_ref().map(|s| s.local_addr().port())
    {
        rt.mdns = advertise(key, port, bind_ip());
    }
}

fn stop_listener(state: &AppState) {
    let mut rt = guard(&state.sync.runtime);
    if let Some(server) = rt.server.take() {
        server.stop();
    }
    if let Some(daemon) = rt.mdns.take() {
        let _ = daemon.shutdown();
    }
}

/// Starts or stops the listener to match the setting.
fn apply(app: &AppHandle) {
    let state = app.state::<AppState>();
    if state.sync.enabled.load(Ordering::Relaxed) {
        if let Err(e) = start_listener(app) {
            guard(&state.sync.runtime).error = Some(e);
        }
    } else {
        stop_listener(&state);
        guard(&state.sync.runtime).error = None;
    }
}

/// Loads the settings and paired phones and starts listening if sync is on.
pub(crate) fn setup(app: &AppHandle) {
    let state = app.state::<AppState>();
    let settings = palette::load_settings(app);
    state
        .sync
        .enabled
        .store(settings.sync_enabled, Ordering::Relaxed);
    let port = if PORT_RANGE.contains(&settings.sync_port) {
        settings.sync_port
    } else {
        hide_sync::DEFAULT_PORT
    };
    state.sync.port.store(port, Ordering::Relaxed);
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var("HIDE_SYNC_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        state.sync.port.store(p, Ordering::Relaxed);
    }
    if let Some(dir) = config_dir(app) {
        let _ = state
            .sync
            .devices
            .set(Devices::new(dir.join("devices.json")));
    }
    let app = app.clone();
    std::thread::spawn(move || {
        apply(&app);
        #[cfg(debug_assertions)]
        e2e::start(&app);
    });
}

/// On exit: says goodbye over mDNS.
pub(crate) fn shutdown(state: &AppState) {
    stop_listener(state);
}

// --- The host hide-sync talks to ---------------------------------------------------

struct DesktopHost {
    app: AppHandle,
    name: String,
}

impl DesktopHost {
    fn state(&self) -> State<'_, AppState> {
        self.app.state::<AppState>()
    }
}

impl SyncStore for DesktopHost {
    fn snapshot(&self) -> Result<Option<Replica>, StoreError> {
        // Saves only if an older vault needs its id.
        match self.state().mutate_quiet(|v| {
            v.ensure_vault_id();
            Ok(v.replica())
        }) {
            Ok(r) => Ok(Some(r)),
            Err(CommandError::Locked) => Ok(None),
            Err(e) => Err(StoreError(describe(e))),
        }
    }

    fn update(
        &self,
        f: &mut dyn FnMut(&Replica) -> Replica,
    ) -> Result<Option<Replica>, StoreError> {
        match self.state().mutate_quiet(|v| {
            let next = f(&v.replica());
            v.apply_replica(next);
            Ok(v.replica())
        }) {
            Ok(r) => Ok(Some(r)),
            Err(CommandError::Locked) => Ok(None),
            Err(e) => Err(StoreError(describe(e))),
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Synced {
    device: String,
    changed: bool,
    received: usize,
    deleted: usize,
    /// Entries this sync removed here, and entries whose content it replaced.
    removed: usize,
    replaced: usize,
    /// For a toast when it removed or replaced any.
    notice: Option<String>,
}

impl SyncHost for DesktopHost {
    fn identity(&self) -> Option<StaticKeypair> {
        match identity(&self.app, false) {
            Ok(keys) => Some(keys),
            Err(CommandError::Locked) => None,
            Err(e) => {
                self.log(&describe(e));
                None
            }
        }
    }

    fn device_name(&self) -> String {
        self.name.clone()
    }

    fn paired_devices(&self) -> Vec<PublicKey> {
        let state = self.state();
        let Some(key) = devices_key(&state) else {
            return Vec::new();
        };
        match state.sync.devices().map(|d| d.trusted_keys(&key)) {
            Ok(Ok(keys)) => keys,
            Ok(Err(e)) => {
                self.log(&format!("couldn't read paired phones: {e}"));
                Vec::new()
            }
            Err(_) => Vec::new(),
        }
    }

    fn pairing_secret(&self) -> Option<PairingSecret> {
        let state = self.state();
        let mut pairing = guard(&state.sync.pairing);
        if pairing
            .as_ref()
            .is_some_and(|p| p.expires <= Instant::now())
        {
            *pairing = None;
        }
        pairing.as_ref().map(|p| p.secret.clone())
    }

    fn take_pairing_secret(&self, secret: &PairingSecret) -> bool {
        let state = self.state();
        let mut pairing = guard(&state.sync.pairing);
        let valid = pairing
            .as_ref()
            .is_some_and(|p| p.secret == *secret && p.expires > Instant::now());
        if valid {
            *pairing = None;
            let _ = self.app.emit("device-pair-code-used", ());
        }
        valid
    }

    fn approve_pairing(&self, request: &PairingRequest, peer_gone: &dyn Fn() -> bool) -> bool {
        let state = self.state();
        let sync = &state.sync;
        let id = sync.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let words = |w: [&str; 4]| w.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let desktop_fingerprint = guard(&sync.public_key)
            .map(|k| words(k.fingerprint()))
            .unwrap_or_default();
        let dto = DevicePairRequest {
            request_id: id,
            name: request.device_name.clone(),
            fingerprint: words(request.device_fingerprint()),
            desktop_fingerprint,
            address: request.address.ip().to_string(),
        };
        let (tx, rx) = mpsc::channel();
        {
            let mut pending = guard(&sync.pending);
            if pending.is_some() {
                return false;
            }
            *pending = Some(PendingPair {
                request: dto.clone(),
                tx: tx.clone(),
            });
        }
        let _ = self.app.emit("device-pair-request", &dto);
        palette::show_main_window(&self.app);
        if let Some(main) = self.app.get_webview_window("main") {
            let _ = main.request_user_attention(Some(UserAttentionType::Critical));
        }
        #[cfg(debug_assertions)]
        e2e::pair_requested(&dto, &tx);

        let answer = wait_for_answer(&rx, APPROVAL_TIMEOUT, peer_gone);
        {
            let mut pending = guard(&sync.pending);
            if pending.as_ref().is_some_and(|p| p.request.request_id == id) {
                *pending = None;
            }
        }
        let _ = self.app.emit("device-pair-done", id);
        answer && sync.enabled.load(Ordering::Relaxed)
    }

    fn add_device(&self, request: &PairingRequest) -> Result<(), StoreError> {
        let state = self.state();
        let fail = |e| StoreError(describe(e));
        let devices = state.sync.devices().map_err(fail)?;
        with_local_key(&state, DEVICES_CONTEXT, |_, _| Ok(())).map_err(fail)?;
        let key = devices_key(&state).ok_or_else(|| fail(CommandError::Locked))?;
        devices
            .add(
                request.device_key,
                &request.device_name,
                Some(request.address.to_string()),
                &key,
            )
            .map_err(StoreError::new)?;
        state
            .activity
            .record(Event::new(Kind::DevicePaired).who(&request.device_name));
        Ok(())
    }

    fn synced(&self, device: &PublicKey, address: SocketAddr, report: &SyncReport) {
        let state = self.state();
        let key = devices_key(&state);
        let name = state
            .sync
            .devices()
            .ok()
            .and_then(|d| {
                d.touch(device, address.to_string(), Utc::now(), key.as_ref())
                    .ok()
                    .flatten()
            })
            .unwrap_or_else(|| report.peer_name.clone());
        if let Some(event) = Event::synced(&name, &report.merge) {
            state.activity.record(event);
        }
        let (removed, replaced) = (report.merge.entries_removed, report.merge.entries_replaced);
        let notice = sync_notice(&name, removed, replaced);
        if let Some(text) = &notice {
            notify_sync(&self.app, text);
        }
        let event = Synced {
            device: name,
            changed: report.changed,
            received: report.merge.received,
            deleted: report.merge.deleted,
            removed,
            replaced,
            notice,
        };
        #[cfg(debug_assertions)]
        e2e::note(&format!(
            "synced device={} changed={} received={} deleted={} removed={} replaced={}",
            event.device,
            event.changed,
            event.received,
            event.deleted,
            event.removed,
            event.replaced
        ));
        let _ = self.app.emit("vault-synced", event);
    }

    fn log(&self, message: &str) {
        eprintln!("[sync] {message}");
        #[cfg(debug_assertions)]
        e2e::note(&format!("log {message}"));
    }
}

/// The user's answer; no if they don't answer in time or the phone hangs up.
fn wait_for_answer(
    rx: &mpsc::Receiver<bool>,
    timeout: Duration,
    peer_gone: &dyn Fn() -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match rx.recv_timeout(left.min(Duration::from_millis(250))) {
            Ok(answer) => return answer,
            Err(RecvTimeoutError::Timeout) if peer_gone() => return false,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return false,
        }
    }
}

// --- Commands ------------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    enabled: bool,
    port: u16,
    default_port: u16,
    listening: bool,
    /// Why the listener isn't running although sync is on.
    error: Option<String>,
    /// `ip:port` phones connect to, while listening.
    address: Option<String>,
    /// This PC's key as 4 words.
    fingerprint: Option<String>,
}

fn status(state: &AppState) -> SyncStatus {
    let rt = guard(&state.sync.runtime);
    let port = state.sync.port.load(Ordering::Relaxed);
    let listening = rt.server.as_ref().map(Server::local_addr);
    SyncStatus {
        enabled: state.sync.enabled.load(Ordering::Relaxed),
        port,
        default_port: hide_sync::DEFAULT_PORT,
        listening: listening.is_some(),
        error: rt.error.clone(),
        address: listening.and_then(|a| lan_ipv4().map(|ip| format!("{ip}:{}", a.port()))),
        fingerprint: guard(&state.sync.public_key).map(|k| k.fingerprint_text()),
    }
}

fn set_enabled(app: &AppHandle, enabled: bool) -> CmdResult<()> {
    let state = app.state::<AppState>();
    save_settings(app, |s| s.sync_enabled = enabled)?;
    state.sync.enabled.store(enabled, Ordering::Relaxed);
    if !enabled {
        *guard(&state.sync.pairing) = None;
        if let Some(p) = guard(&state.sync.pending).as_ref() {
            let _ = p.tx.send(false);
        }
    }
    apply(app);
    Ok(())
}

#[tauri::command]
pub fn sync_status(app: AppHandle, state: State<'_, AppState>) -> SyncStatus {
    // Make the key now (unlocked), so Settings can show its fingerprint.
    if let Ok(keys) = identity(&app, true) {
        advertise_if_needed(&app, keys.public());
    }
    status(&state)
}

#[tauri::command]
pub async fn sync_set_enabled(app: AppHandle, enabled: bool) -> CmdResult<SyncStatus> {
    crate::blocking(move || {
        let state = app.state::<AppState>();
        state.touch();
        set_enabled(&app, enabled)?;
        Ok(status(&state))
    })
    .await
}

#[tauri::command]
pub async fn sync_set_port(app: AppHandle, port: u16) -> CmdResult<SyncStatus> {
    if !PORT_RANGE.contains(&port) {
        return Err(CommandError::Invalid(format!(
            "Pick a port from {} to {}.",
            PORT_RANGE.start(),
            PORT_RANGE.end()
        )));
    }
    crate::blocking(move || {
        let state = app.state::<AppState>();
        state.touch();
        save_settings(&app, |s| s.sync_port = port)?;
        state.sync.port.store(port, Ordering::Relaxed);
        // A QR code shows the old port; it's no longer valid.
        *guard(&state.sync.pairing) = None;
        stop_listener(&state);
        apply(&app);
        Ok(status(&state))
    })
    .await
}

/// A pairing QR code, valid for 5 minutes and one phone.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingCode {
    /// The QR code as an SVG document.
    svg: String,
    expires_at: DateTime<Utc>,
    /// Whole seconds from now, so the countdown doesn't depend on the clocks agreeing.
    seconds_left: u64,
    address: String,
    desktop_name: String,
    fingerprint: String,
}

fn qr_svg(text: &str) -> CmdResult<String> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)
        .map_err(|e| CommandError::Failed(format!("Couldn't make the QR code: {e}")))?;
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build();
    // The XML declaration means nothing inside HTML.
    Ok(match svg.find("<svg") {
        Some(i) => svg[i..].to_owned(),
        None => svg,
    })
}

/// Makes a one-time pairing secret and its URI; turns sync on if needed.
fn start_pairing(app: &AppHandle) -> CmdResult<(PairingCode, zeroize::Zeroizing<String>)> {
    let state = app.state::<AppState>();
    // Needs the vault unlocked; gives an older vault its sync id now.
    state.mutate(|v| {
        v.ensure_vault_id();
        Ok(())
    })?;
    if !state.sync.enabled.load(Ordering::Relaxed) {
        set_enabled(app, true)?;
    } else {
        apply(app);
    }
    let port = {
        let rt = guard(&state.sync.runtime);
        match (&rt.server, &rt.error) {
            (Some(server), _) => server.local_addr().port(),
            (None, Some(e)) => return Err(CommandError::Failed(e.clone())),
            (None, None) => return Err(CommandError::Failed("Sync isn't running.".into())),
        }
    };
    let host = lan_ipv4().ok_or_else(|| {
        CommandError::Invalid("Connect this PC to Wi-Fi or a local network first.".into())
    })?;
    let keys = identity(app, true)?;
    advertise_if_needed(app, keys.public());
    let secret = PairingSecret::generate().map_err(|e| CommandError::Failed(e.to_string()))?;
    let name = pc_name();
    let uri = PairingUri {
        host,
        port,
        key: *keys.public(),
        secret: secret.clone(),
        name: name.clone(),
    }
    .to_uri();
    let svg = qr_svg(&uri)?;
    *guard(&state.sync.pairing) = Some(ActivePairing {
        secret,
        expires: Instant::now() + PAIRING_TTL,
    });
    let code = PairingCode {
        svg,
        expires_at: Utc::now() + PAIRING_TTL,
        seconds_left: PAIRING_TTL.as_secs(),
        address: format!("{host}:{port}"),
        desktop_name: name,
        fingerprint: keys.public().fingerprint_text(),
    };
    Ok((code, uri))
}

#[tauri::command]
pub async fn sync_pair_start(app: AppHandle) -> CmdResult<PairingCode> {
    crate::blocking(move || start_pairing(&app).map(|(code, _)| code)).await
}

/// The QR code was closed: it stops working.
#[tauri::command]
pub fn sync_pair_cancel(state: State<'_, AppState>) {
    *guard(&state.sync.pairing) = None;
}

/// The pairing waiting for an answer, for a page that (re)loads.
#[tauri::command]
pub fn sync_pair_pending(state: State<'_, AppState>) -> Option<DevicePairRequest> {
    guard(&state.sync.pending)
        .as_ref()
        .map(|p| p.request.clone())
}

#[tauri::command]
pub fn sync_pair_decision(state: State<'_, AppState>, request_id: u64, approve: bool) {
    state.touch();
    if let Some(p) = guard(&state.sync.pending)
        .as_ref()
        .filter(|p| p.request.request_id == request_id)
    {
        let _ = p.tx.send(approve);
    }
}

/// The paired phones, each marked trusted or not (checked against the open
/// vault; while locked, none is).
#[tauri::command]
pub fn sync_devices(state: State<'_, AppState>) -> CmdResult<Vec<PairedDevice>> {
    let key = devices_key(&state);
    state
        .sync
        .devices()?
        .list(key.as_ref())
        .map_err(|e| CommandError::Failed(format!("Couldn't read paired phones: {e}")))
}

#[tauri::command]
pub fn sync_device_rename(state: State<'_, AppState>, id: Uuid, name: String) -> CmdResult<()> {
    state.touch();
    if name.trim().is_empty() {
        return Err(CommandError::Invalid("Give it a name.".into()));
    }
    let key = devices_key(&state).ok_or(CommandError::Locked)?;
    match state.sync.devices()?.rename(id, &name, &key) {
        Ok(Renamed::Done) => Ok(()),
        Ok(Renamed::NotFound) => Err(CommandError::Invalid(
            "That phone is no longer paired.".into(),
        )),
        Ok(Renamed::Untrusted) => Err(CommandError::Invalid(
            "This phone isn't trusted. Remove it and pair it again.".into(),
        )),
        Err(e) => Err(CommandError::Failed(format!(
            "Couldn't rename the phone: {e}"
        ))),
    }
}

/// Forgets a phone's key: its next connection fails the handshake.
#[tauri::command]
pub fn sync_device_revoke(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.touch();
    let devices = state.sync.devices()?;
    let name = devices
        .list(None)
        .ok()
        .and_then(|list| list.into_iter().find(|d| d.id == id))
        .map(|d| d.name);
    let removed = devices
        .remove(id)
        .map_err(|e| CommandError::Failed(format!("Couldn't remove the phone: {e}")))?;
    if removed {
        state
            .activity
            .record(Event::new(Kind::DeviceRemoved).who(name.as_deref().unwrap_or_default()));
    }
    Ok(())
}

// --- Test runs (debug builds only) --------------------------------------------------

/// Drives a debug build from outside, for end-to-end tests with a stand-in
/// phone (`cargo run -p hide-sync --example phone`). With
/// `HIDE_SYNC_E2E_DIR` set, the app keeps `devices.json` and its sync key in
/// that folder and never writes settings; once `<dir>/password` appears it
/// unlocks the vault with it (and deletes the file), turns sync on and writes
/// a pairing URI to `<dir>/pair-uri.txt`. Events go to `<dir>/events.log`.
/// `HIDE_SYNC_E2E_APPROVE=1` answers the pairing dialog with yes. None of
/// this is compiled into release builds.
#[cfg(debug_assertions)]
mod e2e {
    use std::{io::Write, path::PathBuf, sync::mpsc, time::Duration};

    use hide_core::Vault;
    use tauri::{AppHandle, Manager};

    use super::DevicePairRequest;
    use crate::AppState;

    pub(super) fn dir() -> Option<PathBuf> {
        std::env::var_os("HIDE_SYNC_E2E_DIR")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
    }

    pub(super) fn note(line: &str) {
        if let Some(dir) = dir()
            && let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("events.log"))
        {
            let _ = writeln!(f, "{line}");
        }
    }

    pub(super) fn pair_requested(request: &DevicePairRequest, tx: &mpsc::Sender<bool>) {
        note(&format!(
            "pair-request name={} fingerprint={} desktop={}",
            request.name,
            request.fingerprint.join(" "),
            request.desktop_fingerprint.join(" ")
        ));
        if std::env::var("HIDE_SYNC_E2E_APPROVE").as_deref() == Ok("1") {
            let _ = tx.send(true);
        }
    }

    pub(super) fn start(app: &AppHandle) {
        let Some(dir) = dir() else {
            return;
        };
        let file = dir.join("password");
        for _ in 0..600 {
            if file.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let Ok(password) = std::fs::read_to_string(&file) else {
            return note("no password file");
        };
        let _ = std::fs::remove_file(&file);
        let state = app.state::<AppState>();
        match Vault::open(&state.path, password.trim()) {
            Ok(vault) => {
                let mut session = state.session();
                session.vault = Some(vault);
                session.last_activity = std::time::Instant::now();
            }
            Err(e) => return note(&format!("unlock failed: {e}")),
        }
        note("unlocked");
        match super::start_pairing(app) {
            Ok((code, uri)) => {
                let _ = std::fs::write(dir.join("pair-uri.txt"), uri.as_bytes());
                note(&format!(
                    "pairing address={} fingerprint={}",
                    code.address, code.fingerprint
                ));
            }
            Err(e) => note(&format!("pairing failed: {}", super::describe(e))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn approval_waits_for_the_user_or_gives_up() {
        let (tx, rx) = mpsc::channel();
        tx.send(true).unwrap();
        assert!(wait_for_answer(&rx, Duration::from_secs(5), &|| false));
        tx.send(false).unwrap();
        assert!(!wait_for_answer(&rx, Duration::from_secs(5), &|| false));

        // Nobody answers.
        let started = Instant::now();
        assert!(!wait_for_answer(&rx, Duration::from_millis(300), &|| false));
        assert!(started.elapsed() >= Duration::from_millis(300));

        // The phone hangs up while waiting.
        let checks = Cell::new(0);
        let gone = || {
            checks.set(checks.get() + 1);
            checks.get() > 1
        };
        assert!(!wait_for_answer(&rx, Duration::from_secs(30), &gone));

        // The dialog went away without answering.
        drop(tx);
        assert!(!wait_for_answer(&rx, Duration::from_secs(30), &|| false));
    }

    fn local(n: u8) -> Key {
        hide_core::crypto::key_from_material(b"test vault", &[n])
    }

    fn open(path: &Path, local: &Key) -> Option<(StaticKeypair, bool)> {
        open_key(&read_key_file(path)?, local)
    }

    #[test]
    fn the_key_file_is_sealed_under_the_vault_and_dpapi() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync-key.json");
        let keys = StaticKeypair::generate().unwrap();
        write_key(&path, &keys, &local(1)).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains(&hex(keys.private_bytes().as_slice())),
            "stored protected"
        );
        let (opened, legacy) = open(&path, &local(1)).unwrap();
        assert_eq!(opened.public(), keys.public());
        assert!(!legacy);
        // DPAPI alone (code running as the user, the vault locked) isn't enough.
        assert!(open(&path, &local(2)).is_none(), "another vault's key");

        // A file whose public key doesn't match its private key is refused.
        let mut file: KeyFile = serde_json::from_str(&text).unwrap();
        file.public_key = PublicKey::from_bytes([1; 32]);
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        assert!(open(&path, &local(1)).is_none());
        fs::write(&path, b"{}").unwrap();
        assert!(read_key_file(&path).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn a_090_key_file_opens_and_is_sealed_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync-key.json");
        let keys = StaticKeypair::generate().unwrap();
        // What 0.9.0 wrote: DPAPI only.
        let protected = pin::dpapi_with(
            keys.private_bytes().as_slice(),
            true,
            DPAPI_ENTROPY,
            w!("HideOS sync key"),
        )
        .unwrap();
        let old = KeyFile {
            version: LEGACY_KEY_FILE_VERSION,
            public_key: *keys.public(),
            private_key: hex(&protected),
        };
        fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        let (opened, legacy) = open(&path, &local(1)).unwrap();
        assert!(legacy);
        assert_eq!(
            opened.public(),
            keys.public(),
            "the same key: no re-pairing"
        );
        write_key(&path, &opened, &local(1)).unwrap();
        assert_eq!(read_key_file(&path).unwrap().version, KEY_FILE_VERSION);
        let (again, legacy) = open(&path, &local(1)).unwrap();
        assert!(!legacy);
        assert_eq!(again.public(), keys.public());
    }

    #[test]
    fn the_qr_code_holds_the_uri() {
        let uri = PairingUri {
            host: Ipv4Addr::new(192, 168, 1, 50),
            port: 48217,
            key: *StaticKeypair::generate().unwrap().public(),
            secret: PairingSecret::generate().unwrap(),
            name: "OMAR-PC".into(),
        }
        .to_uri();
        let svg = qr_svg(&uri).unwrap();
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("viewBox"));

        // Decode the same symbol with the scanner the app already uses.
        let code = qrcode::QrCode::with_error_correction_level(uri.as_bytes(), qrcode::EcLevel::M)
            .unwrap();
        let width = code.width();
        let colors = code.to_colors();
        let (scale, margin) = (4, 4);
        let size = (width + 2 * margin) * scale;
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(size, size, |x, y| {
            let (mx, my) = (x / scale, y / scale);
            if mx < margin || my < margin || mx >= width + margin || my >= width + margin {
                return 255;
            }
            match colors[(my - margin) * width + (mx - margin)] {
                qrcode::Color::Dark => 0,
                qrcode::Color::Light => 255,
            }
        });
        let grids = img.detect_grids();
        assert_eq!(grids.len(), 1);
        let (_, content) = grids[0].decode().unwrap();
        assert_eq!(content, uri.as_str());
        assert!(PairingUri::parse(&content).is_ok());
    }

    #[test]
    fn small_helpers() {
        assert_eq!(unhex(&hex(&[0, 1, 254, 255])).unwrap(), [0, 1, 254, 255]);
        assert!(unhex("é0").is_none());
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
        assert_eq!(host_label("OMAR's PC"), "omar-s-pc");
        assert_eq!(host_label("¿?"), "hideos-pc");
        assert!(!pc_name().is_empty());
    }
}
