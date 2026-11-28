//! Pairing and sync over real loopback TCP sockets, between in-memory vaults
//! (and one real vault file), including the attacks the design must stop.

use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use hide_core::{Entry, KdfParams, Profile, Replica, Uuid, Vault};
use hide_sync::{
    ClientOptions, MemoryStore, PairingRequest, PairingSecret, PairingUri, PublicKey, Server,
    ServerConfig, StaticKeypair, StoreError, SyncError, SyncHost, SyncReport, SyncStore,
    VaultStore,
};

// --- A PC in memory ------------------------------------------------------------

struct TestPc {
    store: MemoryStore,
    keys: StaticKeypair,
    devices: Mutex<Vec<(PublicKey, String)>>,
    secret: Mutex<Option<PairingSecret>>,
    approve: AtomicBool,
    asked: Mutex<Vec<PairingRequest>>,
    synced: Mutex<Vec<SyncReport>>,
    logs: Mutex<Vec<String>>,
    /// Edits the vault the first time it's saved, as if the user did during a sync.
    edit_during_sync: AtomicBool,
    /// The PC's key is sealed under its vault: unavailable while locked.
    key_locked: AtomicBool,
}

impl TestPc {
    fn new(replica: Replica) -> Arc<Self> {
        Arc::new(Self {
            store: MemoryStore::new(replica),
            keys: StaticKeypair::generate().unwrap(),
            devices: Mutex::new(Vec::new()),
            secret: Mutex::new(None),
            approve: AtomicBool::new(true),
            asked: Mutex::new(Vec::new()),
            synced: Mutex::new(Vec::new()),
            logs: Mutex::new(Vec::new()),
            edit_during_sync: AtomicBool::new(false),
            key_locked: AtomicBool::new(false),
        })
    }

    fn with_entries(n: usize) -> Arc<Self> {
        let mut r = Replica {
            vault_id: Some(Uuid::new_v4()),
            ..Default::default()
        };
        for i in 0..n {
            r.entries.push(Entry::api_key(
                format!("Key {i}"),
                "openai",
                format!("sk-{i}"),
                None,
            ));
        }
        Self::new(r)
    }

    /// Shows a pairing QR code: returns its URI.
    fn show_qr(&self, server: &Server) -> String {
        let secret = PairingSecret::generate().unwrap();
        *self.secret.lock().unwrap() = Some(secret.clone());
        let uri = PairingUri {
            host: "127.0.0.1".parse().unwrap(),
            port: server.local_addr().port(),
            key: *self.keys.public(),
            secret,
            name: "Test PC".into(),
        };
        uri.to_uri().to_string()
    }

    fn device_keys(&self) -> Vec<PublicKey> {
        self.devices.lock().unwrap().iter().map(|d| d.0).collect()
    }
}

impl SyncStore for TestPc {
    fn snapshot(&self) -> Result<Option<Replica>, StoreError> {
        self.store.snapshot()
    }

    fn update(
        &self,
        f: &mut dyn FnMut(&Replica) -> Replica,
    ) -> Result<Option<Replica>, StoreError> {
        if self.edit_during_sync.swap(false, Ordering::SeqCst) {
            let mut r = self.store.contents();
            r.entries.push(Entry::note("Added during sync", "mid"));
            self.store.set_contents(r);
        }
        self.store.update(f)
    }
}

impl SyncHost for TestPc {
    fn identity(&self) -> Option<StaticKeypair> {
        (!self.key_locked.load(Ordering::SeqCst)).then(|| self.keys.clone())
    }
    fn device_name(&self) -> String {
        "Test PC".into()
    }
    fn paired_devices(&self) -> Vec<PublicKey> {
        self.device_keys()
    }
    fn pairing_secret(&self) -> Option<PairingSecret> {
        self.secret.lock().unwrap().clone()
    }
    fn take_pairing_secret(&self, secret: &PairingSecret) -> bool {
        let mut slot = self.secret.lock().unwrap();
        if slot.as_ref() == Some(secret) {
            *slot = None;
            true
        } else {
            false
        }
    }
    fn approve_pairing(&self, request: &PairingRequest, peer_gone: &dyn Fn() -> bool) -> bool {
        assert!(!peer_gone(), "the phone is waiting for the answer");
        self.asked.lock().unwrap().push(request.clone());
        self.approve.load(Ordering::SeqCst)
    }
    fn add_device(&self, request: &PairingRequest) -> Result<(), StoreError> {
        self.devices
            .lock()
            .unwrap()
            .push((request.device_key, request.device_name.clone()));
        Ok(())
    }
    fn synced(&self, _device: &PublicKey, _address: SocketAddr, report: &SyncReport) {
        self.synced.lock().unwrap().push(report.clone());
    }
    fn log(&self, message: &str) {
        self.logs.lock().unwrap().push(message.to_owned());
    }
}

fn start(pc: &Arc<TestPc>) -> Server {
    start_with(pc, ServerConfig::default())
}

fn start_with(pc: &Arc<TestPc>, config: ServerConfig) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    Server::start(listener, pc.clone(), config).unwrap()
}

fn options() -> ClientOptions {
    ClientOptions {
        timeout: Duration::from_secs(10),
        approval_timeout: Duration::from_secs(10),
        attempts: 3,
    }
}

struct Phone {
    keys: StaticKeypair,
    store: MemoryStore,
}

impl Phone {
    fn new() -> Self {
        Self {
            keys: StaticKeypair::generate().unwrap(),
            store: MemoryStore::default(),
        }
    }

    fn pair(&self, uri: &str) -> Result<hide_sync::Paired, SyncError> {
        hide_sync::pair_with(uri, "Pixel 9", &self.keys, &self.store, &options())
    }

    fn sync(&self, pc: &TestPc, server: &Server) -> Result<SyncReport, SyncError> {
        self.sync_to(pc, server.local_addr())
    }

    fn sync_to(&self, pc: &TestPc, addr: SocketAddr) -> Result<SyncReport, SyncError> {
        hide_sync::sync_with(
            addr,
            pc.keys.public(),
            "Pixel 9",
            &self.keys,
            &self.store,
            &options(),
        )
    }
}

fn same(a: &Replica, b: &Replica) -> bool {
    a.content_hash() == b.content_hash()
}

// --- Pairing and sync ----------------------------------------------------------

#[test]
fn pair_then_sync_both_ways() {
    let pc = TestPc::with_entries(3);
    let mut p = Profile::new("dev");
    let first = pc.store.contents().entries[0].id;
    p.set_var("OPENAI_API_KEY", first, None);
    let mut r = pc.store.contents();
    r.profiles.push(p);
    pc.store.set_contents(r);
    let server = start(&pc);
    let phone = Phone::new();

    let paired = phone.pair(&pc.show_qr(&server)).unwrap();
    let report = paired.sync.unwrap();
    assert_eq!(report.peer_name, "Test PC");
    assert_eq!(report.merge.received, 4, "3 entries and a profile");
    assert!(report.changed);
    assert_eq!(paired.desktop.public_key, *pc.keys.public());
    assert_eq!(paired.desktop.name, "Test PC");
    assert_eq!(paired.desktop.vault_id, pc.store.contents().vault_id);
    assert!(same(&phone.store.contents(), &pc.store.contents()));
    assert_eq!(
        phone.store.contents().vault_id,
        pc.store.contents().vault_id
    );

    // The PC saw the phone's name and fingerprint, and remembered it.
    let asked = pc.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].device_name, "Pixel 9");
    assert_eq!(
        asked[0].device_fingerprint(),
        phone.keys.public().fingerprint()
    );
    assert_eq!(pc.device_keys(), vec![*phone.keys.public()]);
    assert!(pc.pairing_secret().is_none(), "used up");

    // Edits on both sides meet.
    let mut on_phone = phone.store.contents();
    on_phone.entries.push(Entry::note("From phone", "p"));
    phone.store.set_contents(on_phone);
    let mut on_pc = pc.store.contents();
    on_pc.entries.push(Entry::note("From PC", "c"));
    pc.store.set_contents(on_pc);
    let report = phone.sync(&pc, &server).unwrap();
    assert_eq!((report.merge.received, report.merge.sent), (1, 1));
    assert!(same(&phone.store.contents(), &pc.store.contents()));
    assert_eq!(pc.store.contents().entries.len(), 5);

    // Nothing to do the second time; nothing is rewritten.
    let saves = (pc.store.saves(), phone.store.saves());
    let report = phone.sync(&pc, &server).unwrap();
    assert!(!report.changed);
    assert_eq!((pc.store.saves(), phone.store.saves()), saves);
    assert_eq!(pc.synced.lock().unwrap().len(), 3);
}

#[test]
fn a_phone_with_a_real_vault_file_pairs_and_syncs() {
    let pc = TestPc::with_entries(2);
    let server = start(&pc);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("phone.hide");
    let vault =
        Vault::create(&path, "phone password", KdfParams::new(1024, 1, 1).unwrap()).unwrap();
    let store = VaultStore::new(vault);
    let keys = StaticKeypair::generate().unwrap();
    let paired =
        hide_sync::pair_with(&pc.show_qr(&server), "Phone", &keys, &store, &options()).unwrap();
    paired.sync.unwrap();
    drop(store);
    let reopened = Vault::open(&path, "phone password").unwrap();
    assert_eq!(reopened.vault_id(), pc.store.contents().vault_id);
    assert!(same(&reopened.replica(), &pc.store.contents()));
}

#[test]
fn deletions_travel() {
    let pc = TestPc::with_entries(3);
    let server = start(&pc);
    let phone = Phone::new();
    phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();

    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(
        dir.path().join("v.hide"),
        "pw-pw-pw-pw",
        KdfParams::new(1024, 1, 1).unwrap(),
    )
    .unwrap();
    v.apply_replica(phone.store.contents());
    let gone = v.entries()[1].id;
    v.remove(gone).unwrap();
    phone.store.set_contents(v.replica());

    let report = phone.sync(&pc, &server).unwrap();
    assert_eq!(report.merge.sent, 0);
    let pc_now = pc.store.contents();
    assert_eq!(pc_now.entries.len(), 2);
    assert!(pc_now.deleted_entries.iter().any(|t| t.id == gone));
    assert!(same(&pc_now, &phone.store.contents()));
    assert_eq!(pc.synced.lock().unwrap().last().unwrap().merge.deleted, 1);
}

#[test]
fn edits_made_on_the_pc_during_a_sync_are_kept() {
    let pc = TestPc::with_entries(1);
    let server = start(&pc);
    let phone = Phone::new();
    phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();
    let mut r = phone.store.contents();
    r.entries.push(Entry::note("Phone note", "x"));
    phone.store.set_contents(r);

    pc.edit_during_sync.store(true, Ordering::SeqCst);
    phone.sync(&pc, &server).unwrap();
    let titles: Vec<String> = pc
        .store
        .contents()
        .entries
        .iter()
        .map(|e| e.title.clone())
        .collect();
    assert!(titles.contains(&"Added during sync".to_owned()));
    assert!(titles.contains(&"Phone note".to_owned()));
    assert!(
        same(&pc.store.contents(), &phone.store.contents()),
        "the retry converged"
    );
}

#[test]
fn large_vaults_are_chunked() {
    let pc = TestPc::with_entries(0);
    let mut r = pc.store.contents();
    for i in 0..1500 {
        r.entries
            .push(Entry::note(format!("Note {i}"), "n".repeat(4000)));
    }
    pc.store.set_contents(r);
    let server = start(&pc);
    let phone = Phone::new();
    let report = phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();
    assert_eq!(report.merge.received, 1500);
    assert!(same(&phone.store.contents(), &pc.store.contents()));

    // And back: a big batch from the phone.
    let mut r = phone.store.contents();
    for i in 0..300 {
        r.entries
            .push(Entry::note(format!("Phone {i}"), "p".repeat(8000)));
    }
    phone.store.set_contents(r);
    let report = phone.sync(&pc, &server).unwrap();
    assert_eq!(report.merge.sent, 300);
    assert!(same(&phone.store.contents(), &pc.store.contents()));
}

// --- Refusals --------------------------------------------------------------------

#[test]
fn an_unpaired_device_is_rejected() {
    let pc = TestPc::with_entries(2);
    let server = start(&pc);
    let paired = Phone::new();
    paired.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();

    let stranger = Phone::new();
    let err = stranger.sync(&pc, &server).unwrap_err();
    assert!(matches!(err, SyncError::Rejected), "{err:?}");
    assert!(stranger.store.contents().entries.is_empty());
    assert_eq!(pc.synced.lock().unwrap().len(), 1);
}

#[test]
fn a_revoked_phone_is_rejected() {
    let pc = TestPc::with_entries(1);
    let server = start(&pc);
    let phone = Phone::new();
    phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();
    phone.sync(&pc, &server).unwrap();
    pc.devices.lock().unwrap().clear();
    assert!(matches!(phone.sync(&pc, &server), Err(SyncError::Rejected)));
}

#[test]
fn a_wrong_pairing_secret_fails_and_doesnt_use_up_the_real_one() {
    let pc = TestPc::with_entries(1);
    let server = start(&pc);
    let real = pc.show_qr(&server);
    let mut forged = PairingUri::parse(&real).unwrap();
    forged.secret = PairingSecret::generate().unwrap();
    let phone = Phone::new();
    let err = phone.pair(&forged.to_uri()).unwrap_err();
    assert!(matches!(err, SyncError::Rejected), "{err:?}");
    assert!(
        pc.asked.lock().unwrap().is_empty(),
        "the user is never asked"
    );
    assert!(pc.device_keys().is_empty());

    phone.pair(&real).unwrap().sync.unwrap();
    assert_eq!(pc.device_keys().len(), 1);
}

#[test]
fn a_pairing_code_works_once() {
    let pc = TestPc::with_entries(1);
    let server = start(&pc);
    let uri = pc.show_qr(&server);
    Phone::new().pair(&uri).unwrap().sync.unwrap();
    let err = Phone::new().pair(&uri).unwrap_err();
    assert!(matches!(err, SyncError::Rejected), "{err:?}");
    assert_eq!(pc.device_keys().len(), 1);
}

#[test]
fn no_pairing_without_a_code_on_screen() {
    let pc = TestPc::with_entries(1);
    let server = start(&pc);
    let uri = pc.show_qr(&server);
    *pc.secret.lock().unwrap() = None; // Expired or closed.
    assert!(matches!(Phone::new().pair(&uri), Err(SyncError::Rejected)));
}

#[test]
fn the_phone_refuses_a_pc_with_another_key() {
    let pc = TestPc::with_entries(1);
    let server = start(&pc);
    let mut uri = PairingUri::parse(&pc.show_qr(&server)).unwrap();
    uri.key = *StaticKeypair::generate().unwrap().public();
    let err = Phone::new().pair(&uri.to_uri()).unwrap_err();
    assert!(matches!(err, SyncError::WrongDesktopKey), "{err:?}");
    assert!(pc.asked.lock().unwrap().is_empty());
}

#[test]
fn a_declined_pairing_stores_nothing() {
    let pc = TestPc::with_entries(1);
    pc.approve.store(false, Ordering::SeqCst);
    let server = start(&pc);
    let phone = Phone::new();
    assert!(matches!(
        phone.pair(&pc.show_qr(&server)),
        Err(SyncError::PairingDenied)
    ));
    assert!(pc.device_keys().is_empty());
    assert!(phone.store.contents().entries.is_empty());
}

#[test]
fn different_vaults_dont_sync() {
    let pc = TestPc::with_entries(1);
    let server = start(&pc);
    let phone = Phone::new();
    phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();
    let mut other = phone.store.contents();
    other.vault_id = Some(Uuid::new_v4());
    phone.store.set_contents(other.clone());
    let err = phone.sync(&pc, &server).unwrap_err();
    assert!(matches!(err, SyncError::DifferentVault), "{err:?}");
    assert_eq!(phone.store.contents(), other);
}

#[test]
fn a_locked_pc_says_so_and_sends_nothing() {
    let pc = TestPc::with_entries(2);
    let server = start(&pc);
    let phone = Phone::new();

    // Locked between showing the code and approval: paired, but no data yet.
    pc.store.set_locked(true);
    let paired = phone.pair(&pc.show_qr(&server)).unwrap();
    assert!(matches!(paired.sync, Err(SyncError::Locked)));
    assert_eq!(paired.desktop.vault_id, None);
    assert_eq!(pc.device_keys().len(), 1);
    assert!(phone.store.contents().entries.is_empty());

    let err = phone.sync(&pc, &server).unwrap_err();
    assert!(matches!(err, SyncError::Locked), "{err:?}");
    assert!(err.is_transient());

    pc.store.set_locked(false);
    phone.sync(&pc, &server).unwrap();
    assert_eq!(phone.store.contents().entries.len(), 2);
}

#[test]
fn a_pc_without_its_key_says_its_locked_and_closes() {
    let pc = TestPc::with_entries(2);
    let server = start_with(
        &pc,
        ServerConfig {
            max_failures: 2,
            ..ServerConfig::default()
        },
    );
    let phone = Phone::new();
    let uri = pc.show_qr(&server);
    pc.key_locked.store(true, Ordering::SeqCst);

    // Not "removed": locked, which is worth retrying.
    let err = phone.pair(&uri).unwrap_err();
    assert!(matches!(err, SyncError::Locked), "{err:?}");
    assert!(pc.asked.lock().unwrap().is_empty());
    pc.key_locked.store(false, Ordering::SeqCst);
    phone.pair(&uri).unwrap().sync.unwrap();

    pc.key_locked.store(true, Ordering::SeqCst);
    let saves = pc.store.saves();
    for _ in 0..4 {
        let err = phone.sync(&pc, &server).unwrap_err();
        assert!(matches!(err, SyncError::Locked), "{err:?}");
        assert!(err.is_transient());
    }
    assert_eq!(pc.store.saves(), saves);
    assert_eq!(pc.synced.lock().unwrap().len(), 1);

    // An unknown device gets the same answer: a locked PC can't tell.
    assert!(matches!(
        Phone::new().sync(&pc, &server),
        Err(SyncError::Locked)
    ));

    // Those weren't failures: once unlocked, it syncs straight away.
    pc.key_locked.store(false, Ordering::SeqCst);
    phone.sync(&pc, &server).unwrap();
}

#[test]
fn a_slow_handshake_is_cut_off() {
    let pc = TestPc::with_entries(1);
    let server = start_with(
        &pc,
        ServerConfig {
            handshake_timeout: Duration::from_millis(600),
            ..ServerConfig::default()
        },
    );
    let mut slow = TcpStream::connect(server.local_addr()).unwrap();
    slow.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    slow.write_all(b"hideos\x01S").unwrap();
    // A byte every 150 ms: no single read waits long, but the whole does.
    let mut writer = slow.try_clone().unwrap();
    let trickle = thread::spawn(move || {
        let started = std::time::Instant::now();
        for _ in 0..40 {
            if writer.write_all(&[0]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(150));
        }
        started.elapsed()
    });
    let started = std::time::Instant::now();
    let mut sink = Vec::new();
    let _ = slow.read_to_end(&mut sink);
    let closed_after = started.elapsed();
    assert!(sink.is_empty());
    assert!(
        closed_after < Duration::from_secs(3),
        "closed after {closed_after:?}"
    );
    let _ = slow.shutdown(Shutdown::Both);
    trickle.join().unwrap();
}

#[test]
fn connections_from_one_address_are_capped() {
    let pc = TestPc::with_entries(1);
    let server = start_with(
        &pc,
        ServerConfig {
            max_connections_per_ip: 1,
            ..ServerConfig::default()
        },
    );
    let phone = Phone::new();
    phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();

    // An idle connection holds this address's only slot...
    let idle = TcpStream::connect(server.local_addr()).unwrap();
    thread::sleep(Duration::from_millis(200));
    let err = phone.sync(&pc, &server).unwrap_err();
    assert!(
        matches!(err, SyncError::Rejected | SyncError::Io(_)),
        "{err:?}"
    );
    // ...until it goes.
    drop(idle);
    thread::sleep(Duration::from_millis(300));
    phone.sync(&pc, &server).unwrap();
}

#[test]
fn replayed_handshakes_count_as_failures() {
    let pc = TestPc::with_entries(2);
    let server = start_with(
        &pc,
        ServerConfig {
            max_failures: 2,
            ..ServerConfig::default()
        },
    );
    let phone = Phone::new();
    phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();
    let (addr, done) = proxy(server.local_addr(), |_, f| vec![f]);
    phone.sync_to(&pc, addr).unwrap();
    let recorded = done.join().unwrap();

    // The first handshake message still decrypts, so the PC answers it; the
    // next message doesn't. Each replay is a failure for this address.
    for _ in 0..2 {
        let mut replay = TcpStream::connect(server.local_addr()).unwrap();
        replay
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = replay.write_all(&recorded);
        let mut sink = Vec::new();
        let _ = replay.read_to_end(&mut sink);
        assert!(!sink.is_empty(), "the handshake went through");
    }
    thread::sleep(Duration::from_millis(200));
    assert_eq!(pc.synced.lock().unwrap().len(), 2);
    let err = phone.sync(&pc, &server).unwrap_err();
    assert!(
        matches!(err, SyncError::Rejected | SyncError::Io(_)),
        "locked out: {err:?}"
    );
}

#[test]
fn failed_handshakes_are_rate_limited() {
    let pc = TestPc::with_entries(1);
    let server = start_with(
        &pc,
        ServerConfig {
            max_failures: 3,
            ..ServerConfig::default()
        },
    );
    let phone = Phone::new();
    phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();

    // Garbage and unknown keys from this address...
    let mut junk = TcpStream::connect(server.local_addr()).unwrap();
    junk.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let mut buf = Vec::new();
    let _ = junk.read_to_end(&mut buf);
    assert!(buf.is_empty(), "nothing is ever sent in the clear");
    for _ in 0..2 {
        assert!(matches!(
            Phone::new().sync(&pc, &server),
            Err(SyncError::Rejected)
        ));
    }
    // ...lock it out, even for a paired phone, for a minute.
    let err = phone.sync(&pc, &server).unwrap_err();
    assert!(
        matches!(err, SyncError::Rejected | SyncError::Io(_)),
        "{err:?}"
    );
    assert!(
        pc.logs
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("handshake"))
    );
}

// --- Tampering and replay ----------------------------------------------------------

/// Sits between the phone and the PC. Client→PC frames go through `edit`
/// (frame number, frame) → frames to send; PC→client bytes pass unchanged.
/// Returns the proxy's address and, at the end, every byte the phone sent.
fn proxy(
    target: SocketAddr,
    edit: impl Fn(usize, Vec<u8>) -> Vec<Vec<u8>> + Send + 'static,
) -> (SocketAddr, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut phone, _) = listener.accept().unwrap();
        let mut pc = TcpStream::connect(target).unwrap();
        let (mut pc_read, mut phone_write) = (pc.try_clone().unwrap(), phone.try_clone().unwrap());
        let back = thread::spawn(move || {
            let _ = std::io::copy(&mut pc_read, &mut phone_write);
            let _ = phone_write.shutdown(Shutdown::Both);
        });
        let mut recorded = Vec::new();
        let mut preamble = [0u8; 8];
        if phone.read_exact(&mut preamble).is_ok() {
            recorded.extend_from_slice(&preamble);
            let _ = pc.write_all(&preamble);
            let mut n = 0;
            loop {
                let mut len = [0u8; 2];
                if phone.read_exact(&mut len).is_err() {
                    break;
                }
                let mut frame = vec![0u8; usize::from(u16::from_be_bytes(len))];
                if phone.read_exact(&mut frame).is_err() {
                    break;
                }
                recorded.extend_from_slice(&len);
                recorded.extend_from_slice(&frame);
                for out in edit(n, frame) {
                    let mut bytes = (out.len() as u16).to_be_bytes().to_vec();
                    bytes.extend_from_slice(&out);
                    if pc.write_all(&bytes).is_err() {
                        break;
                    }
                }
                n += 1;
            }
        }
        let _ = pc.shutdown(Shutdown::Both);
        let _ = back.join();
        recorded
    });
    (addr, handle)
}

fn paired_pair() -> (Arc<TestPc>, Server, Phone) {
    let pc = TestPc::with_entries(2);
    let server = start(&pc);
    let phone = Phone::new();
    phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();
    let mut r = phone.store.contents();
    r.entries.push(Entry::note("Phone change", "x"));
    phone.store.set_contents(r);
    (pc, server, phone)
}

#[test]
fn a_tampered_message_fails_the_sync() {
    let (pc, server, phone) = paired_pair();
    let before = pc.store.contents();
    // Frame 0 is the handshake; frames 1.. are encrypted messages.
    for target in [0usize, 1, 2, 3] {
        let (addr, done) = proxy(server.local_addr(), move |n, mut frame| {
            if n == target {
                let i = frame.len() / 2;
                frame[i] ^= 0x40;
            }
            vec![frame]
        });
        assert!(
            phone.sync_to(&pc, addr).is_err(),
            "tampering frame {target} went unnoticed"
        );
        done.join().unwrap();
        assert_eq!(pc.store.contents(), before, "frame {target}");
    }
    // Untouched, the same sync works.
    let (addr, done) = proxy(server.local_addr(), |_, f| vec![f]);
    phone.sync_to(&pc, addr).unwrap();
    done.join().unwrap();
    assert_ne!(pc.store.contents(), before);
}

#[test]
fn replayed_messages_fail() {
    let (pc, server, phone) = paired_pair();
    let before = pc.store.contents();
    // The same frame twice, and two frames swapped.
    let (addr, done) = proxy(server.local_addr(), |n, frame| {
        if n == 1 {
            vec![frame.clone(), frame]
        } else {
            vec![frame]
        }
    });
    assert!(phone.sync_to(&pc, addr).is_err());
    done.join().unwrap();
    assert_eq!(pc.store.contents(), before);

    let held: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
    let (addr, done) = proxy(server.local_addr(), move |n, frame| match n {
        1 => {
            *held.lock().unwrap() = Some(frame);
            vec![]
        }
        2 => vec![frame, held.lock().unwrap().take().unwrap()],
        _ => vec![frame],
    });
    assert!(phone.sync_to(&pc, addr).is_err());
    done.join().unwrap();
    assert_eq!(pc.store.contents(), before);
}

#[test]
fn a_recorded_session_cant_be_replayed() {
    let (pc, server, phone) = paired_pair();
    let (addr, done) = proxy(server.local_addr(), |_, f| vec![f]);
    phone.sync_to(&pc, addr).unwrap();
    let recorded = done.join().unwrap();
    let synced = pc.synced.lock().unwrap().len();
    let saves = pc.store.saves();

    // Delete the phone's entry on the PC, then replay the old session: it
    // would bring it back if the PC accepted it.
    let mut r = pc.store.contents();
    r.entries.retain(|e| e.title != "Phone change");
    pc.store.set_contents(r.clone());
    let mut replay = TcpStream::connect(server.local_addr()).unwrap();
    replay
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = replay.write_all(&recorded);
    let mut sink = Vec::new();
    let _ = replay.read_to_end(&mut sink);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(pc.store.contents(), r);
    assert_eq!(pc.store.saves(), saves);
    assert_eq!(pc.synced.lock().unwrap().len(), synced);
}

#[test]
fn server_stops_accepting_when_stopped() {
    let pc = TestPc::with_entries(1);
    let server = start(&pc);
    let addr = server.local_addr();
    let phone = Phone::new();
    phone.pair(&pc.show_qr(&server)).unwrap().sync.unwrap();
    server.stop();
    let err = phone.sync_to(&pc, addr).unwrap_err();
    assert!(
        matches!(err, SyncError::Io(_) | SyncError::Rejected),
        "{err:?}"
    );
}
