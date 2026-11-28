//! A device on this version meeting one on protocol version 1 (HideOS 0.9),
//! which can't read the newer entry kinds or attachments. Both must stop at
//! the hello, before any record travels, and say to update HideOS. The old
//! side is played by hand, sending and reading exactly what 0.9 does.

use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use hide_core::{Entry, Replica, Uuid};
use serde_json::{Value, json};

use crate::{
    MemoryStore, PROTOCOL_VERSION, PairingRequest, PairingSecret, PublicKey, Server, ServerConfig,
    StaticKeypair, StoreError, SyncError, SyncHost, SyncStore, channel,
};

fn vault() -> Replica {
    let mut card = Entry::card("Visa", "Ada", "4242 4242 4242 4242", "08/30", "123").unwrap();
    card.add_attachment("receipt.pdf", b"%PDF").unwrap();
    Replica {
        vault_id: Some(Uuid::new_v4()),
        entries: vec![card],
        ..Default::default()
    }
}

#[test]
fn a_new_phone_and_an_old_pc() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let pc = StaticKeypair::generate().unwrap();
    let phone = StaticKeypair::generate().unwrap();
    let (pc_keys, phone_key) = (pc.clone(), *phone.public());
    let old_pc = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut preamble = [0u8; 8];
        stream.read_exact(&mut preamble).unwrap();
        let mut ch = channel::sync_responder(stream, &pc_keys, &[phone_key]).unwrap();
        let hello: Value = ch.recv().unwrap();
        assert_eq!(hello["type"], "hello");
        assert_eq!(hello["protocol"], PROTOCOL_VERSION);
        // 0.9's answer to any other version.
        ch.send(&json!({
            "type": "error",
            "code": "unsupported_protocol",
            "message": "unsupported protocol version",
        }))
        .unwrap();
    });
    let store = MemoryStore::new(vault());
    let err = crate::sync(addr, pc.public(), "Pixel 9", &phone, &store).unwrap_err();
    old_pc.join().unwrap();
    assert!(
        matches!(err, SyncError::UnsupportedProtocol { theirs: Some(1) }),
        "{err:?}"
    );
    assert!(
        err.to_string()
            .contains("Update HideOS on the other device"),
        "{err}"
    );
    assert!(!err.is_transient(), "no point retrying");
    assert_eq!(store.saves(), 0);
}

struct NewPc {
    store: MemoryStore,
    keys: StaticKeypair,
    phone: PublicKey,
    logs: Mutex<Vec<String>>,
}

impl SyncStore for NewPc {
    fn snapshot(&self) -> Result<Option<Replica>, StoreError> {
        self.store.snapshot()
    }
    fn update(
        &self,
        f: &mut dyn FnMut(&Replica) -> Replica,
    ) -> Result<Option<Replica>, StoreError> {
        self.store.update(f)
    }
}

impl SyncHost for NewPc {
    fn identity(&self) -> Option<StaticKeypair> {
        Some(self.keys.clone())
    }
    fn device_name(&self) -> String {
        "New PC".into()
    }
    fn paired_devices(&self) -> Vec<PublicKey> {
        vec![self.phone]
    }
    fn pairing_secret(&self) -> Option<PairingSecret> {
        None
    }
    fn take_pairing_secret(&self, _: &PairingSecret) -> bool {
        false
    }
    fn approve_pairing(&self, _: &PairingRequest, _: &dyn Fn() -> bool) -> bool {
        false
    }
    fn add_device(&self, _: &PairingRequest) -> Result<(), StoreError> {
        Ok(())
    }
    fn log(&self, message: &str) {
        self.logs.lock().unwrap().push(message.to_owned());
    }
}

#[test]
fn an_old_phone_and_a_new_pc() {
    let phone = StaticKeypair::generate().unwrap();
    let pc = Arc::new(NewPc {
        store: MemoryStore::new(vault()),
        keys: StaticKeypair::generate().unwrap(),
        phone: *phone.public(),
        logs: Mutex::new(Vec::new()),
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::start(listener, pc.clone(), ServerConfig::default()).unwrap();

    let stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut ch = channel::sync_initiator(stream, &phone, pc.keys.public()).unwrap();
    // 0.9's hello.
    ch.send(&json!({
        "type": "hello",
        "protocol": 1,
        "device_name": "Old phone",
        "vault_id": pc.store.contents().vault_id,
    }))
    .unwrap();
    // The first answer is the refusal, not the PC's records. 0.9 reads only
    // `code`, which it shows as "update the app".
    let answer: Value = ch.recv().unwrap();
    assert_eq!(answer["type"], "error");
    assert_eq!(answer["code"], "unsupported_protocol");
    assert_eq!(answer["protocol"], PROTOCOL_VERSION);

    // The PC notes why, in words.
    let deadline = Instant::now() + Duration::from_secs(5);
    let logged = loop {
        let logs = pc.logs.lock().unwrap().clone();
        if let Some(line) = logs.into_iter().find(|l| l.contains("failed")) {
            break line;
        }
        assert!(Instant::now() < deadline, "nothing logged");
        thread::sleep(Duration::from_millis(20));
    };
    assert!(logged.contains("older version of HideOS"), "{logged}");
    assert_eq!(pc.store.saves(), 0);
}

#[test]
fn messages_name_the_device_to_update() {
    let text = |theirs| SyncError::UnsupportedProtocol { theirs }.to_string();
    assert!(text(Some(1)).contains("on the other device"));
    assert!(text(Some(PROTOCOL_VERSION + 1)).contains("on this device"));
    assert!(text(None).contains("both devices"));
}
