#![cfg(all(windows, feature = "server"))]

//! The SSH agent's pipe server, end to end over a test pipe of its own.

use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use hide_agent::{
    server::ClientInfo,
    ssh::{
        self, Identity, MAX_MESSAGE_LEN, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER,
        SSH_AGENT_RSA_SHA2_256, SSH_AGENT_SIGN_RESPONSE, SignRequest,
    },
    ssh_server::{self, SshAgent},
};
use hide_core::ssh::{PublicKey, SigningKey};

const KEYS: [(&str, &str); 3] = [
    (
        include_str!("../../hide-core/testdata/ssh/ed25519"),
        include_str!("../../hide-core/testdata/ssh/ed25519.pub"),
    ),
    (
        include_str!("../../hide-core/testdata/ssh/rsa"),
        include_str!("../../hide-core/testdata/ssh/rsa.pub"),
    ),
    (
        include_str!("../../hide-core/testdata/ssh/ecdsa"),
        include_str!("../../hide-core/testdata/ssh/ecdsa.pub"),
    ),
];

/// Never one of the two real names.
fn unique_pipe(tag: &str) -> String {
    format!(r"\\.\pipe\hideos-test-ssh-{tag}-{}", std::process::id())
}

fn blob(public: &str) -> Vec<u8> {
    PublicKey::parse(public).unwrap().blob
}

/// A vault with the three test keys, which can be locked, and a user who
/// approves or denies.
struct FakeAgent {
    locked: AtomicBool,
    approve: AtomicBool,
    asked: AtomicUsize,
    client: Mutex<Option<ClientInfo>>,
}

impl SshAgent for FakeAgent {
    fn identities(&self) -> Vec<Identity> {
        if self.locked.load(Ordering::SeqCst) {
            return Vec::new();
        }
        KEYS.iter()
            .map(|(_, public)| Identity {
                key: blob(public),
                comment: format!("{} test key", public.split(' ').next().unwrap()),
            })
            .collect()
    }

    fn sign(&self, client: &ClientInfo, request: &SignRequest) -> Option<Vec<u8>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        *self.client.lock().unwrap() = Some(client.clone());
        if !self.approve.load(Ordering::SeqCst) {
            return None;
        }
        let (private, _) = KEYS.iter().find(|(_, p)| blob(p) == request.key)?;
        let key = SigningKey::from_private(private).ok()?;
        key.sign(&request.data, request.rsa_hash()).ok()
    }
}

fn start(tag: &str) -> (String, Arc<FakeAgent>) {
    let name = unique_pipe(tag);
    let agent = Arc::new(FakeAgent {
        locked: AtomicBool::new(false),
        approve: AtomicBool::new(true),
        asked: AtomicUsize::new(0),
        client: Mutex::new(None),
    });
    let listener = ssh_server::bind(&name).unwrap();
    tokio::spawn(listener.serve(agent.clone()));
    (name, agent)
}

fn open(name: &str) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(name)
        .unwrap()
}

/// Sends one message and reads one answer.
fn ask(pipe: &mut File, msg: &[u8]) -> Vec<u8> {
    pipe.write_all(&ssh::frame(msg)).unwrap();
    read_message(pipe)
}

fn read_message(pipe: &mut File) -> Vec<u8> {
    let mut len = [0u8; 4];
    pipe.read_exact(&mut len).unwrap();
    let mut msg = vec![0u8; u32::from_be_bytes(len) as usize];
    pipe.read_exact(&mut msg).unwrap();
    msg
}

fn string(s: &[u8]) -> Vec<u8> {
    [&(s.len() as u32).to_be_bytes()[..], s].concat()
}

fn sign_msg(key: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    [
        &[13u8][..],
        &string(key),
        &string(data),
        &flags.to_be_bytes(),
    ]
    .concat()
}

/// The signature inside a sign response, checked with the public key.
fn verify(response: &[u8], public: &str, data: &[u8]) -> String {
    use signature::Verifier;
    use ssh_key::encoding::Decode;
    assert_eq!(response[0], SSH_AGENT_SIGN_RESPONSE);
    let len = u32::from_be_bytes(response[1..5].try_into().unwrap()) as usize;
    assert_eq!(response.len(), 5 + len);
    let signature = ssh_key::Signature::decode(&mut &response[5..]).unwrap();
    let public = ssh_key::PublicKey::from_openssh(public.trim()).unwrap();
    Verifier::verify(&public, data, &signature).unwrap();
    signature.algorithm().as_str().to_owned()
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_and_signs_over_one_connection() {
    let (name, agent) = start("sign");
    let seen = agent.clone();
    blocking(move || {
        let mut pipe = open(&name);
        let list = ask(&mut pipe, &[11]);
        assert_eq!(list[0], SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(&list[1..5], &3u32.to_be_bytes());
        for (_, public) in KEYS {
            let key = blob(public);
            assert!(list.windows(key.len()).any(|w| w == key));
        }
        assert_eq!(
            seen.asked.load(Ordering::SeqCst),
            0,
            "listing needs no approval"
        );

        let data = b"session id and userauth request";
        let ed = ask(&mut pipe, &sign_msg(&blob(KEYS[0].1), data, 0));
        assert_eq!(verify(&ed, KEYS[0].1, data), "ssh-ed25519");
        let rsa = ask(
            &mut pipe,
            &sign_msg(&blob(KEYS[1].1), data, SSH_AGENT_RSA_SHA2_256),
        );
        assert_eq!(verify(&rsa, KEYS[1].1, data), "rsa-sha2-256");
        let ec = ask(&mut pipe, &sign_msg(&blob(KEYS[2].1), data, 0));
        assert_eq!(verify(&ec, KEYS[2].1, data), "ecdsa-sha2-nistp256");

        // Plain ssh-rsa (SHA-1) is refused without asking.
        let sha1 = ask(&mut pipe, &sign_msg(&blob(KEYS[1].1), data, 0));
        assert_eq!(sha1, [SSH_AGENT_FAILURE]);
        assert_eq!(seen.asked.load(Ordering::SeqCst), 3);
        // Adding a key is refused.
        assert_eq!(ask(&mut pipe, &[17, 0, 0, 0, 0]), [SSH_AGENT_FAILURE]);
    })
    .await;
    // Windows, not the client, says who it is: this test.
    let client = agent.client.lock().unwrap().clone().unwrap();
    assert_eq!(client.pid, Some(std::process::id()));
    assert!(client.exe.is_some_and(|e| e.ends_with(".exe")));
}

#[tokio::test(flavor = "multi_thread")]
async fn denied_and_locked() {
    let (name, agent) = start("deny");
    agent.approve.store(false, Ordering::SeqCst);
    let state = agent.clone();
    blocking(move || {
        let mut pipe = open(&name);
        let msg = sign_msg(&blob(KEYS[0].1), b"data", 0);
        assert_eq!(ask(&mut pipe, &msg), [SSH_AGENT_FAILURE]);
        assert_eq!(state.asked.load(Ordering::SeqCst), 1);

        state.locked.store(true, Ordering::SeqCst);
        state.approve.store(true, Ordering::SeqCst);
        assert_eq!(
            ask(&mut pipe, &[11]),
            [12, 0, 0, 0, 0],
            "no keys while locked"
        );
        assert_eq!(ask(&mut pipe, &msg), [SSH_AGENT_FAILURE]);
        assert_eq!(
            state.asked.load(Ordering::SeqCst),
            1,
            "not asked while locked"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_messages_end_the_connection() {
    let (name, _agent) = start("big");
    blocking(move || {
        let mut pipe = open(&name);
        let len = (MAX_MESSAGE_LEN + 1) as u32;
        pipe.write_all(&len.to_be_bytes()).unwrap();
        assert_eq!(read_message(&mut pipe), [SSH_AGENT_FAILURE]);
        let mut rest = [0u8; 1];
        assert!(matches!(pipe.read(&mut rest), Ok(0) | Err(_)), "hung up");

        // The pipe still takes new connections.
        let mut again = open(&name);
        assert_eq!(ask(&mut again, &[11])[0], SSH_AGENT_IDENTITIES_ANSWER);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_taken_name_is_an_error() {
    let (name, _agent) = start("taken");
    assert!(ssh_server::bind(&name).is_err());
}

/// Windows' own `ssh-add -L` lists the keys, if it's installed. Git's
/// ssh-add (under `usr\bin`) can't reach a named pipe, so it isn't used.
#[tokio::test(flavor = "multi_thread")]
async fn windows_ssh_add_lists_the_keys() {
    let Some(ssh_add) = Command::new("where")
        .arg("ssh-add")
        .output()
        .ok()
        .and_then(|out| {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .find(|p| !p.is_empty() && !p.to_lowercase().contains(r"\usr\bin\"))
                .map(str::to_owned)
        })
    else {
        return;
    };
    let (name, _agent) = start("ssh-add");
    let out = blocking(move || {
        Command::new(ssh_add)
            .arg("-L")
            .env("SSH_AUTH_SOCK", &name)
            .output()
            .unwrap()
    })
    .await;
    let listed = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{listed} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (_, public) in KEYS {
        let key_part: Vec<&str> = public.split_whitespace().take(2).collect();
        assert!(
            listed.lines().any(|l| l.starts_with(&key_part.join(" "))),
            "{listed}"
        );
    }
    eprintln!("ssh-add -L listed the keys");
}
