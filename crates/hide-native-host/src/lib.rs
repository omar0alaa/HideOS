//! `hideos-native-host`: the browser extension's native messaging host.
//!
//! A thin relay with no state. The browser starts it and writes
//! length-prefixed JSON messages to its stdin; each one is handled on its own
//! thread with its own connection to the HideOS agent pipe (one
//! [`Request::Browser`]), so a `pair` waiting for the user doesn't hold up
//! other requests. Replies, tagged with the message's `id`, go to stdout as
//! they're ready, one whole frame at a time. It exits when the browser closes
//! stdin. It never logs, and never keeps a message after replying to it.
//! See `docs/browser-extension.md`.

use std::{
    io::{self, Read, Write},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use hide_agent::{
    BrowserOp, ErrorCode, Request, Response,
    client::{self, ClientError},
};
use hide_core::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The largest message accepted from the browser. Requests are tiny; this
/// leaves plenty of room.
pub const MAX_INCOMING: u32 = 1 << 20;
/// Browsers refuse host-to-browser messages over 1 MB.
pub const MAX_OUTGOING: usize = 1 << 20;
/// Requests handled at once; reading pauses while this many are open.
pub const MAX_IN_FLIGHT: usize = 16;
/// How long open requests may finish after the browser closes stdin. The
/// browsers stop the host a few seconds after that anyway.
pub const EOF_GRACE: Duration = Duration::from_secs(5);
/// How much of an oversized message is looked at for its `id`.
const ID_SNIFF_LEN: usize = 4096;

#[derive(Debug)]
pub enum FrameError {
    /// The stream ended inside a message.
    Truncated,
    /// The length prefix is over [`MAX_INCOMING`]. The body has been read and
    /// dropped, so the stream is still in step; `id` is the message's `id`
    /// if it could be picked out of the start, else null.
    TooLarge {
        len: u32,
        id: serde_json::Value,
    },
    Io(io::Error),
}

fn read_error(e: io::Error) -> FrameError {
    match e.kind() {
        io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        _ => FrameError::Io(e),
    }
}

/// The value after the first `"id":` in `prefix`, if it's a number.
fn sniff_id(prefix: &[u8]) -> serde_json::Value {
    let key = br#""id""#;
    let Some(at) = prefix.windows(key.len()).position(|w| w == key) else {
        return serde_json::Value::Null;
    };
    let rest = prefix[at + key.len()..].trim_ascii_start();
    let Some(rest) = rest.strip_prefix(b":") else {
        return serde_json::Value::Null;
    };
    let rest = rest.trim_ascii_start();
    let end = rest
        .iter()
        .position(|c| !matches!(c, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
        .unwrap_or(rest.len());
    match serde_json::from_slice::<serde_json::Value>(&rest[..end]) {
        Ok(v @ serde_json::Value::Number(_)) => v,
        _ => serde_json::Value::Null,
    }
}

/// Reads one native messaging frame: a 4-byte little-endian length, then that
/// many bytes. `Ok(None)` means the browser closed stdin between messages.
pub fn read_message(r: &mut impl Read) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
    let mut header = [0u8; 4];
    let mut filled = 0;
    while filled < header.len() {
        match r.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    let len = u32::from_le_bytes(header);
    if len > MAX_INCOMING {
        // Look at the start for the id, then drop the rest without keeping it.
        let mut prefix = Zeroizing::new(vec![0u8; ID_SNIFF_LEN]);
        r.read_exact(&mut prefix).map_err(read_error)?;
        let id = sniff_id(&prefix);
        let rest = u64::from(len) - ID_SNIFF_LEN as u64;
        let skipped = io::copy(&mut r.take(rest), &mut io::sink()).map_err(FrameError::Io)?;
        if skipped != rest {
            return Err(FrameError::Truncated);
        }
        return Err(FrameError::TooLarge { len, id });
    }
    let mut body = Zeroizing::new(vec![0u8; len as usize]);
    r.read_exact(&mut body).map_err(read_error)?;
    Ok(Some(body))
}

/// Writes one frame and flushes it.
pub fn write_message(w: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| io::Error::other("message too large"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(body)?;
    w.flush()
}

/// What the host tells the app about its caller. Chrome-family browsers pass
/// the calling origin first (`chrome-extension://<id>/`, then
/// `--parent-window=<hwnd>` on Windows); Firefox passes the manifest path, then
/// the add-on ID.
pub fn caller(args: &[String]) -> String {
    match args {
        [origin, ..] if origin.starts_with("chrome-extension://") => origin.clone(),
        [_manifest, addon, ..] if !addon.starts_with('-') => format!("firefox:{addon}"),
        _ => "unknown".to_owned(),
    }
}

#[derive(Deserialize)]
struct Incoming {
    #[serde(default)]
    id: serde_json::Value,
    #[serde(default)]
    token: Option<SecretString>,
    op: BrowserOp,
}

/// Enough of a malformed message to answer it with the right `id`.
#[derive(Deserialize)]
struct IdOnly {
    #[serde(default)]
    id: serde_json::Value,
    #[serde(default)]
    op: serde_json::Value,
}

/// Whether `s` looks like an op name, so it's safe to quote back.
fn is_op_name(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

#[derive(Serialize)]
struct ResultReply<'a, T: Serialize> {
    id: &'a serde_json::Value,
    result: T,
}

#[derive(Serialize)]
struct ErrorReply<'a> {
    id: &'a serde_json::Value,
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: ErrorCode,
    message: &'a str,
}

fn to_json(value: &impl Serialize) -> Zeroizing<Vec<u8>> {
    // Sized up front so a reply carrying a password is rarely reallocated,
    // which would leave an unzeroed copy behind.
    let mut out = Zeroizing::new(Vec::with_capacity(4096));
    if serde_json::to_writer(&mut *out, value).is_err() {
        out.clear();
        out.extend_from_slice(
            br#"{"id":null,"error":{"code":"internal","message":"Couldn't encode the reply."}}"#,
        );
    }
    out
}

pub fn error_reply(id: &serde_json::Value, code: ErrorCode, message: &str) -> Zeroizing<Vec<u8>> {
    to_json(&ErrorReply {
        id,
        error: ErrorBody { code, message },
    })
}

/// Answers one message from the browser. `send` delivers the request to the
/// app (the agent pipe in production).
pub fn handle(
    raw: &[u8],
    browser: &str,
    send: impl FnOnce(&Request) -> Result<Response, ClientError>,
) -> Zeroizing<Vec<u8>> {
    let incoming: Incoming = match serde_json::from_slice(raw) {
        Ok(m) => m,
        Err(_) => {
            // The parser's message can quote the input, so it isn't passed on.
            let (id, op) = serde_json::from_slice::<IdOnly>(raw)
                .map(|m| (m.id, m.op))
                .unwrap_or_default();
            let kind = op.get("type").and_then(|t| t.as_str()).unwrap_or_default();
            return match kind {
                // A newer extension's op: say so, rather than "not valid".
                kind if is_op_name(kind) && !BrowserOp::TYPES.contains(&kind) => error_reply(
                    &id,
                    ErrorCode::Invalid,
                    &format!("This version of HideOS doesn't know \"{kind}\". Update HideOS."),
                ),
                _ => error_reply(&id, ErrorCode::Invalid, "The request isn't valid."),
            };
        }
    };
    let id = incoming.id;
    let request = Request::Browser {
        browser: browser.to_owned(),
        token: incoming.token,
        op: incoming.op,
    };
    let reply = match send(&request) {
        Ok(Response::Browser { result }) => to_json(&ResultReply {
            id: &id,
            result: result.content(),
        }),
        Ok(Response::Error { code, message }) => {
            let code = match code {
                // An app too old or too new for this host.
                ErrorCode::Unsupported => ErrorCode::Internal,
                other => other,
            };
            error_reply(&id, code, &message)
        }
        Ok(_) => error_reply(
            &id,
            ErrorCode::Internal,
            "HideOS sent an unexpected reply. Update the app.",
        ),
        Err(ClientError::NotRunning) => {
            error_reply(&id, ErrorCode::AppNotRunning, "HideOS isn't running.")
        }
        Err(e @ ClientError::Untrusted) => {
            error_reply(&id, ErrorCode::Internal, &format!("Not sent: {e}."))
        }
        Err(ClientError::Protocol(_)) => error_reply(
            &id,
            ErrorCode::Internal,
            "HideOS sent a reply this host doesn't understand. Update the app.",
        ),
        Err(ClientError::Io(e)) => error_reply(
            &id,
            ErrorCode::Internal,
            &format!("Couldn't talk to HideOS: {e}"),
        ),
    };
    if reply.len() > MAX_OUTGOING {
        return error_reply(
            &id,
            ErrorCode::Internal,
            "The reply is too large for the browser.",
        );
    }
    reply
}

/// Counts open requests so reading can pause at [`MAX_IN_FLIGHT`] and the
/// end can wait for them.
#[derive(Default)]
struct InFlight {
    open: Mutex<usize>,
    changed: Condvar,
}

impl InFlight {
    fn lock(&self) -> std::sync::MutexGuard<'_, usize> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn start(&self) {
        let mut open = self.lock();
        while *open >= MAX_IN_FLIGHT {
            open = self.changed.wait(open).unwrap_or_else(|p| p.into_inner());
        }
        *open += 1;
    }

    fn finish(&self) {
        *self.lock() -= 1;
        self.changed.notify_all();
    }

    /// Waits until nothing is open or `grace` passes.
    fn drain(&self, grace: Duration) {
        let deadline = Instant::now() + grace;
        let mut open = self.lock();
        while *open > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            open = self
                .changed
                .wait_timeout(open, left)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }
}

/// Writes one frame while holding the output, so frames never interleave.
fn write_shared<W: Write>(output: &Mutex<W>, body: &[u8]) -> io::Result<()> {
    let mut out = output.lock().unwrap_or_else(|p| p.into_inner());
    write_message(&mut *out, body)
}

/// Relays messages until the browser closes stdin, each on its own thread.
/// Replies go out in the order they finish. After stdin closes, open
/// requests get up to `grace` to finish. Returns whether the stream ended
/// cleanly and every reply was written.
pub fn run<W, S>(input: &mut impl Read, output: W, browser: &str, send: S, grace: Duration) -> bool
where
    W: Write + Send + 'static,
    S: Fn(&Request) -> Result<Response, ClientError> + Send + Sync + 'static,
{
    let output = Arc::new(Mutex::new(output));
    let send = Arc::new(send);
    let browser: Arc<str> = browser.into();
    let in_flight = Arc::new(InFlight::default());
    let broken = Arc::new(AtomicBool::new(false));

    let clean = loop {
        match read_message(input) {
            Ok(None) => break true,
            Ok(Some(raw)) => {
                in_flight.start();
                let (output, send, browser, done, broken) = (
                    output.clone(),
                    send.clone(),
                    browser.clone(),
                    in_flight.clone(),
                    broken.clone(),
                );
                let spawned = std::thread::Builder::new().spawn(move || {
                    let reply = handle(&raw, &browser, |r| send(r));
                    drop(raw);
                    if write_shared(&output, &reply).is_err() {
                        broken.store(true, Ordering::SeqCst);
                    }
                    done.finish();
                });
                if spawned.is_err() {
                    in_flight.finish();
                    break false;
                }
            }
            Err(FrameError::TooLarge { id, .. }) => {
                let reply = error_reply(&id, ErrorCode::Invalid, "The message is too large.");
                if write_shared(&output, &reply).is_err() {
                    break false;
                }
            }
            Err(FrameError::Truncated | FrameError::Io(_)) => break false,
        }
    };
    in_flight.drain(grace);
    clean && !broken.load(Ordering::SeqCst)
}

/// Sends a request over the real agent pipe.
pub fn send_to_app(request: &Request) -> Result<Response, ClientError> {
    client::request(request)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use hide_agent::browser::{BrowserLogin, FillResult, ListResult};
    use hide_core::Uuid;
    use serde_json::{Value, json};

    use super::*;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    /// Hands out at most one byte per read, like a slow pipe.
    struct Trickle(Cursor<Vec<u8>>);

    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(1);
            self.0.read(&mut buf[..n])
        }
    }

    fn frames(mut out: &[u8]) -> Vec<Value> {
        let mut replies = Vec::new();
        while let Some(body) = read_message(&mut out).unwrap() {
            replies.push(serde_json::from_slice(&body).unwrap());
        }
        replies
    }

    #[test]
    fn reads_frames_split_across_reads() {
        let mut bytes = frame(br#"{"id":1}"#);
        bytes.extend(frame(br#"{"id":2}"#));
        let mut r = Trickle(Cursor::new(bytes));
        assert_eq!(&**read_message(&mut r).unwrap().unwrap(), br#"{"id":1}"#);
        assert_eq!(&**read_message(&mut r).unwrap().unwrap(), br#"{"id":2}"#);
        assert!(read_message(&mut r).unwrap().is_none());
    }

    #[test]
    fn empty_input_is_a_clean_end() {
        assert!(read_message(&mut &b""[..]).unwrap().is_none());
    }

    #[test]
    fn truncated_frames_are_errors() {
        // Half a header.
        assert!(matches!(
            read_message(&mut &[5u8, 0][..]),
            Err(FrameError::Truncated)
        ));
        // A header promising more than arrives.
        let mut bytes = 10u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(b"abc");
        assert!(matches!(
            read_message(&mut &bytes[..]),
            Err(FrameError::Truncated)
        ));
    }

    /// An output the test can read while the host's threads write to it.
    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Shared {
        fn replies(&self) -> Vec<Value> {
            frames(&self.0.lock().unwrap())
        }
    }

    fn by_id(replies: &[Value], id: i64) -> &Value {
        replies
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("no reply for {id} in {replies:?}"))
    }

    fn done() -> Result<Response, ClientError> {
        Ok(Response::Browser {
            result: hide_agent::BrowserResult::Done,
        })
    }

    const GRACE: Duration = Duration::from_secs(5);

    #[test]
    fn oversized_length_is_refused_without_allocating() {
        // The length alone, with nothing behind it: refused, not allocated.
        let bytes = u32::MAX.to_le_bytes();
        assert!(matches!(
            read_message(&mut &bytes[..]),
            Err(FrameError::Truncated)
        ));
        // A whole oversized message is skipped, keeping its id.
        let mut bytes = (MAX_INCOMING + 1).to_le_bytes().to_vec();
        let mut body = br#"{"id": 77, "op":{"type":"save","password":""#.to_vec();
        body.resize(MAX_INCOMING as usize + 1, b'x');
        bytes.extend(body);
        bytes.extend(frame(br#"{"id":1}"#));
        let mut r = &bytes[..];
        match read_message(&mut r) {
            Err(FrameError::TooLarge { len, id }) => {
                assert_eq!(len, MAX_INCOMING + 1);
                assert_eq!(id, json!(77));
            }
            other => panic!("{other:?}"),
        }
        // ...and the next message still lines up.
        assert_eq!(&**read_message(&mut r).unwrap().unwrap(), br#"{"id":1}"#);
    }

    #[test]
    fn id_sniffing() {
        assert_eq!(sniff_id(br#"{"id":12,"op":{}}"#), json!(12));
        assert_eq!(sniff_id(br#"{ "id" : -3.5 }"#), json!(-3.5));
        assert_eq!(sniff_id(br#"{"op":{},"id":9}"#), json!(9));
        assert_eq!(sniff_id(br#"{"id":"x"}"#), Value::Null);
        assert_eq!(sniff_id(br#"{"op":{}}"#), Value::Null);
        assert_eq!(sniff_id(b""), Value::Null);
    }

    #[test]
    fn oversized_message_gets_an_error_and_the_host_carries_on() {
        let mut input = (MAX_INCOMING + 1).to_le_bytes().to_vec();
        let mut body = br#"{"id":5,"op":{"type":"hello"},"x":""#.to_vec();
        body.resize(MAX_INCOMING as usize + 1, b' ');
        input.extend(body);
        input.extend(frame(br#"{"id":6,"op":{"type":"hello"}}"#));
        let out = Shared::default();
        assert!(run(&mut &input[..], out.clone(), "b", |_| done(), GRACE));
        let replies = out.replies();
        assert_eq!(replies.len(), 2);
        assert_eq!(by_id(&replies, 5)["error"]["code"], "invalid");
        assert_eq!(by_id(&replies, 6), &json!({"id": 6, "result": {}}));
    }

    #[test]
    fn bad_json_gets_invalid_with_the_id_when_readable() {
        let reply: Value =
            serde_json::from_slice(&handle(b"{nope", "b", |_| panic!("not sent"))).unwrap();
        assert_eq!(reply["id"], Value::Null);
        assert_eq!(reply["error"]["code"], "invalid");

        let reply: Value = serde_json::from_slice(&handle(
            br#"{"id":7,"op":{"type":"bogus","password":"hunter2"}}"#,
            "b",
            |_| panic!("not sent"),
        ))
        .unwrap();
        assert_eq!(reply["id"], 7);
        assert_eq!(reply["error"]["code"], "invalid");
        assert!(!reply.to_string().contains("hunter2"));
    }

    #[test]
    fn an_op_from_a_newer_extension_says_to_update() {
        let ask = |raw: &[u8]| -> Value {
            serde_json::from_slice(&handle(raw, "b", |_| panic!("not sent"))).unwrap()
        };
        let reply = ask(br#"{"id":8,"op":{"type":"passkey_future","x":1}}"#);
        assert_eq!(reply["id"], 8);
        assert_eq!(reply["error"]["code"], "invalid");
        assert_eq!(
            reply["error"]["message"],
            "This version of HideOS doesn't know \"passkey_future\". Update HideOS."
        );
        // A known op with bad fields, or a name that isn't one, stays plain.
        for raw in [
            &br#"{"id":9,"op":{"type":"passkey_get","origin":"o"}}"#[..],
            br#"{"id":9,"op":{"type":"card_fill","url":"https://a.com"}}"#,
            br#"{"id":9,"op":{"type":"<script>"}}"#,
            br#"{"id":9,"op":5}"#,
        ] {
            let reply = ask(raw);
            assert_eq!(reply["id"], 9);
            assert_eq!(reply["error"]["message"], "The request isn't valid.");
        }
    }

    #[test]
    fn relays_requests_and_echoes_the_id() {
        let id = Uuid::new_v4();
        let input =
            frame(br#"{"id":42,"token":"tok","op":{"type":"list","url":"https://github.com/"}}"#);
        let out = Shared::default();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let clean = run(
            &mut &input[..],
            out.clone(),
            "chrome-extension://x/",
            move |req| {
                log.lock().unwrap().push(req.clone());
                Ok(Response::Browser {
                    result: hide_agent::BrowserResult::List(ListResult {
                        logins: vec![BrowserLogin {
                            id,
                            title: "GitHub".into(),
                            username: "me".into(),
                            has_totp: false,
                            needs_approval: true,
                        }],
                    }),
                })
            },
            GRACE,
        );
        assert!(clean);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![Request::Browser {
                browser: "chrome-extension://x/".into(),
                token: Some("tok".into()),
                op: BrowserOp::List {
                    url: "https://github.com/".into()
                },
            }]
        );
        assert_eq!(
            out.replies(),
            vec![json!({"id": 42, "result": {"logins": [
                {"id": id, "title": "GitHub", "username": "me", "hasTotp": false,
                    "needsApproval": true}
            ]}})]
        );
    }

    #[test]
    fn passes_fill_results_and_errors_through() {
        let fill = handle(
            br#"{"id":1,"token":"t","op":{"type":"fill","url":"https://a.com","id":"6f1c1b8e-6d0a-4c9e-9d7e-3f5b2a1c0d9e"}}"#,
            "b",
            |_| {
                Ok(Response::Browser {
                    result: hide_agent::BrowserResult::Fill(FillResult {
                        username: "me".into(),
                        password: "pw".into(),
                        totp: None,
                        totp_copied: true,
                    }),
                })
            },
        );
        let fill: Value = serde_json::from_slice(&fill).unwrap();
        assert_eq!(
            fill,
            json!({"id": 1, "result": {"username": "me", "password": "pw", "totp": null,
                "totpCopied": true}})
        );

        let locked: Value = serde_json::from_slice(&handle(
            br#"{"id":2,"token":"t","op":{"type":"unpair"}}"#,
            "b",
            |_| Ok(Response::error(ErrorCode::Locked, "HideOS is locked.")),
        ))
        .unwrap();
        assert_eq!(
            locked,
            json!({"id": 2, "error": {"code": "locked", "message": "HideOS is locked."}})
        );
    }

    #[test]
    fn missing_app_is_app_not_running() {
        let reply: Value = serde_json::from_slice(&handle(
            br#"{"id":3,"token":null,"op":{"type":"hello"}}"#,
            "b",
            |_| Err(ClientError::NotRunning),
        ))
        .unwrap();
        assert_eq!(reply["id"], 3);
        assert_eq!(reply["error"]["code"], "app_not_running");
    }

    #[test]
    fn several_messages_in_one_session() {
        let mut input = frame(br#"{"id":1,"op":{"type":"hello"}}"#);
        input.extend(frame(b"garbage"));
        input.extend(frame(br#"{"id":3,"op":{"type":"open_app"}}"#));
        let out = Shared::default();
        let calls = Arc::new(Mutex::new(0));
        let counter = calls.clone();
        assert!(run(
            &mut Trickle(Cursor::new(input)),
            out.clone(),
            "b",
            move |_| {
                *counter.lock().unwrap() += 1;
                done()
            },
            GRACE,
        ));
        assert_eq!(*calls.lock().unwrap(), 2);
        let replies = out.replies();
        assert_eq!(replies.len(), 3);
        assert_eq!(by_id(&replies, 1), &json!({"id": 1, "result": {}}));
        assert_eq!(by_id(&replies, 3), &json!({"id": 3, "result": {}}));
        assert!(
            replies
                .iter()
                .any(|r| r["id"].is_null() && r["error"]["code"] == "invalid")
        );
    }

    #[test]
    fn a_waiting_pair_doesnt_block_other_requests() {
        // `pair` only returns once `list` has been answered, which can only
        // happen if they run side by side.
        let (listed_tx, listed_rx) = std::sync::mpsc::channel::<()>();
        let listed_rx = Mutex::new(listed_rx);
        let listed_tx = Mutex::new(listed_tx);
        let mut input =
            frame(br#"{"id":1,"op":{"type":"pair","browserName":"Chrome","code":"123456"}}"#);
        input.extend(frame(
            br#"{"id":2,"token":"t","op":{"type":"list","url":"https://a.com/"}}"#,
        ));
        let out = Shared::default();
        let clean = run(
            &mut &input[..],
            out.clone(),
            "b",
            move |req| match req {
                Request::Browser {
                    op: BrowserOp::Pair { .. },
                    ..
                } => {
                    let waited = listed_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5));
                    assert!(waited.is_ok(), "list never ran while pair waited");
                    Ok(Response::Browser {
                        result: hide_agent::BrowserResult::Pair(hide_agent::browser::PairResult {
                            token: "tok".into(),
                        }),
                    })
                }
                _ => {
                    let reply = Ok(Response::Browser {
                        result: hide_agent::BrowserResult::List(ListResult { logins: vec![] }),
                    });
                    listed_tx.lock().unwrap().send(()).unwrap();
                    reply
                }
            },
            GRACE,
        );
        assert!(clean);
        // Whole frames for both. Their order isn't fixed: `list` signals just
        // before it writes, so `pair` can win the race to stdout. The
        // extension matches replies by id, so only completeness matters.
        let mut replies = out.replies();
        replies.sort_by_key(|r| r["id"].as_u64());
        assert_eq!(
            replies,
            vec![
                json!({"id": 1, "result": {"token": "tok"}}),
                json!({"id": 2, "result": {"logins": []}}),
            ]
        );
    }

    #[test]
    fn many_concurrent_replies_never_interleave() {
        let mut input = Vec::new();
        for i in 0..64 {
            input.extend(frame(
                format!(r#"{{"id":{i},"op":{{"type":"hello"}}}}"#).as_bytes(),
            ));
        }
        let out = Shared::default();
        assert!(run(
            &mut &input[..],
            out.clone(),
            "b",
            |_| {
                std::thread::sleep(Duration::from_millis(2));
                done()
            },
            GRACE,
        ));
        let mut ids: Vec<i64> = out
            .replies()
            .iter()
            .map(|r| r["id"].as_i64().unwrap())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, (0..64).collect::<Vec<_>>());
    }

    #[test]
    fn stops_waiting_after_the_grace_period() {
        let input = frame(br#"{"id":1,"op":{"type":"pair","browserName":"x","code":"123456"}}"#);
        let out = Shared::default();
        let started = Instant::now();
        let clean = run(
            &mut &input[..],
            out.clone(),
            "b",
            |_| {
                std::thread::sleep(Duration::from_secs(30));
                done()
            },
            Duration::from_millis(200),
        );
        assert!(clean);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(out.replies().is_empty());
    }

    #[test]
    fn identifies_the_caller() {
        let s = |v: &[&str]| caller(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            s(&["chrome-extension://abc/", "--parent-window=123"]),
            "chrome-extension://abc/"
        );
        assert_eq!(
            s(&[
                "C:\\x\\com.hideos.native.json",
                "hideos@omar0alaa.github.io"
            ]),
            "firefox:hideos@omar0alaa.github.io"
        );
        assert_eq!(s(&[]), "unknown");
    }
}
