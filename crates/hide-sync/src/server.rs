//! The PC side: accepts phones, pairs new ones (with the user's approval)
//! and syncs paired ones. Blocking, one thread per connection.

use std::{
    collections::{HashMap, VecDeque},
    io::{self, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use chrono::Utc;

use crate::{
    PROTOCOL_VERSION, PublicKey, StaticKeypair, SyncError, SyncReport,
    channel::{self, Channel, Mode},
    pairing::{PairingSecret, clean_name},
    protocol::{ErrorCode, Manifest, Message},
    session,
    store::{StoreError, SyncStore},
};

/// A phone that knew the pairing secret, waiting for the user's yes or no.
#[derive(Clone, Debug)]
pub struct PairingRequest {
    /// Cleaned up for display.
    pub device_name: String,
    pub device_key: PublicKey,
    pub address: SocketAddr,
}

impl PairingRequest {
    /// What the phone shows; the PC shows it too so the user can compare.
    pub fn device_fingerprint(&self) -> [&'static str; 4] {
        self.device_key.fingerprint()
    }
}

/// What the server needs from the app.
pub trait SyncHost: SyncStore + Send + Sync + 'static {
    /// The PC's static key pair, or `None` while it's unavailable (the app
    /// keeps it sealed under the vault, so a locked PC has none). Without it
    /// connections get the "locked" answer and are closed.
    fn identity(&self) -> Option<StaticKeypair>;
    /// Sent to phones, e.g. the computer name.
    fn device_name(&self) -> String;
    /// Static keys of the paired phones. Only ones the app has verified.
    fn paired_devices(&self) -> Vec<PublicKey>;
    /// The secret of the pairing QR code on screen, if one is and it's still valid.
    fn pairing_secret(&self) -> Option<PairingSecret>;
    /// Marks `secret` used, so it works once. Returns false if it was used,
    /// withdrawn or expired meanwhile.
    fn take_pairing_secret(&self, secret: &PairingSecret) -> bool;
    /// Asks the user whether to pair; blocks until they answer. `peer_gone`
    /// turns true if the phone hangs up meanwhile.
    fn approve_pairing(&self, request: &PairingRequest, peer_gone: &dyn Fn() -> bool) -> bool;
    /// Remembers an approved phone.
    fn add_device(&self, request: &PairingRequest) -> Result<(), StoreError>;
    /// After a sync this side saved.
    fn synced(&self, _device: &PublicKey, _address: SocketAddr, _report: &SyncReport) {}
    /// Diagnostics. Never given secrets.
    fn log(&self, _message: &str) {}
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Failed connections allowed per source address within
    /// `failure_window`; after that, its connections are closed unread. A
    /// failed handshake counts, and so does a connection that fails after it
    /// (e.g. a replayed first handshake message, which the PC can't tell
    /// from a fresh one until the next message doesn't decrypt).
    pub max_failures: usize,
    pub failure_window: Duration,
    /// Per read or write.
    pub io_timeout: Duration,
    /// For everything from accepting a connection to the phone's first
    /// encrypted message, however slowly it trickles in.
    pub handshake_timeout: Duration,
    pub max_connections: usize,
    /// Connections served at once from one address.
    pub max_connections_per_ip: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_failures: 10,
            failure_window: Duration::from_secs(60),
            io_timeout: Duration::from_secs(20),
            handshake_timeout: Duration::from_secs(10),
            max_connections: 8,
            max_connections_per_ip: 3,
        }
    }
}

/// Connections being served, in all and per source address.
#[derive(Debug)]
struct Slots {
    max: usize,
    max_per_ip: usize,
    taken: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

/// A connection's place in [`Slots`], given back when dropped.
struct Slot {
    slots: Arc<Slots>,
    ip: IpAddr,
}

impl Slots {
    fn new(max: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            max_per_ip,
            taken: Mutex::new((0, HashMap::new())),
        })
    }

    fn table(&self) -> MutexGuard<'_, (usize, HashMap<IpAddr, usize>)> {
        self.taken.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn take(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let mut table = self.table();
        let (total, per_ip) = &mut *table;
        let mine = per_ip.get(&ip).copied().unwrap_or(0);
        if *total >= self.max || mine >= self.max_per_ip {
            return None;
        }
        per_ip.insert(ip, mine + 1);
        *total += 1;
        Some(Slot {
            slots: self.clone(),
            ip,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut table = self.slots.table();
        let (total, per_ip) = &mut *table;
        *total = total.saturating_sub(1);
        if let Some(n) = per_ip.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                per_ip.remove(&self.ip);
            }
        }
    }
}

/// A connection whose reads and writes also give up at a deadline while one
/// is set, so a peer can't stretch the handshake out by sending a byte every
/// few seconds.
struct TimedStream {
    stream: TcpStream,
    io_timeout: Duration,
    deadline: Option<Instant>,
}

impl TimedStream {
    fn new(stream: TcpStream, io_timeout: Duration, deadline: Instant) -> io::Result<Self> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(io_timeout))?;
        stream.set_write_timeout(Some(io_timeout))?;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            io_timeout,
            deadline: Some(deadline),
        })
    }

    /// The handshake is over: back to plain per-read timeouts.
    fn end_deadline(&mut self) {
        if self.deadline.take().is_some() {
            let _ = self.stream.set_read_timeout(Some(self.io_timeout));
            let _ = self.stream.set_write_timeout(Some(self.io_timeout));
        }
    }

    /// Before each read or write while a deadline is set: the time left.
    fn time_left(&self) -> io::Result<Option<Duration>> {
        let Some(deadline) = self.deadline else {
            return Ok(None);
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the handshake took too long",
            ));
        }
        Ok(Some(left.min(self.io_timeout)))
    }
}

impl Read for TimedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.time_left()? {
            self.stream.set_read_timeout(Some(left))?;
        }
        self.stream.read(buf)
    }
}

impl Write for TimedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(left) = self.time_left()? {
            self.stream.set_write_timeout(Some(left))?;
        }
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Failed handshakes per source address in a sliding window.
#[derive(Debug)]
pub struct RateLimiter {
    max: usize,
    window: Duration,
    failures: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(max: usize, window: Duration) -> Self {
        Self {
            max,
            window,
            failures: Mutex::new(HashMap::new()),
        }
    }

    fn table(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, VecDeque<Instant>>> {
        self.failures.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn forget_old(&self, table: &mut HashMap<IpAddr, VecDeque<Instant>>, now: Instant) {
        table.retain(|_, times| {
            while times
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= self.window)
            {
                times.pop_front();
            }
            !times.is_empty()
        });
    }

    pub fn is_blocked(&self, ip: IpAddr, now: Instant) -> bool {
        let mut table = self.table();
        self.forget_old(&mut table, now);
        table.get(&ip).is_some_and(|t| t.len() >= self.max)
    }

    pub fn record_failure(&self, ip: IpAddr, now: Instant) {
        let mut table = self.table();
        self.forget_old(&mut table, now);
        let times = table.entry(ip).or_default();
        times.push_back(now);
        // Only the last `max` matter.
        while times.len() > self.max {
            times.pop_front();
        }
    }
}

/// A running listener. Stopping (or dropping) it stops accepting; syncs in
/// progress finish on their own threads.
pub struct Server {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub fn start<H: SyncHost>(
        listener: TcpListener,
        host: Arc<H>,
        config: ServerConfig,
    ) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = thread::Builder::new()
            .name("hide-sync-server".into())
            .spawn(move || serve(listener, host, config, &flag))?;
        Ok(Self {
            local_addr,
            stop,
            thread: Some(thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// The accept loop; returns when `stop` is set. The listener must be
/// non-blocking (as [`Server::start`] makes it), so `stop` is noticed.
pub fn serve<H: SyncHost>(
    listener: TcpListener,
    host: Arc<H>,
    config: ServerConfig,
    stop: &AtomicBool,
) {
    let limiter = Arc::new(RateLimiter::new(config.max_failures, config.failure_window));
    let slots = Slots::new(config.max_connections, config.max_connections_per_ip);
    while !stop.load(Ordering::SeqCst) {
        let (stream, addr) = match listener.accept() {
            Ok(conn) => conn,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => {
                host.log(&format!("accept failed: {e}"));
                thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        if limiter.is_blocked(addr.ip(), Instant::now()) {
            continue; // Dropped unread.
        }
        // The deadline starts now, not when a thread gets to it.
        let deadline = Instant::now() + config.handshake_timeout;
        let Some(slot) = slots.take(addr.ip()) else {
            continue;
        };
        let (conn_host, limiter, config) = (host.clone(), limiter.clone(), config.clone());
        let spawned = thread::Builder::new()
            .name("hide-sync-conn".into())
            .spawn(move || {
                let _slot = slot;
                handle(stream, addr, deadline, &*conn_host, &limiter, &config);
            });
        if spawned.is_err() {
            host.log("couldn't start a connection thread");
        }
    }
}

fn handle<H: SyncHost>(
    stream: TcpStream,
    addr: SocketAddr,
    deadline: Instant,
    host: &H,
    limiter: &RateLimiter,
    config: &ServerConfig,
) {
    let failed = |why: &str| {
        limiter.record_failure(addr.ip(), Instant::now());
        host.log(&format!("handshake from {addr} failed: {why}"));
    };
    let Ok(mut stream) = TimedStream::new(stream, config.io_timeout, deadline) else {
        return;
    };
    let mut preamble = [0u8; 8];
    if stream.read_exact(&mut preamble).is_err() {
        return failed("no preamble");
    }
    let Some(mode) = Mode::from_preamble(&preamble) else {
        return failed("not a HideOS connection");
    };
    let Some(identity) = host.identity() else {
        return answer_locked(stream);
    };
    let result = match mode {
        Mode::Pair => {
            let Some(secret) = host.pairing_secret() else {
                return failed("no pairing code is showing");
            };
            let Ok(probe) = stream.stream.try_clone() else {
                return;
            };
            match channel::pair_responder(stream, &identity, &secret) {
                Err(e) => return failed(&e.to_string()),
                Ok(ch) if !host.take_pairing_secret(&secret) => {
                    drop(ch);
                    return host.log("pairing code was already used");
                }
                Ok(ch) => pair(ch, &probe, addr, host),
            }
        }
        Mode::Sync => {
            let paired = host.paired_devices();
            match channel::sync_responder(stream, &identity, &paired) {
                Err(e) => return failed(&e.to_string()),
                Ok(mut ch) => {
                    let device = *ch.remote_key();
                    serve_sync(&mut ch, device, addr, host)
                }
            }
        }
    };
    drop(identity);
    if let Err(e) = result {
        // A failure after the handshake counts too: a replayed first
        // handshake message gets this far.
        if !matches!(e, SyncError::Store(_)) {
            limiter.record_failure(addr.ip(), Instant::now());
        }
        host.log(&format!("sync with {addr} failed: {e}"));
    }
}

/// Without its key the PC can't answer the handshake: it reads the phone's
/// first message, says it's locked, and hangs up. Not counted as a failure;
/// a phone retries later.
fn answer_locked(mut stream: TimedStream) {
    if channel::read_frame(&mut stream).is_ok() {
        let _ = channel::write_locked(&mut stream);
    }
    let _ = stream.stream.shutdown(Shutdown::Both);
}

/// Whether the phone hung up, without consuming anything it sent.
fn peer_gone(probe: &TcpStream) -> bool {
    if probe.set_nonblocking(true).is_err() {
        return true;
    }
    let mut byte = [0u8; 1];
    let result = probe.peek(&mut byte);
    let _ = probe.set_nonblocking(false);
    match result {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => e.kind() != io::ErrorKind::WouldBlock,
    }
}

fn pair<H: SyncHost>(
    mut ch: Channel<TimedStream>,
    probe: &TcpStream,
    addr: SocketAddr,
    host: &H,
) -> Result<(), SyncError> {
    let first = ch.recv()?;
    ch.stream_mut().end_deadline();
    let Message::PairRequest {
        protocol,
        device_name,
    } = first
    else {
        return Err(SyncError::protocol("expected a pairing request"));
    };
    if protocol != PROTOCOL_VERSION {
        return Err(refuse_version(&mut ch, protocol));
    }
    let request = PairingRequest {
        device_name: clean_name(&device_name),
        device_key: *ch.remote_key(),
        address: addr,
    };
    let mut approved = host.approve_pairing(&request, &|| peer_gone(probe));
    if approved && let Err(e) = host.add_device(&request) {
        host.log(&format!("couldn't save the paired phone: {e}"));
        approved = false;
    }
    ch.send(&Message::PairAnswer { approved })?;
    if !approved {
        return Ok(());
    }
    serve_sync(&mut ch, request.device_key, addr, host)
}

fn send_error(ch: &mut Channel<TimedStream>, code: ErrorCode, message: &str) {
    let _ = ch.send(&Message::Error {
        code,
        message: message.into(),
        protocol: None,
    });
}

/// Tells a phone on another protocol version so before any records travel:
/// it shows "update HideOS" rather than failing to read a record it doesn't
/// know. A version 1 phone reads only the code.
fn refuse_version(ch: &mut Channel<TimedStream>, theirs: u32) -> SyncError {
    let _ = ch.send(&Message::Error {
        code: ErrorCode::UnsupportedProtocol,
        message: "unsupported protocol version".into(),
        protocol: Some(PROTOCOL_VERSION),
    });
    SyncError::UnsupportedProtocol {
        theirs: Some(theirs),
    }
}

fn serve_sync<H: SyncHost>(
    ch: &mut Channel<TimedStream>,
    device: PublicKey,
    addr: SocketAddr,
    host: &H,
) -> Result<(), SyncError> {
    let first = ch.recv()?;
    ch.stream_mut().end_deadline();
    let Message::Hello {
        protocol,
        device_name,
        vault_id: their_id,
        ..
    } = first
    else {
        return Err(SyncError::protocol("expected hello"));
    };
    if protocol != PROTOCOL_VERSION {
        return Err(refuse_version(ch, protocol));
    }
    let local = match host.snapshot() {
        Ok(Some(r)) => r,
        Ok(None) => return ch.send(&Message::Locked),
        Err(e) => {
            send_error(ch, ErrorCode::Internal, "the PC couldn't read its vault");
            return Err(e.into());
        }
    };
    let Some(vault_id) = local.vault_id else {
        send_error(ch, ErrorCode::Internal, "the PC's vault has no id");
        return Err(SyncError::protocol("vault without an id"));
    };
    if their_id.is_some_and(|id| id != vault_id) {
        send_error(ch, ErrorCode::DifferentVault, "different vault");
        return Err(SyncError::DifferentVault);
    }
    let time = Utc::now();
    ch.send(&Message::Hello {
        protocol: PROTOCOL_VERSION,
        device_name: host.device_name(),
        vault_id: Some(vault_id),
        time: Some(time),
    })?;
    let Message::Manifest(theirs) = ch.recv()? else {
        return Err(SyncError::protocol("expected a manifest"));
    };
    ch.send(&Message::Manifest(Manifest::of(&local)))?;
    let Message::Records(records) = ch.recv()? else {
        return Err(SyncError::protocol("expected records"));
    };
    ch.send(&Message::Records(session::needed(&local, &theirs)))?;

    let remote =
        match session::reconstruct(&local, theirs, records, their_id.or(Some(vault_id)), time) {
            Ok(r) => r,
            Err(e) => {
                send_error(
                    ch,
                    ErrorCode::InvalidData,
                    "the phone's records didn't check out",
                );
                return Err(e);
            }
        };
    let (merged, report) = session::merge(&local, &remote, time)?;
    let saved = match session::save(host, &local, &merged, time) {
        Ok(Some(saved)) => saved,
        Ok(None) => return ch.send(&Message::Locked),
        Err(e) => {
            send_error(ch, ErrorCode::Internal, "the PC couldn't save its vault");
            return Err(e);
        }
    };
    let hash = session::hash_hex(&saved);
    let sent = ch.send(&Message::Done {
        vault_hash: hash.clone(),
        settled: saved == merged,
    });
    let report = SyncReport {
        peer_name: clean_name(&device_name),
        vault_id,
        merge: report,
        changed: saved != local,
    };
    host.synced(&device, addr, &report);
    sent?;
    match ch.recv()? {
        Message::Done { vault_hash, .. } if vault_hash == hash => Ok(()),
        Message::Done { .. } if saved != merged => Ok(()), // The phone syncs again.
        Message::Done { .. } => {
            host.log(&format!(
                "{addr} ended up with a different vault hash after syncing"
            ));
            Ok(())
        }
        _ => Err(SyncError::protocol("expected done")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_blocks_and_forgets() {
        let l = RateLimiter::new(3, Duration::from_secs(60));
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        let other: IpAddr = "10.0.0.6".parse().unwrap();
        let t0 = Instant::now();
        for i in 0..3 {
            assert!(!l.is_blocked(ip, t0));
            l.record_failure(ip, t0 + Duration::from_secs(i));
        }
        assert!(l.is_blocked(ip, t0 + Duration::from_secs(3)));
        assert!(!l.is_blocked(other, t0 + Duration::from_secs(3)));
        // The first failure ages out of the window.
        assert!(!l.is_blocked(ip, t0 + Duration::from_secs(61)));
        assert!(l.table().len() <= 1);
    }

    #[test]
    fn slots_cap_connections_in_all_and_per_address() {
        let slots = Slots::new(3, 2);
        let (a, b, c): (IpAddr, IpAddr, IpAddr) = (
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            "10.0.0.3".parse().unwrap(),
        );
        let a1 = slots.take(a).unwrap();
        let _a2 = slots.take(a).unwrap();
        assert!(slots.take(a).is_none(), "per address");
        let _b1 = slots.take(b).unwrap();
        assert!(slots.take(c).is_none(), "in all");
        drop(a1);
        let _c1 = slots.take(c).unwrap();
        assert!(slots.take(a).is_none());
        assert_eq!(slots.table().0, 3);
    }

    #[test]
    fn a_timed_stream_stops_at_its_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut timed = TimedStream::new(
            server,
            Duration::from_secs(5),
            Instant::now() + Duration::from_millis(400),
        )
        .unwrap();
        // A byte every 100 ms keeps each read short, but not the whole.
        let trickle = thread::spawn(move || {
            for _ in 0..20 {
                if client.write_all(&[1]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        let started = Instant::now();
        let mut buf = [0u8; 64];
        let err = timed.read_exact(&mut buf).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        // After the handshake, plain per-read timeouts again.
        timed.end_deadline();
        assert!(timed.read(&mut buf).is_ok());
        drop(timed);
        trickle.join().unwrap();
    }
}
