//! The PC side: accepts phones, pairs new ones (with the user's approval)
//! and syncs paired ones. Blocking, one thread per connection.

use std::{
    collections::{HashMap, VecDeque},
    io::{self, Read},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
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
    /// The PC's static key pair.
    fn identity(&self) -> &StaticKeypair;
    /// Sent to phones, e.g. the computer name.
    fn device_name(&self) -> String;
    /// Static keys of the paired phones.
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
    /// Failed handshakes allowed per source address within `failure_window`;
    /// after that, its connections are closed unread.
    pub max_failures: usize,
    pub failure_window: Duration,
    /// Per read or write.
    pub io_timeout: Duration,
    pub max_connections: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_failures: 10,
            failure_window: Duration::from_secs(60),
            io_timeout: Duration::from_secs(20),
            max_connections: 8,
        }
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
    let active = Arc::new(AtomicUsize::new(0));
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
        if active.load(Ordering::SeqCst) >= config.max_connections {
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (conn_host, limiter, counter, config) = (
            host.clone(),
            limiter.clone(),
            active.clone(),
            config.clone(),
        );
        let spawned = thread::Builder::new()
            .name("hide-sync-conn".into())
            .spawn(move || {
                handle(stream, addr, &*conn_host, &limiter, &config);
                counter.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
            host.log("couldn't start a connection thread");
        }
    }
}

fn handle<H: SyncHost>(
    stream: TcpStream,
    addr: SocketAddr,
    host: &H,
    limiter: &RateLimiter,
    config: &ServerConfig,
) {
    let failed = |why: &str| {
        limiter.record_failure(addr.ip(), Instant::now());
        host.log(&format!("handshake from {addr} failed: {why}"));
    };
    let mut stream = stream;
    if stream.set_nonblocking(false).is_err()
        || stream.set_read_timeout(Some(config.io_timeout)).is_err()
        || stream.set_write_timeout(Some(config.io_timeout)).is_err()
    {
        return;
    }
    let _ = stream.set_nodelay(true);
    let mut preamble = [0u8; 8];
    if stream.read_exact(&mut preamble).is_err() {
        return failed("no preamble");
    }
    let result = match Mode::from_preamble(&preamble) {
        None => return failed("not a HideOS connection"),
        Some(Mode::Pair) => {
            let Some(secret) = host.pairing_secret() else {
                return failed("no pairing code is showing");
            };
            let Ok(probe) = stream.try_clone() else {
                return;
            };
            match channel::pair_responder(stream, host.identity(), &secret) {
                Err(e) => return failed(&e.to_string()),
                Ok(ch) if !host.take_pairing_secret(&secret) => {
                    drop(ch);
                    return host.log("pairing code was already used");
                }
                Ok(ch) => pair(ch, &probe, addr, host),
            }
        }
        Some(Mode::Sync) => {
            let paired = host.paired_devices();
            match channel::sync_responder(stream, host.identity(), &paired) {
                Err(e) => return failed(&e.to_string()),
                Ok(mut ch) => {
                    let device = *ch.remote_key();
                    serve_sync(&mut ch, device, addr, host)
                }
            }
        }
    };
    if let Err(e) = result {
        host.log(&format!("sync with {addr} failed: {e}"));
    }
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
    mut ch: Channel<TcpStream>,
    probe: &TcpStream,
    addr: SocketAddr,
    host: &H,
) -> Result<(), SyncError> {
    let Message::PairRequest {
        protocol,
        device_name,
    } = ch.recv()?
    else {
        return Err(SyncError::protocol("expected a pairing request"));
    };
    if protocol != PROTOCOL_VERSION {
        send_error(
            &mut ch,
            ErrorCode::UnsupportedProtocol,
            "unsupported protocol version",
        );
        return Err(SyncError::UnsupportedProtocol);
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

fn send_error(ch: &mut Channel<TcpStream>, code: ErrorCode, message: &str) {
    let _ = ch.send(&Message::Error {
        code,
        message: message.into(),
    });
}

fn serve_sync<H: SyncHost>(
    ch: &mut Channel<TcpStream>,
    device: PublicKey,
    addr: SocketAddr,
    host: &H,
) -> Result<(), SyncError> {
    let Message::Hello {
        protocol,
        device_name,
        vault_id: their_id,
        ..
    } = ch.recv()?
    else {
        return Err(SyncError::protocol("expected hello"));
    };
    if protocol != PROTOCOL_VERSION {
        send_error(
            ch,
            ErrorCode::UnsupportedProtocol,
            "unsupported protocol version",
        );
        return Err(SyncError::UnsupportedProtocol);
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

    let remote = match session::reconstruct(&local, theirs, records, their_id.or(Some(vault_id))) {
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
}
