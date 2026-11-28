//! The encrypted channel: a Noise handshake over TCP, then Noise transport
//! messages.
//!
//! On the wire, every Noise message is a frame: a 2-byte big-endian length,
//! then the message (at most 65535 bytes). Before the handshake the client
//! sends an 8-byte preamble, `hideos` + version `1` + mode (`P` pairing,
//! `S` sync), which picks the handshake. It's also the Noise prologue, so
//! changing it breaks the handshake. Nothing else is ever sent in the clear.
//!
//! A PC whose vault is locked can't complete a handshake (its static key is
//! sealed under the vault). It answers the phone's first handshake message
//! with an empty frame instead, which no handshake message ever is, and hangs
//! up: the phone says the PC is locked rather than that it was removed.
//!
//! An application message is split into chunks that each fit one transport
//! message: `[u32 BE chunk number from 0][u8 1 = last chunk, 0 = more][data]`.
//! The transport's nonces already reject reordered, dropped and replayed
//! messages; the numbering just makes the framing explicit.

use std::io::{self, Read, Write};

use serde::{Serialize, de::DeserializeOwned};
use snow::{HandshakeState, TransportState};
use zeroize::Zeroizing;

use crate::{PublicKey, StaticKeypair, SyncError, pairing::PairingSecret};

pub const PAIR_PATTERN: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s";
pub const SYNC_PATTERN: &str = "Noise_KK_25519_ChaChaPoly_BLAKE2s";
pub const MAX_NOISE_MESSAGE: usize = 65535;
const TAG_LEN: usize = 16;
const CHUNK_HEADER: usize = 5;
/// Largest piece of an application message in one transport message.
pub const MAX_CHUNK_DATA: usize = MAX_NOISE_MESSAGE - TAG_LEN - CHUNK_HEADER;
/// A whole application message, reassembled, may not exceed this.
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;
const PROLOGUE_CONTEXT: &[u8] = b"hideos-sync-prologue/";

pub(crate) const MAGIC: &[u8; 6] = b"hideos";
pub(crate) const WIRE_VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Pair,
    Sync,
}

impl Mode {
    fn byte(self) -> u8 {
        match self {
            Mode::Pair => b'P',
            Mode::Sync => b'S',
        }
    }

    pub(crate) fn preamble(self) -> [u8; 8] {
        let mut p = [0u8; 8];
        p[..6].copy_from_slice(MAGIC);
        p[6] = WIRE_VERSION;
        p[7] = self.byte();
        p
    }

    pub(crate) fn from_preamble(p: &[u8; 8]) -> Option<Self> {
        if &p[..6] != MAGIC || p[6] != WIRE_VERSION {
            return None;
        }
        match p[7] {
            b'P' => Some(Mode::Pair),
            b'S' => Some(Mode::Sync),
            _ => None,
        }
    }

    fn prologue(self) -> Vec<u8> {
        [PROLOGUE_CONTEXT, &self.preamble()].concat()
    }
}

pub(crate) fn write_frame(w: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let len = u16::try_from(bytes.len()).map_err(|_| io::Error::other("frame too large"))?;
    let mut frame = Vec::with_capacity(2 + bytes.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(bytes);
    w.write_all(&frame)?;
    w.flush()
}

pub(crate) fn read_frame(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len)?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// The peer hung up (or reset) instead of answering.
pub(crate) fn hung_up(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// Reads the server's handshake reply; a hang-up means it refused us, an
/// empty frame that its vault is locked.
fn read_reply(stream: &mut impl Read) -> Result<Vec<u8>, SyncError> {
    match read_frame(stream) {
        Ok(reply) if reply.is_empty() => Err(SyncError::Locked),
        Ok(reply) => Ok(reply),
        Err(e) if hung_up(&e) => Err(SyncError::Rejected),
        Err(e) => Err(SyncError::Io(e)),
    }
}

/// The PC's answer while locked, in place of its handshake reply.
pub(crate) fn write_locked(w: &mut impl Write) -> io::Result<()> {
    write_frame(w, &[])
}

fn builder<'a>(pattern: &str) -> snow::Builder<'a> {
    snow::Builder::new(pattern.parse().expect("valid Noise pattern"))
}

/// An established channel. Dropping it closes nothing; the stream does.
pub struct Channel<S> {
    stream: S,
    transport: TransportState,
    remote: PublicKey,
}

impl<S: Read + Write> Channel<S> {
    fn new(stream: S, hs: HandshakeState) -> Result<Self, SyncError> {
        let remote = hs
            .get_remote_static()
            .and_then(PublicKey::from_slice)
            .ok_or_else(|| SyncError::Noise("no remote static key".into()))?;
        Ok(Self {
            stream,
            transport: hs.into_transport_mode()?,
            remote,
        })
    }

    /// The other side's static key, authenticated by the handshake.
    pub fn remote_key(&self) -> &PublicKey {
        &self.remote
    }

    pub fn stream(&self) -> &S {
        &self.stream
    }

    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Sends one application message, in as many chunks as it needs.
    pub fn send_bytes(&mut self, data: &[u8]) -> Result<(), SyncError> {
        if data.len() > MAX_MESSAGE {
            return Err(SyncError::protocol("message too large"));
        }
        let mut out = vec![0u8; MAX_NOISE_MESSAGE];
        let mut plain = Zeroizing::new(Vec::with_capacity(MAX_NOISE_MESSAGE));
        let mut chunks = data.chunks(MAX_CHUNK_DATA).peekable();
        let mut seq: u32 = 0;
        // An empty message is one empty, last chunk.
        let empty: &[u8] = &[];
        let mut next = chunks.next().or(Some(empty));
        while let Some(chunk) = next {
            next = chunks.next();
            plain.clear();
            plain.extend_from_slice(&seq.to_be_bytes());
            plain.push(u8::from(next.is_none()));
            plain.extend_from_slice(chunk);
            let len = self.transport.write_message(&plain, &mut out)?;
            write_frame(&mut self.stream, &out[..len])?;
            seq += 1;
        }
        Ok(())
    }

    /// Receives one application message. Fails on any tampered, replayed,
    /// reordered or oversized chunk.
    pub fn recv_bytes(&mut self) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        let mut message = Zeroizing::new(Vec::new());
        let mut plain = Zeroizing::new(vec![0u8; MAX_NOISE_MESSAGE]);
        let mut expected: u32 = 0;
        loop {
            let frame = read_frame(&mut self.stream)?;
            let len = self.transport.read_message(&frame, &mut plain)?;
            if len < CHUNK_HEADER {
                return Err(SyncError::protocol("short chunk"));
            }
            let seq = u32::from_be_bytes(plain[..4].try_into().expect("4 bytes"));
            if seq != expected {
                return Err(SyncError::protocol("chunk out of order"));
            }
            let last = match plain[4] {
                0 => false,
                1 => true,
                _ => return Err(SyncError::protocol("bad chunk flag")),
            };
            if message.len() + len - CHUNK_HEADER > MAX_MESSAGE {
                return Err(SyncError::protocol("message too large"));
            }
            message.extend_from_slice(&plain[CHUNK_HEADER..len]);
            if last {
                return Ok(message);
            }
            expected = expected
                .checked_add(1)
                .ok_or_else(|| SyncError::protocol("too many chunks"))?;
        }
    }

    pub fn send<T: Serialize>(&mut self, message: &T) -> Result<(), SyncError> {
        let json = Zeroizing::new(
            serde_json::to_vec(message).map_err(|e| SyncError::protocol(e.to_string()))?,
        );
        self.send_bytes(&json)
    }

    pub fn recv<T: DeserializeOwned>(&mut self) -> Result<T, SyncError> {
        let bytes = self.recv_bytes()?;
        serde_json::from_slice(&bytes).map_err(|e| SyncError::protocol(format!("bad message: {e}")))
    }
}

/// Phone side of pairing: `XXpsk3`, refusing any PC key but `expected`.
pub(crate) fn pair_initiator<S: Read + Write>(
    mut stream: S,
    keys: &StaticKeypair,
    expected: &PublicKey,
    secret: &PairingSecret,
) -> Result<Channel<S>, SyncError> {
    let psk = secret.psk();
    let prologue = Mode::Pair.prologue();
    let mut hs = builder(PAIR_PATTERN)
        .local_private_key(keys.private())?
        .psk(3, &psk)?
        .prologue(&prologue)?
        .build_initiator()?;
    stream.write_all(&Mode::Pair.preamble())?;
    let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
    // -> e
    let len = hs.write_message(&[], &mut buf)?;
    write_frame(&mut stream, &buf[..len])?;
    // <- e, ee, s, es
    let reply = read_reply(&mut stream)?;
    hs.read_message(&reply, &mut buf)?;
    if hs.get_remote_static() != Some(expected.as_bytes().as_slice()) {
        // Stop before our own key goes out.
        return Err(SyncError::WrongDesktopKey);
    }
    // -> s, se, psk
    let len = hs.write_message(&[], &mut buf)?;
    write_frame(&mut stream, &buf[..len])?;
    Channel::new(stream, hs)
}

/// PC side of pairing, after the preamble. Succeeds only if the phone knew
/// the secret: the PSK is checked when the third message decrypts.
pub(crate) fn pair_responder<S: Read + Write>(
    mut stream: S,
    keys: &StaticKeypair,
    secret: &PairingSecret,
) -> Result<Channel<S>, SyncError> {
    let psk = secret.psk();
    let prologue = Mode::Pair.prologue();
    let mut hs = builder(PAIR_PATTERN)
        .local_private_key(keys.private())?
        .psk(3, &psk)?
        .prologue(&prologue)?
        .build_responder()?;
    let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
    let first = read_frame(&mut stream)?;
    hs.read_message(&first, &mut buf)?;
    let len = hs.write_message(&[], &mut buf)?;
    write_frame(&mut stream, &buf[..len])?;
    let third = read_frame(&mut stream)?;
    hs.read_message(&third, &mut buf)?;
    Channel::new(stream, hs)
}

/// Phone side of a sync connection: `KK` with the PC's pinned key.
pub(crate) fn sync_initiator<S: Read + Write>(
    mut stream: S,
    keys: &StaticKeypair,
    desktop: &PublicKey,
) -> Result<Channel<S>, SyncError> {
    let prologue = Mode::Sync.prologue();
    let mut hs = builder(SYNC_PATTERN)
        .local_private_key(keys.private())?
        .remote_public_key(desktop.as_bytes())?
        .prologue(&prologue)?
        .build_initiator()?;
    stream.write_all(&Mode::Sync.preamble())?;
    let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
    // -> e, es, ss
    let len = hs.write_message(&[], &mut buf)?;
    write_frame(&mut stream, &buf[..len])?;
    // <- e, ee, se
    let reply = read_reply(&mut stream)?;
    hs.read_message(&reply, &mut buf)?;
    Channel::new(stream, hs)
}

/// PC side of a sync connection, after the preamble. `KK` needs to know the
/// phone's key before reading its first message, and the phone doesn't say
/// who it is in the clear, so each paired key is tried: only the right one
/// decrypts. Fails if none does.
pub(crate) fn sync_responder<S: Read + Write>(
    mut stream: S,
    keys: &StaticKeypair,
    paired: &[PublicKey],
) -> Result<Channel<S>, SyncError> {
    let prologue = Mode::Sync.prologue();
    let first = read_frame(&mut stream)?;
    let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
    for candidate in paired {
        let mut hs = builder(SYNC_PATTERN)
            .local_private_key(keys.private())?
            .remote_public_key(candidate.as_bytes())?
            .prologue(&prologue)?
            .build_responder()?;
        if hs.read_message(&first, &mut buf).is_err() {
            continue;
        }
        let len = hs.write_message(&[], &mut buf)?;
        write_frame(&mut stream, &buf[..len])?;
        return Channel::new(stream, hs);
    }
    Err(SyncError::Noise("unknown device".into()))
}

#[cfg(test)]
mod tests {
    use std::{
        net::{TcpListener, TcpStream},
        thread,
    };

    use super::*;

    fn pipe() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    fn read_preamble(s: &mut TcpStream) -> Mode {
        let mut p = [0u8; 8];
        s.read_exact(&mut p).unwrap();
        Mode::from_preamble(&p).unwrap()
    }

    #[test]
    fn preamble_round_trips() {
        for mode in [Mode::Pair, Mode::Sync] {
            assert_eq!(Mode::from_preamble(&mode.preamble()), Some(mode));
        }
        assert_eq!(Mode::from_preamble(b"hideos\x02S"), None);
        assert_eq!(Mode::from_preamble(b"GET / HT"), None);
    }

    #[test]
    fn kk_chunks_large_and_empty_messages() {
        let (phone_keys, pc_keys) = (
            StaticKeypair::generate().unwrap(),
            StaticKeypair::generate().unwrap(),
        );
        let (a, mut b) = pipe();
        let pc_pub = *pc_keys.public();
        let phone_pub = *phone_keys.public();
        let server = thread::spawn(move || {
            assert_eq!(read_preamble(&mut b), Mode::Sync);
            let other = StaticKeypair::generate().unwrap();
            let mut ch = sync_responder(b, &pc_keys, &[*other.public(), phone_pub]).unwrap();
            assert_eq!(*ch.remote_key(), phone_pub);
            let big = ch.recv_bytes().unwrap();
            ch.send_bytes(&big).unwrap();
            let empty = ch.recv_bytes().unwrap();
            assert!(empty.is_empty());
            ch.send_bytes(&[]).unwrap();
        });
        let mut ch = sync_initiator(a, &phone_keys, &pc_pub).unwrap();
        let big: Vec<u8> = (0..3 * MAX_CHUNK_DATA + 17)
            .map(|i| (i % 251) as u8)
            .collect();
        ch.send_bytes(&big).unwrap();
        assert_eq!(*ch.recv_bytes().unwrap(), big);
        ch.send_bytes(&[]).unwrap();
        assert!(ch.recv_bytes().unwrap().is_empty());
        server.join().unwrap();
    }

    #[test]
    fn exactly_one_chunk_boundary() {
        let (phone_keys, pc_keys) = (
            StaticKeypair::generate().unwrap(),
            StaticKeypair::generate().unwrap(),
        );
        let (a, mut b) = pipe();
        let (pc_pub, phone_pub) = (*pc_keys.public(), *phone_keys.public());
        let server = thread::spawn(move || {
            read_preamble(&mut b);
            let mut ch = sync_responder(b, &pc_keys, &[phone_pub]).unwrap();
            for _ in 0..2 {
                let m = ch.recv_bytes().unwrap();
                ch.send_bytes(&m).unwrap();
            }
        });
        let mut ch = sync_initiator(a, &phone_keys, &pc_pub).unwrap();
        for n in [MAX_CHUNK_DATA, MAX_CHUNK_DATA + 1] {
            let data = vec![7u8; n];
            ch.send_bytes(&data).unwrap();
            assert_eq!(ch.recv_bytes().unwrap().len(), n);
        }
        server.join().unwrap();
    }
}
