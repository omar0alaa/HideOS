//! Encrypting any file or folder into one file that gives nothing away.
//!
//! The result has no header, name or marker. From the first byte to the last
//! it can't be told apart from random data, so without the password or key
//! nobody can see what kind of file is inside, what it was called, or that
//! HideOS made it. Its size is rounded up, so the length says little either.
//!
//! ```text
//! 16 bytes   salt
//! 19 bytes   nonce prefix
//! then chunks, each up to 64 KiB of plaintext sealed with XChaCha20-Poly1305
//!            under nonce = prefix || chunk number (u32 BE) || 1 if last else 0
//! ```
//!
//! The key is `Argon2id(password, salt)` at the vault's default cost, or, for
//! a key kept in the vault, `SHA-256(context || 0 || salt || key)`. Every
//! chunk is authenticated together with its position and the last one is
//! marked, so chunks can't be reordered, dropped or cut off without
//! [`Error::FileDamaged`] (this is the STREAM construction, as in `age`).
//!
//! Inside, the plaintext is:
//!
//! ```text
//! "HIDEFILE"  version (1)  kind (0 file, 1 folder)  name length (u16 LE)  name
//! frames:     length (u32 LE, 1..) + that many bytes, ... then a zero length
//! zeros       up to the padded size
//! ```
//!
//! A folder travels as a tar stream of its files and sub-folders. Links
//! inside it are left out.

use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use zeroize::{Zeroize, Zeroizing};

use crate::{
    crypto::{self, KEY_LEN, KdfParams, Key, NONCE_LEN, SALT_LEN, TAG_LEN},
    error::{Error, Result},
};

/// Plaintext bytes per chunk.
const CHUNK: usize = 64 * 1024;
const SEALED_CHUNK: usize = CHUNK + TAG_LEN;
const PREFIX_LEN: usize = NONCE_LEN - 5;
const MAGIC: &[u8; 8] = b"HIDEFILE";
const VERSION: u8 = 1;
const KIND_FILE: u8 = 0;
const KIND_FOLDER: u8 = 1;
const KEY_CONTEXT: &[u8] = b"hideos-file-key-v1";
/// Every encrypted file is at least this long inside.
const MIN_PADDED: u64 = 4096;
const MAX_NAME: usize = 255;
/// The most one frame carries; a reader refuses longer ones.
const FRAME: usize = CHUNK;

/// What opens an encrypted file.
pub enum Lock<'a> {
    /// A password of its own, so the file can be handed to someone else.
    Password(&'a str),
    /// A random key from [`new_key`], kept in the vault.
    Key(&'a [u8; KEY_LEN]),
}

impl Lock<'_> {
    fn key(&self, salt: &[u8; SALT_LEN], kdf: &KdfParams) -> Result<Key> {
        match self {
            Lock::Password(password) => crypto::derive_key(password.as_bytes(), salt, kdf),
            Lock::Key(key) => {
                let mut material = Zeroizing::new(Vec::with_capacity(SALT_LEN + KEY_LEN));
                material.extend_from_slice(salt);
                material.extend_from_slice(*key);
                Ok(crypto::key_from_material(KEY_CONTEXT, &material))
            }
        }
    }
}

/// A fresh random key for [`Lock::Key`].
pub fn new_key() -> Result<Zeroizing<[u8; KEY_LEN]>> {
    Ok(Zeroizing::new(crypto::random_array()?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed {
    /// Bytes that went in: the file's size, or for a folder its files plus
    /// a little bookkeeping for each.
    pub plain_bytes: u64,
    /// Size of the encrypted file.
    pub file_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The file or folder that was written.
    pub path: PathBuf,
    pub folder: bool,
}

/// Called with the bytes handled so far; return `false` to stop
/// ([`Error::Cancelled`], and nothing is left behind).
pub type Progress<'a> = &'a mut dyn FnMut(u64) -> bool;

/// Encrypts the file or folder at `source` into the new file `dest`.
/// `progress` counts bytes of `source` (see [`source_size`]).
pub fn encrypt(source: &Path, dest: &Path, lock: &Lock, progress: Progress) -> Result<Sealed> {
    encrypt_with(source, dest, lock, &KdfParams::default(), progress)
}

/// Decrypts `source` into `dest_dir` under the name it had. Nothing existing
/// is overwritten: a taken name gets " (2)" and so on. `progress` counts
/// bytes of `source`.
pub fn decrypt(source: &Path, dest_dir: &Path, lock: &Lock, progress: Progress) -> Result<Opened> {
    decrypt_with(source, dest_dir, lock, &KdfParams::default(), progress)
}

/// Whether `lock` opens `source`, without writing anything. For finding which
/// of the vault's keys a file belongs to; with a password it costs a full
/// Argon2id run, so just call [`decrypt`].
pub fn opens(source: &Path, lock: &Lock) -> Result<bool> {
    let mut input = BufReader::new(File::open(source)?);
    match Opener::start(&mut input, lock, &KdfParams::default()) {
        Ok(mut opener) => match read_intro(&mut opener) {
            Ok(_) => Ok(true),
            Err(e) => match from_io(e) {
                Error::WrongFileKey => Ok(false),
                other => Err(other),
            },
        },
        Err(Error::WrongFileKey) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Total bytes of a file, or of the files in a folder: what [`encrypt`]'s
/// progress counts up to (roughly, for a folder).
pub fn source_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    fs::read_dir(path)
        .map(|dir| dir.flatten().map(|e| source_size(&e.path())).sum())
        .unwrap_or(0)
}

fn encrypt_with(
    source: &Path,
    dest: &Path,
    lock: &Lock,
    kdf: &KdfParams,
    progress: Progress,
) -> Result<Sealed> {
    let meta = fs::metadata(source)?;
    let name = source
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or(Error::BadFileName)?;
    if name.len() > MAX_NAME {
        return Err(Error::BadFileName);
    }
    let tmp = temp_beside(dest)?;
    let result = (|| {
        let out = BufWriter::new(File::create(&tmp)?);
        let mut sealer = Sealer::start(out, lock, kdf).map_err(io::Error::other)?;
        let kind = if meta.is_dir() {
            KIND_FOLDER
        } else {
            KIND_FILE
        };
        write_intro(&mut sealer, kind, name)?;
        let mut content = Counted {
            inner: FrameWriter::new(&mut sealer),
            count: 0,
            progress,
        };
        if meta.is_dir() {
            let mut tar = tar::Builder::new(&mut content);
            tar.follow_symlinks(false);
            tar.mode(tar::HeaderMode::Deterministic);
            append_folder(&mut tar, source, Path::new(""))?;
            tar.finish()?;
        } else {
            io::copy(&mut File::open(source)?, &mut content)?;
        }
        content.inner.finish()?;
        let plain_bytes = content.count;
        let out = sealer.finish()?;
        let file = out.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        Ok(Sealed {
            plain_bytes,
            file_bytes: file.metadata()?.len(),
        })
    })()
    .map_err(from_io);
    match result {
        Ok(sealed) => {
            fs::rename(&tmp, dest)?;
            Ok(sealed)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Files and folders only, in name order; links and anything else are left out.
fn append_folder<W: Write>(tar: &mut tar::Builder<W>, dir: &Path, inside: &Path) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let kind = entry.file_type()?;
        let inside = inside.join(entry.file_name());
        if kind.is_dir() {
            tar.append_dir(&inside, entry.path())?;
            append_folder(tar, &entry.path(), &inside)?;
        } else if kind.is_file() {
            tar.append_file(&inside, &mut File::open(entry.path())?)?;
        }
    }
    Ok(())
}

fn decrypt_with(
    source: &Path,
    dest_dir: &Path,
    lock: &Lock,
    kdf: &KdfParams,
    progress: Progress,
) -> Result<Opened> {
    let mut input = Counted {
        inner: BufReader::new(File::open(source)?),
        count: 0,
        progress,
    };
    let mut opener = Opener::start(&mut input, lock, kdf)?;
    let (kind, name) = read_intro(&mut opener).map_err(from_io)?;
    let name = safe_name(&name);
    fs::create_dir_all(dest_dir)?;
    let tmp = temp_beside(&dest_dir.join(&name))?;
    let result = (|| {
        let mut frames = FrameReader::new(&mut opener);
        if kind == KIND_FOLDER {
            fs::create_dir(&tmp)?;
            let mut tar = tar::Archive::new(&mut frames);
            tar.set_preserve_permissions(false);
            tar.set_overwrite(false);
            for entry in tar.entries()? {
                let mut entry = entry?;
                let kind = entry.header().entry_type();
                // `unpack_in` refuses paths that would leave the folder.
                if kind.is_file() || kind.is_dir() {
                    entry.unpack_in(&tmp)?;
                }
            }
        } else {
            let mut out = BufWriter::new(File::create(&tmp)?);
            io::copy(&mut frames, &mut out)?;
            out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        }
        // Read to the very end: the padding and the last chunk's mark are
        // what prove nothing was cut off.
        frames.finish()?;
        io::copy(&mut opener, &mut io::sink())?;
        Ok(())
    })()
    .map_err(from_io);
    if let Err(e) = result {
        let _ = if kind == KIND_FOLDER {
            fs::remove_dir_all(&tmp)
        } else {
            fs::remove_file(&tmp)
        };
        return Err(e);
    }
    let path = free_name(dest_dir, &name);
    fs::rename(&tmp, &path)?;
    Ok(Opened {
        path,
        folder: kind == KIND_FOLDER,
    })
}

fn write_intro(out: &mut impl Write, kind: u8, name: &str) -> io::Result<()> {
    out.write_all(MAGIC)?;
    out.write_all(&[VERSION, kind])?;
    out.write_all(&(name.len() as u16).to_le_bytes())?;
    out.write_all(name.as_bytes())
}

fn read_intro(input: &mut impl Read) -> io::Result<(u8, String)> {
    // The first chunk already opened, so a bad intro isn't a wrong key.
    let damaged = || io::Error::other(Error::FileDamaged);
    let mut head = [0u8; MAGIC.len() + 4];
    input.read_exact(&mut head)?;
    let (magic, rest) = head.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err(damaged());
    }
    if rest[0] != VERSION {
        return Err(io::Error::other(Error::NewerFile));
    }
    let kind = rest[1];
    let name_len = u16::from_le_bytes([rest[2], rest[3]]) as usize;
    if !(kind == KIND_FILE || kind == KIND_FOLDER) || name_len > MAX_NAME {
        return Err(damaged());
    }
    let mut name = vec![0u8; name_len];
    input.read_exact(&mut name)?;
    Ok((kind, String::from_utf8(name).map_err(|_| damaged())?))
}

/// The stored name is only ever used as one path component, whatever it
/// says: separators, reserved characters and names Windows treats specially
/// are neutralized.
fn safe_name(name: &str) -> String {
    let mut clean: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    while clean.ends_with(['.', ' ']) {
        clean.pop();
    }
    let stem = clean.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.ends_with(|c: char| c.is_ascii_digit()));
    if clean.is_empty() || clean.chars().all(|c| c == '.') || reserved {
        return "decrypted file".into();
    }
    clean
}

/// `name` in `dir`, or `name (2)`, `name (3)`, … if it's taken.
fn free_name(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, format!(".{ext}")),
        _ => (name, String::new()),
    };
    (2..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .expect("some number is free")
}

/// A name next to `dest` for the unfinished output, so a failure never
/// leaves something that looks complete.
fn temp_beside(dest: &Path) -> Result<PathBuf> {
    let id = crypto::random_array::<6>()?;
    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let dir = dest.parent().unwrap_or(Path::new(""));
    Ok(dir.join(format!(".hideos-{id}.part")))
}

fn from_io(e: io::Error) -> Error {
    match e.downcast::<Error>() {
        Ok(inner) => inner,
        Err(e) => Error::Io(e),
    }
}

fn nonce(prefix: &[u8; PREFIX_LEN], counter: u32, last: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..PREFIX_LEN].copy_from_slice(prefix);
    nonce[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&counter.to_be_bytes());
    nonce[NONCE_LEN - 1] = last as u8;
    nonce
}

/// Rounds a length up so it gives away only its rough magnitude (Padmé:
/// never more than about 12% longer), with a floor for small files.
fn padded_len(len: u64) -> u64 {
    if len <= MIN_PADDED {
        return MIN_PADDED;
    }
    let e = 63 - len.leading_zeros() as u64;
    let s = 64 - e.leading_zeros() as u64;
    let mask = (1u64 << (e - s)) - 1;
    (len + mask) & !mask
}

/// Seals what's written to it in chunks. One chunk is always held back, so
/// the last one can be marked when [`Sealer::finish`] is called.
struct Sealer<W: Write> {
    key: Key,
    prefix: [u8; PREFIX_LEN],
    counter: u32,
    chunk: Zeroizing<Vec<u8>>,
    written: u64,
    out: W,
}

impl<W: Write> Sealer<W> {
    fn start(mut out: W, lock: &Lock, kdf: &KdfParams) -> Result<Self> {
        let salt: [u8; SALT_LEN] = crypto::random_array()?;
        let prefix: [u8; PREFIX_LEN] = crypto::random_array()?;
        let key = lock.key(&salt, kdf)?;
        out.write_all(&salt)?;
        out.write_all(&prefix)?;
        Ok(Self {
            key,
            prefix,
            counter: 0,
            chunk: Zeroizing::new(Vec::with_capacity(CHUNK)),
            written: 0,
            out,
        })
    }

    fn seal(&mut self, last: bool) -> io::Result<()> {
        let nonce = nonce(&self.prefix, self.counter, last);
        let sealed = crypto::seal(&self.key, &nonce, b"", &self.chunk).map_err(io::Error::other)?;
        self.out.write_all(&sealed)?;
        self.chunk.zeroize();
        if !last {
            self.counter = self
                .counter
                .checked_add(1)
                .ok_or_else(|| io::Error::other(Error::FileTooLarge))?;
        }
        Ok(())
    }

    /// Pads to the rounded size, seals the last chunk and hands back the output.
    fn finish(mut self) -> io::Result<W> {
        let mut padding = padded_len(self.written) - self.written;
        let zeros = [0u8; 4096];
        while padding > 0 {
            let n = padding.min(zeros.len() as u64) as usize;
            self.write_all(&zeros[..n])?;
            padding -= n as u64;
        }
        self.seal(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let len = data.len();
        while !data.is_empty() {
            if self.chunk.len() == CHUNK {
                self.seal(false)?;
            }
            let take = (CHUNK - self.chunk.len()).min(data.len());
            self.chunk.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        self.written += len as u64;
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Opens chunks as they're read. It reads one byte past each chunk to learn
/// whether another follows, which is what the chunk's "last" mark must match.
struct Opener<R: Read> {
    key: Key,
    prefix: [u8; PREFIX_LEN],
    counter: u32,
    input: R,
    ahead: Vec<u8>,
    plain: Zeroizing<Vec<u8>>,
    pos: usize,
    done: bool,
}

impl<R: Read> Opener<R> {
    /// Reads the salt and prefix and opens the first chunk, which is where a
    /// wrong password or key shows.
    fn start(mut input: R, lock: &Lock, kdf: &KdfParams) -> Result<Self> {
        let mut salt = [0u8; SALT_LEN];
        let mut prefix = [0u8; PREFIX_LEN];
        let read = input
            .read_exact(&mut salt)
            .and_then(|()| input.read_exact(&mut prefix));
        match read {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(Error::WrongFileKey),
            Err(e) => return Err(from_io(e)),
        }
        let mut opener = Self {
            key: lock.key(&salt, kdf)?,
            prefix,
            counter: 0,
            input,
            ahead: Vec::with_capacity(SEALED_CHUNK + 1),
            plain: Zeroizing::new(Vec::new()),
            pos: 0,
            done: false,
        };
        opener.next_chunk().map_err(|e| match from_io(e) {
            Error::FileDamaged => Error::WrongFileKey,
            other => other,
        })?;
        Ok(opener)
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        let want = SEALED_CHUNK + 1;
        let mut have = self.ahead.len();
        self.ahead.resize(want, 0);
        while have < want {
            match self.input.read(&mut self.ahead[have..]) {
                Ok(0) => break,
                Ok(n) => have += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.ahead.truncate(have);
        let last = have <= SEALED_CHUNK;
        let take = have.min(SEALED_CHUNK);
        let nonce = nonce(&self.prefix, self.counter, last);
        self.plain = crypto::open(&self.key, &nonce, b"", &self.ahead[..take])
            .ok_or_else(|| io::Error::other(Error::FileDamaged))?;
        self.pos = 0;
        self.ahead.drain(..take);
        if last {
            self.done = true;
        } else {
            self.counter = self
                .counter
                .checked_add(1)
                .ok_or_else(|| io::Error::other(Error::FileDamaged))?;
        }
        Ok(())
    }
}

impl<R: Read> Read for Opener<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.plain.len() {
            if self.done {
                return Ok(0);
            }
            self.next_chunk()?;
        }
        let n = (self.plain.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Cuts a stream of unknown length into length-prefixed frames, ended by a
/// zero length, so the reader knows where the content stops and padding starts.
struct FrameWriter<W: Write> {
    out: W,
    frame: Zeroizing<Vec<u8>>,
}

impl<W: Write> FrameWriter<W> {
    fn new(out: W) -> Self {
        Self {
            out,
            frame: Zeroizing::new(Vec::with_capacity(FRAME)),
        }
    }

    fn emit(&mut self) -> io::Result<()> {
        if !self.frame.is_empty() {
            self.out
                .write_all(&(self.frame.len() as u32).to_le_bytes())?;
            self.out.write_all(&self.frame)?;
            self.frame.zeroize();
        }
        Ok(())
    }

    fn finish(&mut self) -> io::Result<()> {
        self.emit()?;
        self.out.write_all(&0u32.to_le_bytes())
    }
}

impl<W: Write> Write for FrameWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let len = data.len();
        while !data.is_empty() {
            if self.frame.len() == FRAME {
                self.emit()?;
            }
            let take = (FRAME - self.frame.len()).min(data.len());
            self.frame.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FrameReader<R: Read> {
    input: R,
    left: usize,
    ended: bool,
}

impl<R: Read> FrameReader<R> {
    fn new(input: R) -> Self {
        Self {
            input,
            left: 0,
            ended: false,
        }
    }

    fn next_frame(&mut self) -> io::Result<()> {
        let mut len = [0u8; 4];
        self.input.read_exact(&mut len).map_err(damaged_if_short)?;
        let len = u32::from_le_bytes(len) as usize;
        if len > FRAME {
            return Err(io::Error::other(Error::FileDamaged));
        }
        self.left = len;
        self.ended = len == 0;
        Ok(())
    }

    /// Skips whatever content wasn't read, up to the end mark.
    fn finish(&mut self) -> io::Result<()> {
        io::copy(self, &mut io::sink()).map(drop)
    }
}

impl<R: Read> Read for FrameReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            if self.ended {
                return Ok(0);
            }
            self.next_frame()?;
            if self.ended {
                return Ok(0);
            }
        }
        let want = self.left.min(out.len());
        let n = self.input.read(&mut out[..want])?;
        if n == 0 && want > 0 {
            return Err(io::Error::other(Error::FileDamaged));
        }
        self.left -= n;
        Ok(n)
    }
}

fn damaged_if_short(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        io::Error::other(Error::FileDamaged)
    } else {
        e
    }
}

/// Counts the bytes through it and reports them; stops when told to.
struct Counted<'a, T> {
    inner: T,
    count: u64,
    progress: Progress<'a>,
}

impl<T> Counted<'_, T> {
    fn add(&mut self, n: usize) -> io::Result<()> {
        self.count += n as u64;
        if (self.progress)(self.count) {
            Ok(())
        } else {
            Err(io::Error::other(Error::Cancelled))
        }
    }
}

impl<T: Read> Read for Counted<'_, T> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        if n > 0 {
            self.add(n)?;
        }
        Ok(n)
    }
}

impl<T: Write> Write for Counted<'_, T> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(data)?;
        self.add(n)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "a password for one file";

    fn cheap() -> KdfParams {
        KdfParams::new(1024, 1, 1).unwrap()
    }

    fn quiet() -> impl FnMut(u64) -> bool {
        |_| true
    }

    fn bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn seal(source: &Path, dest: &Path, lock: &Lock) -> Sealed {
        encrypt_with(source, dest, lock, &cheap(), &mut quiet()).unwrap()
    }

    fn open(source: &Path, dir: &Path, lock: &Lock) -> Result<Opened> {
        decrypt_with(source, dir, lock, &cheap(), &mut quiet())
    }

    #[test]
    fn files_of_every_awkward_size_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        for len in [
            0,
            1,
            4095,
            CHUNK - 13,
            CHUNK - 12,
            CHUNK,
            CHUNK + 1,
            3 * CHUNK + 5,
        ] {
            let source = dir.path().join("report.zip");
            fs::write(&source, bytes(len)).unwrap();
            let sealed = dir.path().join(format!("{len}.bin"));
            let stats = seal(&source, &sealed, &Lock::Password(PW));
            assert_eq!(stats.plain_bytes, len as u64, "{len}");
            assert_eq!(stats.file_bytes, fs::metadata(&sealed).unwrap().len());
            let opened = open(&sealed, &out, &Lock::Password(PW)).unwrap();
            assert!(!opened.folder);
            assert_eq!(fs::read(&opened.path).unwrap(), bytes(len), "{len}");
            fs::remove_file(&opened.path).unwrap();
        }
    }

    #[test]
    fn a_vault_key_works_like_a_password() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("notes.txt");
        fs::write(&source, b"hello").unwrap();
        let sealed = dir.path().join("x");
        let key = new_key().unwrap();
        seal(&source, &sealed, &Lock::Key(&key));
        let other = new_key().unwrap();
        assert!(opens(&sealed, &Lock::Key(&key)).unwrap());
        assert!(!opens(&sealed, &Lock::Key(&other)).unwrap());
        assert!(matches!(
            open(&sealed, dir.path(), &Lock::Key(&other)),
            Err(Error::WrongFileKey)
        ));
        let opened = open(&sealed, &dir.path().join("out"), &Lock::Key(&key)).unwrap();
        assert_eq!(fs::read(opened.path).unwrap(), b"hello");
    }

    #[test]
    fn the_result_gives_nothing_away() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("secret-plans.zip");
        // A zip header, then something very compressible.
        let mut content = b"PK\x03\x04".to_vec();
        content.extend(std::iter::repeat_n(b'A', 50_000));
        fs::write(&source, &content).unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        seal(&source, &a, &Lock::Password(PW));
        seal(&source, &b, &Lock::Password(PW));
        let (a, b) = (fs::read(a).unwrap(), fs::read(b).unwrap());

        let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        for needle in [&b"PK\x03\x04"[..], b"HIDE", b"secret-plans", b"AAAAAAAA"] {
            assert!(
                !has(&a, needle),
                "{:?} is visible",
                String::from_utf8_lossy(needle)
            );
        }
        // The same file twice shares no chunk of bytes.
        assert_ne!(a, b);
        assert!(!a.chunks(64).zip(b.chunks(64)).any(|(x, y)| x == y));
        // Every byte value turns up about equally often: it looks like noise.
        let mut seen = [0u32; 256];
        a.iter().for_each(|&byte| seen[byte as usize] += 1);
        let expected = a.len() as f64 / 256.0;
        assert!(
            seen.iter()
                .all(|&n| (n as f64) > expected * 0.5 && (n as f64) < expected * 1.5)
        );

        // Sizes are rounded, so nearby sizes look the same from outside.
        let sizes: Vec<u64> = [50_000usize, 50_001, 50_500]
            .iter()
            .map(|&len| {
                fs::write(&source, bytes(len)).unwrap();
                let out = dir.path().join("sized");
                seal(&source, &out, &Lock::Password(PW)).file_bytes
            })
            .collect();
        assert_eq!(sizes[0], sizes[1]);
        assert_eq!(sizes[0], sizes[2]);
        // And a tiny file is as long as any other small one.
        fs::write(&source, b"x").unwrap();
        let tiny = seal(&source, &dir.path().join("tiny"), &Lock::Password(PW));
        assert!(tiny.file_bytes >= MIN_PADDED);
    }

    #[test]
    fn padding_is_small_and_never_shrinks() {
        for len in [
            0u64,
            1,
            4096,
            4097,
            5000,
            65_536,
            1_000_000,
            123_456_789,
            u32::MAX as u64 * 7,
        ] {
            let padded = padded_len(len);
            assert!(padded >= len && padded >= MIN_PADDED, "{len}");
            if len > MIN_PADDED {
                assert!(
                    (padded - len) as f64 <= len as f64 * 0.12,
                    "{len} -> {padded}"
                );
            }
        }
    }

    #[test]
    fn a_wrong_password_and_any_damage_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("data.bin");
        fs::write(&source, bytes(3 * CHUNK)).unwrap();
        let sealed = dir.path().join("sealed");
        seal(&source, &sealed, &Lock::Password(PW));
        let good = fs::read(&sealed).unwrap();
        let out = dir.path().join("out");

        assert!(matches!(
            open(&sealed, &out, &Lock::Password("not the password")),
            Err(Error::WrongFileKey)
        ));

        let attempt = |bytes: &[u8]| {
            let path = dir.path().join("tampered");
            fs::write(&path, bytes).unwrap();
            let result = open(&path, &out, &Lock::Password(PW));
            if result.is_err() {
                // Nothing half-written is left behind.
                let leftovers = fs::read_dir(&out).map(|d| d.count()).unwrap_or(0);
                assert_eq!(leftovers, 0);
            }
            result
        };
        // A flipped bit anywhere: salt, prefix, first chunk, a middle chunk, the end.
        let header = SALT_LEN + PREFIX_LEN;
        for pos in [
            0,
            SALT_LEN,
            header + 5,
            header + SEALED_CHUNK + 9,
            good.len() - 1,
        ] {
            let mut bad = good.clone();
            bad[pos] ^= 1;
            assert!(attempt(&bad).is_err(), "flip at {pos}");
        }
        // Cut short: mid-chunk, at a chunk boundary, down to nothing.
        for len in [
            good.len() - 1,
            header + 2 * SEALED_CHUNK,
            header + SEALED_CHUNK,
            header,
            3,
            0,
        ] {
            assert!(attempt(&good[..len]).is_err(), "cut to {len}");
        }
        // Extra bytes on the end.
        let mut longer = good.clone();
        longer.extend_from_slice(&[0u8; 40]);
        assert!(attempt(&longer).is_err());
        // Two chunks swapped.
        let mut swapped = good.clone();
        let (first, second) = (header, header + SEALED_CHUNK);
        let chunk: Vec<u8> = swapped[first..second].to_vec();
        swapped.copy_within(second..second + SEALED_CHUNK, first);
        swapped[second..second + SEALED_CHUNK].copy_from_slice(&chunk);
        assert!(attempt(&swapped).is_err());
        // A chunk left out.
        let mut dropped = good[..second].to_vec();
        dropped.extend_from_slice(&good[second + SEALED_CHUNK..]);
        assert!(attempt(&dropped).is_err());

        // The untouched file still opens.
        assert!(attempt(&good).is_ok());
    }

    #[test]
    fn a_folder_comes_back_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("Tax 2026");
        fs::create_dir_all(folder.join("scans/old")).unwrap();
        fs::create_dir_all(folder.join("empty")).unwrap();
        fs::write(folder.join("summary.txt"), b"total").unwrap();
        fs::write(folder.join("scans/a.pdf"), bytes(CHUNK + 77)).unwrap();
        fs::write(folder.join("scans/old/b.pdf"), bytes(10)).unwrap();
        assert_eq!(source_size(&folder), 5 + (CHUNK + 77) as u64 + 10);

        let sealed = dir.path().join("sealed");
        seal(&folder, &sealed, &Lock::Password(PW));
        let out = dir.path().join("out");
        let opened = open(&sealed, &out, &Lock::Password(PW)).unwrap();
        assert!(opened.folder);
        assert_eq!(opened.path, out.join("Tax 2026"));
        assert_eq!(fs::read(opened.path.join("summary.txt")).unwrap(), b"total");
        assert_eq!(
            fs::read(opened.path.join("scans/a.pdf")).unwrap(),
            bytes(CHUNK + 77)
        );
        assert_eq!(
            fs::read(opened.path.join("scans/old/b.pdf")).unwrap(),
            bytes(10)
        );
        assert!(opened.path.join("empty").is_dir());

        // Nothing existing is replaced.
        let again = open(&sealed, &out, &Lock::Password(PW)).unwrap();
        assert_eq!(again.path, out.join("Tax 2026 (2)"));
    }

    #[test]
    fn existing_files_are_kept_and_names_cant_escape() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("photo.jpg");
        fs::write(&source, b"new").unwrap();
        let sealed = dir.path().join("sealed");
        seal(&source, &sealed, &Lock::Password(PW));
        let out = dir.path().join("out");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("photo.jpg"), b"old").unwrap();
        let opened = open(&sealed, &out, &Lock::Password(PW)).unwrap();
        assert_eq!(opened.path, out.join("photo (2).jpg"));
        assert_eq!(fs::read(out.join("photo.jpg")).unwrap(), b"old");

        for (stored, safe) in [
            ("..\\..\\evil.exe", ".._.._evil.exe"),
            ("../../etc/passwd", ".._.._etc_passwd"),
            ("C:\\Windows\\x", "C__Windows_x"),
            ("..", "decrypted file"),
            ("", "decrypted file"),
            ("nul.txt", "decrypted file"),
            ("COM1", "decrypted file"),
            ("trailing. . ", "trailing"),
            ("fine name.tar.gz", "fine name.tar.gz"),
        ] {
            assert_eq!(safe_name(stored), safe, "{stored:?}");
            assert_eq!(
                Path::new(&safe_name(stored)).components().count(),
                1,
                "{stored:?}"
            );
        }
    }

    #[test]
    fn stopping_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("big.bin");
        fs::write(&source, bytes(4 * CHUNK)).unwrap();
        let sealed = dir.path().join("sealed");
        let mut stop_early = |done: u64| done < CHUNK as u64;
        let result = encrypt_with(
            &source,
            &sealed,
            &Lock::Password(PW),
            &cheap(),
            &mut stop_early,
        );
        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "only the source"
        );

        seal(&source, &sealed, &Lock::Password(PW));
        let out = dir.path().join("out");
        let mut stop_early = |done: u64| done < (2 * CHUNK) as u64;
        let result = decrypt_with(
            &sealed,
            &out,
            &Lock::Password(PW),
            &cheap(),
            &mut stop_early,
        );
        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }
}
