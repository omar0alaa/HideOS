//! Blocking client used by the CLI. A named pipe opens like a file, so no
//! async runtime is needed.

use std::{
    fmt,
    io::{self, BufRead, BufReader, Read, Write},
};

use zeroize::Zeroizing;

use crate::{MAX_MESSAGE_LEN, PROTOCOL_VERSION, Request, RequestEnvelope, Response, pipe_name};

#[derive(Debug)]
pub enum ClientError {
    /// No agent is listening: the app isn't running.
    NotRunning,
    /// Something is listening on the pipe, but another user created it.
    Untrusted,
    Io(io::Error),
    Protocol(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::NotRunning => f.write_str("the HideOS app isn't running"),
            ClientError::Untrusted => f.write_str(
                "another Windows account is answering on HideOS's pipe, so nothing was sent to it",
            ),
            ClientError::Io(e) => write!(f, "couldn't talk to the HideOS app: {e}"),
            ClientError::Protocol(m) => write!(f, "unexpected reply from the HideOS app: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}

pub fn request(req: &Request) -> Result<Response, ClientError> {
    request_to(&pipe_name(), req)
}

pub fn request_to(pipe: &str, req: &Request) -> Result<Response, ClientError> {
    let file = open(pipe)?;
    let envelope = RequestEnvelope {
        v: PROTOCOL_VERSION,
        request: req.clone(),
    };
    let mut line =
        serde_json::to_vec(&envelope).map_err(|e| ClientError::Protocol(e.to_string()))?;
    line.push(b'\n');
    (&file).write_all(&line).map_err(ClientError::Io)?;
    (&file).flush().map_err(ClientError::Io)?;

    let mut reply = Zeroizing::new(String::new());
    BufReader::new((&file).take(MAX_MESSAGE_LEN))
        .read_line(&mut reply)
        .map_err(ClientError::Io)?;
    if reply.trim().is_empty() {
        return Err(ClientError::Protocol(
            "the app closed the connection".into(),
        ));
    }
    serde_json::from_str(&reply).map_err(|e| ClientError::Protocol(e.to_string()))
}

#[cfg(windows)]
fn open(pipe: &str) -> Result<std::fs::File, ClientError> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};

    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PIPE_BUSY: i32 = 231;
    /// The server may learn who we are but not act as us.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    // All instances can be briefly busy between connections; retry for ~2 s.
    for _ in 0..40 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(pipe)
        {
            Ok(file) => {
                // Anyone can create a pipe with this name while the app isn't
                // running. Only talk to one our own user made.
                return match crate::win::owned_by_current_user(file.as_raw_handle().cast()) {
                    Ok(true) => Ok(file),
                    Ok(false) => Err(ClientError::Untrusted),
                    Err(e) => Err(ClientError::Io(e)),
                };
            }
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                return Err(ClientError::NotRunning);
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(ClientError::Io(e)),
        }
    }
    Err(ClientError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "the agent pipe stayed busy",
    )))
}

#[cfg(not(windows))]
fn open(_pipe: &str) -> Result<std::fs::File, ClientError> {
    Err(ClientError::NotRunning)
}
