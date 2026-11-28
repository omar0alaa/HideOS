//! The desktop app's side of the pipe.

use std::{
    io,
    os::windows::io::AsRawHandle,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions},
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use zeroize::Zeroize;

use crate::{
    ErrorCode, MAX_MESSAGE_LEN, PROTOCOL_VERSION, Request, RequestEnvelope, Response,
    win::{SecurityDescriptor, pipe_client_pid, process_image},
};

/// Who is on the other end of the pipe, as reported by Windows (not the client).
#[derive(Clone, Debug, Default)]
pub struct ClientInfo {
    pub pid: Option<u32>,
    pub exe: Option<String>,
    /// Set once the client closes its end, e.g. its process exited while a
    /// handler was waiting for the user. Lets a handler give up early.
    pub hung_up: HangUp,
}

/// Whether the client has hung up; see [`ClientInfo::hung_up`].
#[derive(Clone, Debug, Default)]
pub struct HangUp(Arc<AtomicBool>);

impl HangUp {
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Handles one request. It runs on a blocking thread, so it may wait (e.g. for
/// the user to approve) without stalling other connections.
pub type Handler = Arc<dyn Fn(ClientInfo, Request) -> Response + Send + Sync>;

/// Creates the first pipe instance, failing if another process already owns
/// the name, so nothing can sit in front of us and impersonate the agent.
pub fn bind(name: &str) -> io::Result<Listener> {
    Ok(Listener {
        next: create(name, true)?,
        name: name.to_owned(),
    })
}

pub struct Listener {
    name: String,
    next: NamedPipeServer,
}

impl Listener {
    /// Serves connections until an I/O error on the listening side.
    pub async fn serve(mut self, handler: Handler) -> io::Result<()> {
        loop {
            self.next.connect().await?;
            let connected = std::mem::replace(&mut self.next, create(&self.name, false)?);
            let handler = handler.clone();
            tokio::spawn(async move {
                let _ = handle(connected, handler).await;
            });
        }
    }
}

/// A pipe instance only the current user (and SYSTEM) can open, refusing
/// clients on other machines. `first` fails if the name is already taken.
/// Shared with the SSH agent's pipes.
pub(crate) fn create(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let sd = SecurityDescriptor::current_user_only()?;
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .pipe_mode(PipeMode::Byte);
    // SAFETY: `attrs` and the descriptor it points to outlive the call, and
    // Windows copies the descriptor into the pipe object.
    unsafe { options.create_with_security_attributes_raw(name, (&raw mut attrs).cast()) }
}

/// Who connected to `pipe`, as Windows reports it.
pub(crate) fn client_of(pipe: &NamedPipeServer) -> ClientInfo {
    let pid = pipe_client_pid(pipe.as_raw_handle());
    ClientInfo {
        pid,
        exe: pid.and_then(process_image),
        hung_up: HangUp::default(),
    }
}

async fn handle(pipe: NamedPipeServer, handler: Handler) -> io::Result<()> {
    let client = client_of(&pipe);

    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half.take(MAX_MESSAGE_LEN));
    let mut line = String::new();
    reader.read_line(&mut line).await?;

    // Watch for the client hanging up while the handler runs. Clients send
    // one line and then only read, so anything further is discarded.
    let hung_up = client.hung_up.clone();
    let mut watcher = AbortOnDrop(tokio::spawn(async move {
        let mut sink = [0u8; 64];
        while reader.read(&mut sink).await.map(|n| n > 0).unwrap_or(false) {}
        hung_up.set();
    }));

    let response = match serde_json::from_str::<RequestEnvelope>(&line) {
        Ok(envelope) if envelope.v == PROTOCOL_VERSION => {
            tokio::task::spawn_blocking(move || handler(client, envelope.request))
                .await
                .unwrap_or_else(|_| {
                    Response::error(ErrorCode::Internal, "the request handler crashed")
                })
        }
        Ok(envelope) => Response::error(
            ErrorCode::Unsupported,
            format!(
                "protocol version {} isn't supported; update hide",
                envelope.v
            ),
        ),
        Err(e) => Response::error(ErrorCode::Invalid, format!("malformed request: {e}")),
    };

    let mut out = serde_json::to_vec(&response).unwrap_or_default();
    drop(response);
    out.push(b'\n');
    let written = write_half.write_all(&out).await;
    out.zeroize();
    written?;
    write_half.flush().await?;

    // Closing our end before the client reads can lose the reply, so wait for
    // the client to hang up first (bounded, in case it never does).
    let _ = tokio::time::timeout(Duration::from_secs(5), &mut watcher.0).await;
    Ok(())
}

/// Stops the hang-up watcher (and releases its half of the pipe) however
/// `handle` returns.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
