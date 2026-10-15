//! The desktop app's side of the pipe.

use std::{io, os::windows::io::AsRawHandle, sync::Arc, time::Duration};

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

fn create(name: &str, first: bool) -> io::Result<NamedPipeServer> {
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

async fn handle(pipe: NamedPipeServer, handler: Handler) -> io::Result<()> {
    let pid = pipe_client_pid(pipe.as_raw_handle());
    let client = ClientInfo {
        pid,
        exe: pid.and_then(process_image),
    };

    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half.take(MAX_MESSAGE_LEN));
    let mut line = String::new();
    reader.read_line(&mut line).await?;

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
    let mut sink = [0u8; 64];
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while reader.read(&mut sink).await.map(|n| n > 0).unwrap_or(false) {}
    })
    .await;
    Ok(())
}
