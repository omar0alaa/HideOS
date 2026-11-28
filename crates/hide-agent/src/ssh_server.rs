//! The desktop app's SSH agent pipes. They are made like the CLI's pipe
//! (current user only, no remote clients, first instance), but a connection
//! carries any number of length-prefixed messages, as `ssh` keeps it open.

use std::{io, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::NamedPipeServer,
    task::JoinSet,
};
use zeroize::Zeroizing;

use crate::{
    server::{ClientInfo, client_of, create},
    ssh::{self, Identity, MAX_CONNECTIONS, SignRequest},
};

/// What the pipes serve. Both run on a blocking thread, so `sign` may wait
/// for the user.
pub trait SshAgent: Send + Sync {
    /// The keys on offer; none while the vault is locked.
    fn identities(&self) -> Vec<Identity>;
    /// Asks the user and signs, or `None`. Only asked for a key
    /// [`identities`](Self::identities) offers.
    fn sign(&self, client: &ClientInfo, request: &SignRequest) -> Option<Vec<u8>>;
}

/// Creates the first instance of `name`, failing if another process has it.
pub fn bind(name: &str) -> io::Result<SshListener> {
    Ok(SshListener {
        next: create(name, true)?,
        name: name.to_owned(),
    })
}

pub struct SshListener {
    name: String,
    next: NamedPipeServer,
}

impl SshListener {
    /// Serves connections until an I/O error on the listening side. Dropping
    /// the future (e.g. aborting its task) closes the pipe and every
    /// connection on it.
    pub async fn serve(mut self, agent: Arc<dyn SshAgent>) -> io::Result<()> {
        let mut connections = JoinSet::new();
        loop {
            self.next.connect().await?;
            let connected = std::mem::replace(&mut self.next, create(&self.name, false)?);
            while connections.try_join_next().is_some() {}
            if connections.len() >= MAX_CONNECTIONS {
                continue;
            }
            let agent = agent.clone();
            connections.spawn(async move {
                let _ = connection(connected, agent).await;
            });
        }
    }
}

async fn connection(pipe: NamedPipeServer, agent: Arc<dyn SshAgent>) -> io::Result<()> {
    let client = client_of(&pipe);
    let (mut reader, mut writer) = tokio::io::split(pipe);
    loop {
        let mut prefix = [0u8; 4];
        match reader.read_exact(&mut prefix).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let Some(len) = ssh::message_len(prefix) else {
            // Too long to read. Say no and hang up, after giving the client a
            // moment to read the answer: closing first can lose it.
            writer.write_all(&ssh::frame(&ssh::failure())).await?;
            writer.flush().await?;
            let _ = tokio::time::timeout(Duration::from_secs(2), discard(&mut reader)).await;
            return Ok(());
        };
        let mut msg = Zeroizing::new(vec![0u8; len]);
        reader.read_exact(&mut msg).await?;

        let (agent, client) = (agent.clone(), client.clone());
        let reply = tokio::task::spawn_blocking(move || {
            ssh::respond(&msg, || agent.identities(), |r| agent.sign(&client, r))
        })
        .await
        .unwrap_or_else(|_| ssh::failure());
        writer.write_all(&ssh::frame(&reply)).await?;
        writer.flush().await?;
    }
}

/// Reads and drops everything until the client hangs up.
async fn discard(reader: &mut (impl AsyncRead + Unpin)) {
    let mut sink = [0u8; 4096];
    while reader.read(&mut sink).await.map(|n| n > 0).unwrap_or(false) {}
}
