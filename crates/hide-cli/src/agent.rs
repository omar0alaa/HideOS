//! Talking to the HideOS app over its named pipe.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use hide_agent::{
    ErrorCode, Request, Response,
    client::{self, ClientError},
};

use crate::Ctx;

/// Sends `request` to the app if it's running, unlocked and has the same vault
/// open. `Ok(None)` means "open the vault file directly instead"; a denial in
/// the app is an error, never a silent fallback.
pub fn ask(ctx: &Ctx, request: Request) -> Result<Option<Response>> {
    if ctx.no_agent {
        return Ok(None);
    }
    let path = ctx.path()?;
    match client::request(&Request::Status) {
        Ok(Response::Status {
            unlocked,
            vault_path,
            ..
        }) => {
            if !same_file(Path::new(&vault_path), &path) {
                return Ok(None);
            }
            if !unlocked {
                eprintln!("HideOS is locked; enter your master password here instead.");
                return Ok(None);
            }
        }
        Ok(_) => return Ok(None),
        Err(ClientError::NotRunning) => return Ok(None),
        Err(e) => {
            eprintln!("note: {e}; using the vault file directly.");
            return Ok(None);
        }
    }

    eprintln!("Waiting for approval in HideOS…");
    match client::request(&request)? {
        Response::Error {
            code: ErrorCode::Locked,
            ..
        } => {
            eprintln!("HideOS locked before approving; enter your master password here instead.");
            Ok(None)
        }
        Response::Error {
            code: ErrorCode::Denied,
            ..
        } => bail!("the request was denied in HideOS"),
        Response::Error {
            code: ErrorCode::Timeout,
            ..
        } => bail!("nobody approved the request in HideOS in time"),
        Response::Error { message, .. } => bail!("{message}"),
        other => Ok(Some(other)),
    }
}

pub fn status(ctx: &Ctx) -> Result<()> {
    let pipe = hide_agent::pipe_name();
    match client::request(&Request::Status) {
        Ok(Response::Status {
            unlocked,
            vault_path,
            app_version,
        }) => {
            println!(
                "HideOS {app_version} is running and {}.",
                if unlocked { "unlocked" } else { "locked" }
            );
            println!("Vault: {vault_path}");
            let ours = ctx.path()?;
            if !same_file(Path::new(&vault_path), &ours) {
                println!(
                    "The CLI uses a different vault ({}), so it won't ask the app.",
                    ours.display()
                );
            } else if ctx.no_agent {
                println!("--no-agent / HIDE_NO_AGENT is set, so the CLI won't ask the app.");
            }
        }
        Ok(other) => bail!("unexpected reply: {other:?}"),
        Err(ClientError::NotRunning) => println!("HideOS isn't running (no agent at {pipe})."),
        Err(e) => bail!(e),
    }
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> bool {
    let canon = |p: &Path| dunce::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p));
    canon(a)
        .to_string_lossy()
        .eq_ignore_ascii_case(&canon(b).to_string_lossy())
}
