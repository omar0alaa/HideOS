//! `hide keyfile`: a key file required besides the master password.

use std::fs;

use anyhow::{Result, bail};
use hide_core::{KeyFile, Vault};

use crate::{Ctx, cli::KeyFileCommand};

pub fn run(ctx: &Ctx, cmd: KeyFileCommand) -> Result<()> {
    match cmd {
        KeyFileCommand::New { file } => {
            if file.exists() {
                bail!("{} already exists", file.display());
            }
            let path = ctx.path()?;
            if !path.exists() {
                bail!("no vault at {}; run `hide init` first", path.display());
            }
            let password = ctx.input.master_password()?;
            let mut vault = ctx.open(&path, &password)?;
            if vault.uses_key_file() {
                bail!("this vault already has a key file; run `hide keyfile remove` first");
            }
            let key = KeyFile::generate()?;
            key.save(&file)?;
            if let Err(e) = vault.set_key_file(&password, Some(&key)) {
                let _ = fs::remove_file(&file);
                return Err(e.into());
            }
            eprintln!("Key file written to {}.", file.display());
            eprintln!(
                "This vault now needs it together with your master password. Keep a copy somewhere safe: without it only a recovery code can open the vault."
            );
            Ok(())
        }
        KeyFileCommand::Remove => {
            let path = ctx.path()?;
            if !path.exists() {
                bail!("no vault at {}; run `hide init` first", path.display());
            }
            let password = ctx.input.master_password()?;
            let mut vault = ctx.open(&path, &password)?;
            if !vault.uses_key_file() {
                bail!("this vault doesn't use a key file");
            }
            vault.set_key_file(&password, None)?;
            eprintln!("This vault no longer needs a key file.");
            Ok(())
        }
        KeyFileCommand::Status => {
            if Vault::needs_key_file(ctx.path()?)? {
                println!("This vault needs a key file.");
            } else {
                println!("This vault doesn't use a key file.");
            }
            Ok(())
        }
    }
}
