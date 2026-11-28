//! `hide recovery`: a code that can replace a forgotten master password.

use anyhow::{Result, bail};
use hide_core::Vault;

use crate::{Ctx, cli::RecoveryCommand, input::confirm};

pub fn run(ctx: &Ctx, cmd: RecoveryCommand) -> Result<()> {
    match cmd {
        RecoveryCommand::New { yes } => {
            let mut vault = ctx.unlock()?;
            if vault.recovery_code().is_some()
                && !yes
                && !confirm("Replace the existing recovery code? The old one stops working.")?
            {
                return Ok(());
            }
            let code = vault.enable_recovery()?;
            println!("{code}");
            eprintln!(
                "Write this code down or print it, and keep it away from this PC. With it and the vault file, anyone can set a new master password."
            );
            Ok(())
        }
        RecoveryCommand::Show => {
            let vault = ctx.unlock()?;
            match vault.recovery_code() {
                Some(code) => println!("{code}"),
                None => bail!("no recovery code is set up; run `hide recovery new`"),
            }
            Ok(())
        }
        RecoveryCommand::Off => {
            let mut vault = ctx.unlock()?;
            vault.disable_recovery()?;
            eprintln!("The recovery code was removed.");
            Ok(())
        }
        RecoveryCommand::Status => {
            if Vault::has_recovery(ctx.path()?) {
                println!("A recovery code is set up.");
            } else {
                println!("No recovery code is set up.");
            }
            Ok(())
        }
        RecoveryCommand::Use => {
            let path = ctx.path()?;
            if !path.exists() || !Vault::has_recovery(&path) {
                bail!("no recovery code was set up for this vault");
            }
            let code = ctx.input.line("Recovery code: ")?;
            let mut vault = Vault::open_with_recovery(&path, &code)?;
            let new = ctx.input.new_master_password("New master password: ")?;
            vault.set_password_after_recovery(&new)?;
            eprintln!(
                "Master password replaced. PIN, Windows Hello and any key file were turned off; set them up again."
            );
            Ok(())
        }
    }
}
