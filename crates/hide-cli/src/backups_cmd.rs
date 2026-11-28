//! `hide backups …`

use anyhow::Result;
use chrono::Local;
use clap::Subcommand;
use hide_core::{BackupKind, RestoreMode};

use crate::{Ctx, input::confirm, print_table};

#[derive(Subcommand)]
pub enum BackupsCommand {
    /// List the copies the vault keeps of itself
    #[command(visible_alias = "ls")]
    List,
    /// Bring back entries from one of those copies
    ///
    /// Without --replace, only entries the vault no longer has come back.
    /// The current vault is kept as a backup first.
    Restore {
        /// The copy's file name, as `hide backups list` shows it
        file: String,
        /// Go back to the copy: entries changed since get the copy's version,
        /// and entries the copy doesn't have go to the Trash
        #[arg(long)]
        replace: bool,
        /// Don't ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },
}

pub fn run(ctx: &Ctx, cmd: Option<BackupsCommand>) -> Result<()> {
    let mut vault = ctx.unlock()?;
    match cmd.unwrap_or(BackupsCommand::List) {
        BackupsCommand::List => {
            let backups = vault.backups()?;
            if backups.is_empty() {
                eprintln!("No backups yet. One is kept each time the vault is saved.");
                return Ok(());
            }
            let rows: Vec<[String; 5]> = backups
                .iter()
                .map(|b| {
                    [
                        b.file_name.clone(),
                        match b.kind {
                            BackupKind::Rolling => "saved",
                            BackupKind::BeforeSync => "before sync",
                        }
                        .to_owned(),
                        b.saved_at.map_or(String::new(), |at| {
                            at.with_timezone(&Local)
                                .format("%Y-%m-%d %H:%M")
                                .to_string()
                        }),
                        b.revision.to_string(),
                        b.entries.map_or_else(
                            || "needs the password it was saved with".to_owned(),
                            |n| n.to_string(),
                        ),
                    ]
                })
                .collect();
            print_table(&["FILE", "KIND", "DATE", "REVISION", "ENTRIES"], &rows);
            Ok(())
        }
        BackupsCommand::Restore { file, replace, yes } => {
            if replace
                && !yes
                && !confirm(&format!(
                    "Go back to {file}? Entries changed since get that copy's version, and newer entries go to the Trash."
                ))?
            {
                eprintln!("Cancelled.");
                return Ok(());
            }
            let mode = if replace {
                RestoreMode::Replace
            } else {
                RestoreMode::Missing
            };
            let summary = vault.restore_backup(&file, mode)?;
            vault.save()?;
            let count = |n: usize| match n {
                1 => "1 entry".to_owned(),
                n => format!("{n} entries"),
            };
            eprintln!("Brought back {}.", count(summary.restored));
            if replace {
                eprintln!(
                    "Changed {} back and moved {} to the Trash.",
                    count(summary.replaced),
                    count(summary.trashed)
                );
            }
            Ok(())
        }
    }
}
