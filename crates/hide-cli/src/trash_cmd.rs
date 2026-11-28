//! `hide trash …`

use anyhow::{Result, bail};
use chrono::Local;
use clap::Subcommand;
use hide_core::{TrashReason, Trashed, Vault};

use crate::{Ctx, input::confirm, print_table};

#[derive(Subcommand)]
pub enum TrashCommand {
    /// List what's in the Trash
    #[command(visible_alias = "ls")]
    List,
    /// Bring an entry back
    Restore {
        /// Its title or id
        name: String,
    },
    /// Delete everything in the Trash for good
    Empty {
        /// Don't ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },
}

pub fn run(ctx: &Ctx, cmd: Option<TrashCommand>) -> Result<()> {
    let mut vault = ctx.unlock()?;
    match cmd.unwrap_or(TrashCommand::List) {
        TrashCommand::List => list(&vault),
        TrashCommand::Restore { name } => {
            let id = find(&vault, &name)?.entry.id;
            let title = vault.restore_from_trash(id)?;
            vault.save()?;
            eprintln!("Restored {title:?}.");
            Ok(())
        }
        TrashCommand::Empty { yes } => {
            let what = match vault.trash().len() {
                0 => {
                    eprintln!("The Trash is empty.");
                    return Ok(());
                }
                1 => "1 entry".to_owned(),
                n => format!("{n} entries"),
            };
            if !yes && !confirm(&format!("Delete {what} for good? This can't be undone."))? {
                eprintln!("Cancelled.");
                return Ok(());
            }
            vault.empty_trash();
            vault.save()?;
            eprintln!("Deleted {what} for good.");
            Ok(())
        }
    }
}

fn list(vault: &Vault) -> Result<()> {
    if vault.trash().is_empty() {
        eprintln!("The Trash is empty.");
        return Ok(());
    }
    let rows: Vec<[String; 4]> = vault
        .trash()
        .iter()
        .rev()
        .map(|t| {
            [
                t.entry.title.clone(),
                t.entry.kind.type_name().to_owned(),
                t.trashed_at
                    .with_timezone(&Local)
                    .format("%Y-%m-%d %H:%M")
                    .to_string(),
                match t.reason {
                    TrashReason::Deleted => "deleted",
                    TrashReason::RemovedBySync => "removed by sync",
                }
                .to_owned(),
            ]
        })
        .collect();
    print_table(&["TITLE", "TYPE", "WHEN", "WHY"], &rows);
    eprintln!("\nEntries stay here for 30 days. Bring one back with `hide trash restore <title>`.");
    Ok(())
}

/// By id, then exact title, then a search that matches one entry.
fn find<'a>(vault: &'a Vault, name: &str) -> Result<&'a Trashed> {
    let name = name.trim();
    let trash = vault.trash();
    if let Some(t) = trash
        .iter()
        .find(|t| t.entry.id.to_string().eq_ignore_ascii_case(name))
    {
        return Ok(t);
    }
    let exact: Vec<&Trashed> = trash
        .iter()
        .filter(|t| t.entry.title.eq_ignore_ascii_case(name))
        .collect();
    let matches = if exact.is_empty() {
        trash.iter().filter(|t| t.entry.matches(name)).collect()
    } else {
        exact
    };
    match matches.as_slice() {
        [] => bail!("nothing in the Trash matches {name:?}; see `hide trash list`"),
        [one] => Ok(one),
        many => bail!(
            "{name:?} matches {} entries in the Trash; use the id: {}",
            many.len(),
            many.iter()
                .map(|t| format!("{:?} {}", t.entry.title, t.entry.id))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}
