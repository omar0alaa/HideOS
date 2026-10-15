//! `hide profile …`

use anyhow::{Result, anyhow, bail};
use hide_core::{Profile, Vault};

use crate::{Ctx, cli::ProfileCommand, custom_field_list, input::confirm, print_table, resolve};

fn find<'a>(vault: &'a Vault, name: &str) -> Result<&'a Profile> {
    vault
        .find_profile(name)
        .ok_or_else(|| anyhow!("no profile named {name:?}; see `hide profile list`"))
}

pub fn run(ctx: &Ctx, cmd: ProfileCommand) -> Result<()> {
    let mut vault = ctx.unlock()?;
    match cmd {
        ProfileCommand::List => {
            let mut profiles: Vec<&Profile> = vault.profiles().iter().collect();
            if profiles.is_empty() {
                eprintln!("No profiles yet. Create one with `hide profile create <name>`.");
                return Ok(());
            }
            profiles.sort_by_key(|p| p.name.to_lowercase());
            let rows: Vec<[String; 3]> = profiles
                .iter()
                .map(|p| {
                    let names: Vec<&str> = p.vars.iter().map(|v| v.env_var.as_str()).collect();
                    [p.name.clone(), names.join(", "), p.description.clone()]
                })
                .collect();
            print_table(&["PROFILE", "VARIABLES", "DESCRIPTION"], &rows);
        }
        ProfileCommand::Show { name } => {
            let p = find(&vault, &name)?;
            println!("{}", p.name);
            if !p.description.is_empty() {
                println!("{}", p.description);
            }
            if p.vars.is_empty() {
                println!(
                    "\nNo variables. Add one with `hide profile add {} <entry>`.",
                    p.name
                );
            } else {
                println!();
                let width = p.vars.iter().map(|v| v.env_var.len()).max().unwrap_or(0);
                for var in &p.vars {
                    let target = vault
                        .get(var.entry)
                        .map_or("(deleted entry)".to_owned(), |e| format!("{:?}", e.title));
                    let field = var
                        .field
                        .as_deref()
                        .map_or("main secret".to_owned(), |f| format!("field {f:?}"));
                    println!("  {:width$}  ← {target} ({field})", var.env_var);
                }
                println!("\nUse it with: hide run --profile {} -- <command>", p.name);
            }
        }
        ProfileCommand::Create { name, description } => {
            let mut profile = Profile::new(name.trim());
            profile.description = description.unwrap_or_default();
            vault.add_profile(profile)?;
            vault.save()?;
            eprintln!("Created profile {:?}.", name.trim());
        }
        ProfileCommand::Add {
            profile,
            entry,
            env_var,
            field,
        } => {
            let id = find(&vault, &profile)?.id;
            let e = resolve(&vault, &entry)?;
            let (entry_id, title) = (e.id, e.title.clone());
            // Store the field under its own spelling, not the one typed.
            let field = match &field {
                None => None,
                Some(name) => match e.custom(name) {
                    Some(f) => Some(f.name.clone()),
                    None => bail!(
                        "{title:?} has no {name:?} field; it has: {}",
                        custom_field_list(e)
                    ),
                },
            };
            let name = match env_var.or_else(|| e.env_var().map(str::to_owned)) {
                Some(n) => n,
                None => bail!("{title:?} has no env var name; pass --as NAME"),
            };
            vault.update_profile(id, |p| p.set_var(name.clone(), entry_id, field.clone()))?;
            vault.save()?;
            match &field {
                Some(f) => eprintln!("{profile}: {name} ← {title:?} field {f:?}"),
                None => eprintln!("{profile}: {name} ← {title:?}"),
            }
        }
        ProfileCommand::RemoveVar { profile, env_var } => {
            let id = find(&vault, &profile)?.id;
            let mut removed = false;
            vault.update_profile(id, |p| removed = p.remove_var(&env_var))?;
            if !removed {
                bail!("{profile:?} has no variable {env_var}");
            }
            vault.save()?;
            eprintln!("Removed {env_var} from {profile:?}.");
        }
        ProfileCommand::Rename { profile, new_name } => {
            let id = find(&vault, &profile)?.id;
            vault.update_profile(id, |p| p.name = new_name.trim().to_owned())?;
            vault.save()?;
            eprintln!("Renamed {profile:?} to {:?}.", new_name.trim());
        }
        ProfileCommand::Delete { profile, yes } => {
            let p = find(&vault, &profile)?;
            let (id, name) = (p.id, p.name.clone());
            if !yes && !confirm(&format!("Delete profile {name:?}? Its entries are kept."))? {
                eprintln!("Cancelled.");
                return Ok(());
            }
            vault.remove_profile(id)?;
            vault.save()?;
            eprintln!("Deleted profile {name:?}.");
        }
    }
    Ok(())
}
