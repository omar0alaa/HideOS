mod agent;
mod backups_cmd;
mod check_cmd;
mod cli;
mod env_cmd;
mod file_cmd;
mod input;
mod io_cmd;
mod keyfile_cmd;
mod profile_cmd;
mod recovery_cmd;
mod scan_cmd;
mod trash_cmd;

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command as Process, ExitCode, Stdio},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Local, NaiveDate, TimeDelta, Utc};
use clap::Parser;
use hide_agent::{Request, Response};
use hide_core::{
    Entry, EntryKind, Field, FieldRef, KdfParams, PassphraseOptions, PasswordOptions, TotpConfig,
    Vault, card, generator, templates,
};
use zeroize::Zeroizing;

use crate::{
    cli::{AddArgs, Cli, Command, EditArgs, GenArgs, Kind, SecretSource},
    input::{Input, confirm},
};

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// What every command needs: where the vault is and how to unlock it.
pub struct Ctx {
    input: Input,
    vault: Option<PathBuf>,
    no_agent: bool,
    key_file: Option<PathBuf>,
}

impl Ctx {
    fn path(&self) -> Result<PathBuf> {
        self.vault
            .clone()
            .or_else(hide_core::default_vault_path)
            .ok_or_else(|| anyhow!("couldn't find your data directory; pass --vault <path>"))
    }

    fn unlock(&self) -> Result<Vault> {
        let path = self.path()?;
        if !path.exists() {
            bail!("no vault at {}; run `hide init` first", path.display());
        }
        let password = self.input.master_password()?;
        self.open(&path, &password)
    }

    /// Opens the vault, with the key file if it needs one.
    fn open(&self, path: &Path, password: &str) -> Result<Vault> {
        if !Vault::needs_key_file(path)? {
            return Ok(Vault::open(path, password)?);
        }
        let Some(file) = &self.key_file else {
            bail!(
                "this vault also needs its key file; pass --key-file <path> or set HIDE_KEY_FILE"
            );
        };
        let key = hide_core::KeyFile::load(file)
            .with_context(|| format!("reading the key file {}", file.display()))?;
        Ok(Vault::open_with_key_file(path, password, &key)?)
    }
}

fn run(cli: Cli) -> Result<()> {
    let ctx = Ctx {
        input: Input::new(cli.password_stdin),
        vault: cli.vault,
        no_agent: cli.no_agent,
        key_file: cli.key_file,
    };
    match cli.command {
        Command::Init => init(&ctx.path()?, &ctx.input),
        Command::Gen(args) => generate(&args),
        Command::Passwd => passwd(&ctx),
        Command::ClearClipboard { after } => clear_clipboard_later(after),
        Command::Agent => agent::status(&ctx),
        Command::Totp { name, copy } => get(&ctx, &name, FieldRef::Builtin(Field::Totp), !copy, 30),
        Command::Providers => providers(),
        Command::Check {
            breach,
            validate,
            online,
        } => check_cmd::run(&ctx, breach || online, validate || online),
        Command::Import {
            file,
            format,
            profile,
            dry_run,
            delete_source,
            yes,
        } => io_cmd::import(
            &ctx,
            io_cmd::ImportArgs {
                file: &file,
                format,
                profile,
                dry_run,
                delete_source,
                yes,
            },
        ),
        Command::Export {
            file,
            format,
            plaintext,
        } => io_cmd::export(&ctx, &file, format, plaintext),
        Command::Scan {
            path,
            git,
            staged,
            all,
            match_vault,
        } => scan_cmd::run(&ctx, path, git, staged, all, match_vault),
        Command::Keyfile(cmd) => keyfile_cmd::run(&ctx, cmd),
        Command::Recovery(cmd) => recovery_cmd::run(&ctx, cmd),
        Command::Encrypt { path, output } => file_cmd::encrypt(&ctx, &path, output),
        Command::Decrypt { file, output } => file_cmd::decrypt(&ctx, &file, output),
        Command::Run { source, command } => env_cmd::run(&ctx, &source, &command),
        Command::Env { source, format } => env_cmd::print_env(&ctx, &source, format),
        Command::Profile(cmd) => profile_cmd::run(&ctx, cmd),
        Command::Project(cmd) => env_cmd::project(&ctx, cmd),
        Command::Trash { command } => trash_cmd::run(&ctx, command),
        Command::Backups { command } => backups_cmd::run(&ctx, command),
        Command::Get {
            name,
            field,
            print,
            clear_after,
        } => get(&ctx, &name, FieldRef::parse(&field), print, clear_after),
        command => {
            let mut vault = ctx.unlock()?;
            match command {
                Command::Add(args) => add(&mut vault, args, &ctx.input),
                Command::List { query, tag, kind } => {
                    list(&vault, query.as_deref(), tag.as_deref(), kind)
                }
                Command::Show { name, reveal } => show(&vault, &name, reveal),
                Command::Edit(args) => edit(&mut vault, args, &ctx.input),
                Command::Remove { name, yes } => remove(&mut vault, &name, yes),
                _ => unreachable!("handled above"),
            }
        }
    }
}

fn init(path: &Path, input: &Input) -> Result<()> {
    if path.exists() {
        bail!("a vault already exists at {}", path.display());
    }
    let password = input.new_master_password("New master password: ")?;
    Vault::create(path, &password, KdfParams::default())?;
    eprintln!("Created vault at {}", path.display());
    Ok(())
}

fn passwd(ctx: &Ctx) -> Result<()> {
    let path = ctx.path()?;
    if !path.exists() {
        bail!("no vault at {}", path.display());
    }
    let current = ctx.input.master_password()?;
    let mut vault = ctx.open(&path, &current)?;
    let new = ctx.input.new_master_password("New master password: ")?;
    vault.change_password(&current, &new, None)?;
    eprintln!("Master password changed.");
    Ok(())
}

fn add(vault: &mut Vault, args: AddArgs, input: &Input) -> Result<()> {
    if !args.kind.can_add() {
        bail!(
            "add {} entries in the HideOS app",
            args.kind.type_name().replace('_', " ")
        );
    }
    if vault.find_by_title(&args.title).is_some() {
        bail!("an entry titled {:?} already exists", args.title);
    }
    if (args.issuer.is_some() || args.account.is_some()) && args.kind != Kind::Totp {
        bail!("--issuer/--account only apply to totp entries");
    }
    if args.totp && args.kind != Kind::Password {
        bail!(
            "--totp only applies to password entries; add a standalone 2FA secret with `hide add totp`"
        );
    }
    let secret = obtain_secret(&args.secret, input, secret_label(args.kind))?;
    let secret = secret.as_str();
    let custom = custom_fields(
        &args.fields,
        &args.plain_fields,
        ("--field", "--plain-field"),
        input,
    )?;

    // Recognise known key formats to fill in the provider and env var name.
    let (mut provider, mut env) = (args.provider.clone(), args.env.clone());
    if matches!(args.kind, Kind::ApiKey | Kind::Token) {
        let template = provider
            .as_deref()
            .and_then(templates::for_provider)
            .or_else(|| templates::detect(secret));
        if let Some(t) = template {
            provider.get_or_insert_with(|| t.id.to_owned());
            env.get_or_insert_with(|| t.env_var.to_owned());
            eprintln!(
                "{} key; env var {}. Manage keys at {}",
                t.name,
                env.as_deref().unwrap_or(""),
                t.manage_url
            );
            if custom.is_empty() && !t.extra_fields.is_empty() {
                eprintln!(
                    "{} credentials also have: {} (add them with --field/--plain-field)",
                    t.name,
                    t.extra_fields
                        .iter()
                        .map(|f| f.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
    }

    let kind = match args.kind {
        Kind::Password => EntryKind::Password {
            username: args.username.clone().unwrap_or_default(),
            password: secret.into(),
            urls: args.urls.clone(),
            totp: None,
        },
        Kind::ApiKey => EntryKind::ApiKey {
            provider: provider.unwrap_or_default(),
            key: secret.into(),
            env_var: env,
            scopes: Vec::new(),
        },
        Kind::Token => EntryKind::Token {
            provider: provider.unwrap_or_default(),
            token: secret.into(),
            env_var: env,
            scopes: Vec::new(),
        },
        Kind::Totp => EntryKind::Totp(TotpConfig::from_input(
            secret,
            &args.issuer.clone().unwrap_or_else(|| args.title.clone()),
            &args.account.clone().unwrap_or_default(),
        )?),
        Kind::Note => EntryKind::Note {
            body: secret.into(),
        },
        Kind::Card | Kind::Identity | Kind::SshKey | Kind::Passkey | Kind::FileKey => {
            unreachable!("refused above")
        }
    };
    ensure_fields_apply(
        &kind,
        args.username.is_some() || !args.urls.is_empty(),
        args.provider.is_some() || args.env.is_some(),
    )?;

    let mut entry = Entry::new(&args.title, kind).with_tags(args.tags);
    if args.totp {
        let uri = input.secret("2FA secret or otpauth:// URI", false)?;
        let username = args.username.as_deref().unwrap_or("");
        let config = TotpConfig::from_input(&uri, &args.title, username)?;
        if let EntryKind::Password { totp, .. } = &mut entry.kind {
            *totp = Some(config);
        }
    }
    if let Some(expires) = &args.expires {
        entry.expires_at = Some(parse_expiry(expires)?);
    }
    for (name, value, secret) in &custom {
        entry.set_custom(name, value.as_str(), *secret)?;
    }
    vault.add(entry)?;
    vault.save()?;
    eprintln!("Added {:?}.", args.title);
    if args.secret.generate {
        eprintln!(
            "Generated a {}-character password; run `hide get {:?}` to copy it.",
            args.secret.length, args.title
        );
    }
    Ok(())
}

fn edit(vault: &mut Vault, args: EditArgs, input: &Input) -> Result<()> {
    let entry = resolve(vault, &args.name)?;
    let id = entry.id;
    ensure_fields_apply(
        &entry.kind,
        args.username.is_some() || !args.add_urls.is_empty(),
        args.provider.is_some() || args.env.is_some(),
    )?;
    if let Some(title) = &args.title
        && vault
            .find_by_title(title)
            .is_some_and(|other| other.id != id)
    {
        bail!("an entry titled {title:?} already exists");
    }
    let expires = match (&args.expires, args.no_expiry) {
        (Some(s), _) => Some(Some(parse_expiry(s)?)),
        (None, true) => Some(None),
        (None, false) => None,
    };
    if (args.totp || args.remove_totp) && !matches!(entry.kind, EntryKind::Password { .. }) {
        bail!("--totp/--remove-totp only apply to password entries");
    }
    for name in &args.rm_fields {
        if entry.custom(name).is_none() {
            bail!(
                "{:?} has no {name:?} field; it has: {}",
                entry.title,
                custom_field_list(entry)
            );
        }
    }
    let custom = custom_fields(
        &args.set_fields,
        &args.set_plain_fields,
        ("--set-field", "--set-plain-field"),
        input,
    )?;
    let wants_secret = args.new_secret || args.secret.generate || args.secret.secret_stdin;
    if wants_secret
        && matches!(
            entry.kind,
            EntryKind::Identity { .. }
                | EntryKind::SshKey { .. }
                | EntryKind::Passkey { .. }
                | EntryKind::FileKey { .. }
        )
    {
        bail!(
            "change the secret of {} entries in the HideOS app",
            entry.kind.type_name().replace('_', " ")
        );
    }
    let new_secret = if wants_secret {
        let label = secret_label_for(&entry.kind);
        let value = obtain_secret(&args.secret, input, label)?;
        match entry.kind {
            EntryKind::Card { .. } => Some(Zeroizing::new(card::normalize_number(&value)?)),
            _ => Some(value),
        }
    } else {
        None
    };
    // A TOTP entry's new secret may be an otpauth:// URI with new settings.
    let new_totp_entry = match (&entry.kind, &new_secret) {
        (EntryKind::Totp(t), Some(s)) => Some(TotpConfig::from_input(s, &t.issuer, &t.account)?),
        _ => None,
    };
    let login_totp = if args.totp {
        let username = match &entry.kind {
            EntryKind::Password { username, .. } => username.clone(),
            _ => String::new(),
        };
        let uri = input.secret("2FA secret or otpauth:// URI", false)?;
        Some(Some(TotpConfig::from_input(&uri, &entry.title, &username)?))
    } else if args.remove_totp {
        Some(None)
    } else {
        None
    };

    let mut rejected = None;
    vault.update(id, |e| {
        if let Some(title) = args.title {
            e.title = title;
        }
        for name in &args.rm_fields {
            e.remove_custom(name);
        }
        for (name, value, secret) in &custom {
            if let Err(e) = e.set_custom(name, value.as_str(), *secret) {
                rejected.get_or_insert(e);
            }
        }
        match &mut e.kind {
            EntryKind::Password {
                username,
                urls,
                totp,
                ..
            } => {
                if let Some(u) = args.username {
                    *username = u;
                }
                urls.extend(args.add_urls);
                if let Some(new) = login_totp {
                    *totp = new;
                }
            }
            EntryKind::ApiKey {
                provider, env_var, ..
            }
            | EntryKind::Token {
                provider, env_var, ..
            } => {
                if let Some(p) = args.provider {
                    *provider = p;
                }
                if let Some(v) = args.env {
                    *env_var = Some(v);
                }
            }
            _ => {}
        }
        for tag in args.add_tags {
            if !e.tags.contains(&tag) {
                e.tags.push(tag);
            }
        }
        e.tags.retain(|t| !args.remove_tags.contains(t));
        if let Some(expires) = expires {
            e.expires_at = expires;
        }
        if args.favorite {
            e.favorite = true;
        }
        if args.unfavorite {
            e.favorite = false;
        }
        if let Some(config) = new_totp_entry {
            e.set_primary_secret(config.secret.clone());
            if let EntryKind::Totp(t) = &mut e.kind {
                *t = config;
            }
        } else if let Some(secret) = &new_secret {
            e.set_primary_secret(secret.as_str());
        }
    })?;
    if let Some(e) = rejected {
        return Err(e.into());
    }
    vault.save()?;
    eprintln!(
        "Updated {:?}.",
        vault.get(id).map_or("", |e| e.title.as_str())
    );
    Ok(())
}

fn list(vault: &Vault, query: Option<&str>, tag: Option<&str>, kind: Option<Kind>) -> Result<()> {
    let mut entries: Vec<&Entry> = vault
        .search(query.unwrap_or(""))
        .filter(|e| tag.is_none_or(|t| e.tags.iter().any(|x| x.eq_ignore_ascii_case(t))))
        .filter(|e| kind.is_none_or(|k| e.kind.type_name() == k.type_name()))
        .collect();
    if entries.is_empty() {
        eprintln!("No entries.");
        return Ok(());
    }
    entries.sort_by_key(|e| e.title.to_lowercase());

    let now = Utc::now();
    let rows: Vec<[String; 5]> = entries
        .iter()
        .map(|e| {
            let title = if e.favorite {
                format!("★ {}", e.title)
            } else {
                e.title.clone()
            };
            [
                title,
                e.kind.type_name().to_owned(),
                detail(e),
                e.tags.join(", "),
                e.expiry()
                    .map(|at| expiry_label(at, now))
                    .unwrap_or_default(),
            ]
        })
        .collect();
    print_table(&["TITLE", "TYPE", "DETAIL", "TAGS", "EXPIRES"], &rows);
    Ok(())
}

fn show(vault: &Vault, name: &str, reveal: bool) -> Result<()> {
    let e = resolve(vault, name)?;
    let hidden = "******** (use --reveal, or `hide get` to copy)";
    let secret = |s: &hide_core::SecretString| {
        if reveal {
            s.expose().to_owned()
        } else {
            hidden.to_owned()
        }
    };
    let mut lines: Vec<(&str, String)> = vec![
        ("Title", e.title.clone()),
        ("Type", e.kind.type_name().to_owned()),
    ];
    match &e.kind {
        EntryKind::Password {
            username,
            password,
            urls,
            totp,
        } => {
            lines.push(("Username", username.clone()));
            lines.push(("Password", secret(password)));
            if !urls.is_empty() {
                lines.push(("URLs", urls.join(", ")));
            }
            if let Some(t) = totp {
                lines.push(("2FA", format!("{} ({})", t.issuer, secret(&t.secret))));
                if reveal && let Ok(code) = t.now() {
                    lines.push((
                        "2FA code",
                        format!("{} (valid for {} s)", code.code, code.remaining),
                    ));
                }
            }
        }
        EntryKind::ApiKey {
            provider,
            key: value,
            env_var,
            scopes,
        }
        | EntryKind::Token {
            provider,
            token: value,
            env_var,
            scopes,
        } => {
            if !provider.is_empty() {
                lines.push(("Provider", provider.clone()));
            }
            if let Some(t) = templates::for_provider(provider) {
                lines.push(("Manage at", t.manage_url.to_owned()));
            }
            lines.push((
                if matches!(e.kind, EntryKind::ApiKey { .. }) {
                    "Key"
                } else {
                    "Token"
                },
                secret(value),
            ));
            if let Some(v) = env_var {
                lines.push(("Env var", v.clone()));
            }
            if !scopes.is_empty() {
                lines.push(("Scopes", scopes.join(", ")));
            }
        }
        EntryKind::Totp(t) => {
            lines.push(("Issuer", t.issuer.clone()));
            lines.push(("Account", t.account.clone()));
            lines.push(("Secret", secret(&t.secret)));
            lines.push((
                "Settings",
                format!("{} digits, {} s, {:?}", t.digits, t.period, t.algorithm),
            ));
            if reveal && let Ok(code) = t.now() {
                lines.push((
                    "Code",
                    format!("{} (valid for {} s)", code.code, code.remaining),
                ));
            }
        }
        EntryKind::Note { body } => lines.push(("Note", secret(body))),
        EntryKind::Card {
            holder,
            number,
            expiry,
            cvv,
            pin,
            brand,
        } => {
            if !holder.is_empty() {
                lines.push(("Holder", holder.clone()));
            }
            let number = if reveal {
                number.expose().to_owned()
            } else {
                format!("•••• {}", card::last_four(number.expose()))
            };
            lines.push(("Number", number));
            if !brand.is_empty() {
                lines.push(("Brand", brand.clone()));
            }
            if !expiry.is_empty() {
                lines.push(("Expiry", expiry.clone()));
            }
            if !cvv.is_empty() {
                lines.push(("CVV", secret(cvv)));
            }
            if !pin.is_empty() {
                lines.push(("PIN", secret(pin)));
            }
        }
        EntryKind::Identity {
            full_name,
            email,
            phone,
            company,
            address1,
            address2,
            city,
            region,
            postal_code,
            country,
        } => {
            for (label, value) in [
                ("Name", full_name),
                ("Email", email),
                ("Phone", phone),
                ("Company", company),
                ("Address", address1),
                ("", address2),
                ("City", city),
                ("Region", region),
                ("Postal code", postal_code),
                ("Country", country),
            ] {
                if !value.is_empty() {
                    lines.push((label, value.clone()));
                }
            }
        }
        EntryKind::SshKey {
            private_key,
            public_key,
            fingerprint,
            key_type,
        } => {
            lines.push(("Key type", key_type.clone()));
            lines.push(("Fingerprint", fingerprint.clone()));
            lines.push(("Public key", public_key.clone()));
            lines.push(("Private key", secret(private_key)));
        }
        // The private key isn't shown even with --reveal: it only signs in.
        EntryKind::Passkey {
            rp_id,
            rp_name,
            user_name,
            user_display_name,
            ..
        } => {
            lines.push(("Site", rp_id.clone()));
            if !rp_name.is_empty() && rp_name != rp_id {
                lines.push(("Site name", rp_name.clone()));
            }
            lines.push(("User name", user_name.clone()));
            if !user_display_name.is_empty() && user_display_name != user_name {
                lines.push(("Display name", user_display_name.clone()));
            }
        }
        EntryKind::FileKey {
            key,
            file_name,
            file_size,
        } => {
            lines.push(("File", file_name.clone()));
            lines.push(("Size", format_size(*file_size)));
            lines.push(("Key", secret(key)));
        }
    }
    for field in &e.fields {
        let value = if field.secret {
            secret(&field.value)
        } else {
            field.value.expose().to_owned()
        };
        lines.push((field.name.as_str(), value));
    }
    if !e.tags.is_empty() {
        lines.push(("Tags", e.tags.join(", ")));
    }
    if e.favorite {
        lines.push(("Favorite", "yes".into()));
    }
    if !e.notes.is_empty() {
        lines.push(("Notes", secret(&e.notes)));
    }
    if let Some(at) = e.expiry() {
        lines.push(("Expires", expiry_label(at, Utc::now())));
    }
    for (i, a) in e.attachments.iter().enumerate() {
        let label = if i == 0 { "Attachments" } else { "" };
        lines.push((label, format!("{} ({})", a.name, format_size(a.size))));
    }
    lines.push(("Created", local_time(e.created)));
    lines.push(("Updated", local_time(e.updated)));
    if let Some(at) = e.last_used {
        lines.push(("Last used", local_time(at)));
    }
    if !e.history.is_empty() {
        lines.push(("History", format!("{} previous value(s)", e.history.len())));
    }

    let width = lines.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    for (key, value) in lines {
        println!("{key:>width$}  {value}");
    }
    Ok(())
}

fn get(ctx: &Ctx, name: &str, field: FieldRef, print: bool, clear_after: u64) -> Result<()> {
    let request = Request::Get {
        entry: name.to_owned(),
        field: field.clone(),
        context: hide_agent::Context {
            cwd: std::env::current_dir()
                .ok()
                .map(|d| d.display().to_string()),
            command: Some(format!("hide get {name}")),
        },
    };
    let (title, value) = match agent::ask(ctx, request)? {
        Some(Response::Secret { title, value }) => {
            (title, Zeroizing::new(value.expose().to_owned()))
        }
        Some(other) => bail!("unexpected reply from HideOS: {other:?}"),
        None => {
            let mut vault = ctx.unlock()?;
            let e = vault.lookup(name)?;
            let (id, title) = (e.id, e.title.clone());
            let value = e
                .field_ref(&field)
                .map(|v| Zeroizing::new(v.into_owned()))
                .ok_or_else(|| {
                    anyhow!(
                        "{title:?} has no {}; it has: {}",
                        field.label(),
                        available_fields(e)
                    )
                })?;
            vault.mark_used(id)?;
            if let Err(e) = vault.save() {
                eprintln!("warning: couldn't record last use: {e}");
            }
            (title, value)
        }
    };

    if print {
        let mut out = io::stdout().lock();
        out.write_all(value.as_bytes())?;
        out.write_all(
            b"
",
        )?;
    } else {
        hide_clipboard::copy_secret(&value).context("couldn't copy to the clipboard")?;
        if clear_after > 0 {
            schedule_clipboard_clear(&value, clear_after)?;
            eprintln!("Copied {title:?} to the clipboard; it clears in {clear_after} s.");
        } else {
            eprintln!("Copied {title:?} to the clipboard.");
        }
    }
    Ok(())
}

fn remove(vault: &mut Vault, name: &str, yes: bool) -> Result<()> {
    let e = resolve(vault, name)?;
    let (id, title) = (e.id, e.title.clone());
    if !yes
        && !confirm(&format!(
            "Delete {title:?}? It stays in the Trash for 30 days."
        ))?
    {
        eprintln!("Cancelled.");
        return Ok(());
    }
    vault.remove(id)?;
    vault.save()?;
    eprintln!("Deleted {title:?}.");
    Ok(())
}

fn generate(args: &GenArgs) -> Result<()> {
    let generated = if args.passphrase {
        generator::passphrase(&PassphraseOptions {
            words: args.words,
            separator: args.separator.clone(),
            capitalize: args.capitalize,
            include_number: args.number,
        })?
    } else {
        generator::password(&PasswordOptions {
            length: args.length,
            lowercase: !args.no_lower,
            uppercase: !args.no_upper,
            digits: !args.no_digits,
            symbols: !args.no_symbols,
            avoid_ambiguous: args.avoid_ambiguous,
        })?
    };
    let value = generated.value.expose();
    if args.copy {
        hide_clipboard::copy_secret(value).context("couldn't copy to the clipboard")?;
        schedule_clipboard_clear(value, 30)?;
        eprintln!("Copied to the clipboard; it clears in 30 s.");
    } else {
        println!("{value}");
    }
    eprintln!("~{:.0} bits of entropy", generated.entropy_bits);
    Ok(())
}

/// Hands the secret to a detached copy of ourselves over stdin (never argv,
/// which other processes can read), so `hide` can exit right away.
fn schedule_clipboard_clear(secret: &str, after: u64) -> Result<()> {
    let mut cmd = Process::new(std::env::current_exe()?);
    cmd.args(["__clear-clipboard", &after.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .context("couldn't start the clipboard cleaner")?;
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(secret.as_bytes())?;
    Ok(())
}

fn clear_clipboard_later(after: u64) -> Result<()> {
    let mut secret = Zeroizing::new(String::new());
    io::stdin().lock().read_to_string(&mut secret)?;
    thread::sleep(Duration::from_secs(after));
    hide_clipboard::clear_if_unchanged(&secret)?;
    Ok(())
}

fn providers() -> Result<()> {
    let rows: Vec<[String; 4]> = templates::TEMPLATES
        .iter()
        .map(|t| {
            let prefixes = if t.prefixes.is_empty() {
                "-".to_owned()
            } else {
                t.prefixes.join(" ")
            };
            [
                t.id.to_owned(),
                t.env_var.to_owned(),
                prefixes,
                t.manage_url.to_owned(),
            ]
        })
        .collect();
    print_table(
        &["PROVIDER", "ENV VAR", "KEY PREFIXES", "MANAGE KEYS"],
        &rows,
    );
    Ok(())
}

fn obtain_secret(src: &SecretSource, input: &Input, label: &str) -> Result<Zeroizing<String>> {
    if src.generate {
        let generated = generator::password(&PasswordOptions {
            length: src.length,
            ..Default::default()
        })?;
        return Ok(Zeroizing::new(generated.value.expose().to_owned()));
    }
    input.secret(label, src.secret_stdin)
}

pub(crate) fn resolve<'a>(vault: &'a Vault, name: &str) -> Result<&'a Entry> {
    Ok(vault.lookup(name)?)
}

/// Repeated `--field`/`--plain-field` arguments, as (name, value, secret).
fn custom_fields(
    secret_args: &[String],
    plain_args: &[String],
    flags: (&str, &str),
    input: &Input,
) -> Result<Vec<(String, Zeroizing<String>, bool)>> {
    let mut out = Vec::new();
    for (args, secret, flag) in [(secret_args, true, flags.0), (plain_args, false, flags.1)] {
        for arg in args {
            let (name, value) = parse_field_arg(arg, flag, secret, input)?;
            out.push((name, value, secret));
        }
    }
    Ok(out)
}

/// `NAME=VALUE`, or a bare `NAME` to be prompted for a hidden value.
fn parse_field_arg(
    arg: &str,
    flag: &str,
    secret: bool,
    input: &Input,
) -> Result<(String, Zeroizing<String>)> {
    if let Some((name, value)) = arg.split_once('=') {
        return Ok((name.trim().to_owned(), Zeroizing::new(value.to_owned())));
    }
    let name = arg.trim().to_owned();
    if !secret {
        bail!("{flag} needs NAME=VALUE (got {arg:?})");
    }
    if input.reads_stdin() {
        bail!(
            "{flag} {name:?} has no value and stdin is taken by the master password; use {flag} NAME=VALUE"
        );
    }
    Ok((name.clone(), input.secret(&name, false)?))
}

/// Field names `hide get` would accept for this entry.
fn available_fields(e: &Entry) -> String {
    const BUILTINS: [Field; 6] = [
        Field::Secret,
        Field::Username,
        Field::Notes,
        Field::Url,
        Field::Env,
        Field::Totp,
    ];
    let names: Vec<String> = BUILTINS
        .iter()
        .filter(|f| e.field(**f).is_some())
        .map(|f| FieldRef::Builtin(*f).to_string())
        .chain(e.custom_names().map(str::to_owned))
        .collect();
    names.join(", ")
}

/// This entry's custom field names, or `none`.
pub(crate) fn custom_field_list(e: &Entry) -> String {
    let names: Vec<&str> = e.custom_names().collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

fn ensure_fields_apply(kind: &EntryKind, login_fields: bool, key_fields: bool) -> Result<()> {
    if login_fields && !matches!(kind, EntryKind::Password { .. }) {
        bail!("--username/--url only apply to password entries");
    }
    if key_fields && !matches!(kind, EntryKind::ApiKey { .. } | EntryKind::Token { .. }) {
        bail!("--provider/--env only apply to api-key and token entries");
    }
    Ok(())
}

fn secret_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Password => "Password",
        Kind::ApiKey => "API key",
        Kind::Token => "Token",
        Kind::Totp => "TOTP secret",
        Kind::Note => "Note",
        Kind::Card => "Card number",
        Kind::Identity => "Secret",
        Kind::SshKey | Kind::Passkey => "Private key",
        Kind::FileKey => "File key",
    }
}

fn secret_label_for(kind: &EntryKind) -> &'static str {
    match kind {
        EntryKind::Password { .. } => "New password",
        EntryKind::ApiKey { .. } => "New API key",
        EntryKind::Token { .. } => "New token",
        EntryKind::Totp(_) => "New TOTP secret",
        EntryKind::Note { .. } => "New note",
        EntryKind::Card { .. } => "New card number",
        EntryKind::SshKey { .. } => "New private key",
        EntryKind::Identity { .. } | EntryKind::Passkey { .. } | EntryKind::FileKey { .. } => {
            "New secret"
        }
    }
}

fn detail(e: &Entry) -> String {
    match &e.kind {
        EntryKind::Password { username, .. } => username.clone(),
        EntryKind::ApiKey {
            provider, env_var, ..
        }
        | EntryKind::Token {
            provider, env_var, ..
        } => match env_var {
            Some(v) => format!("{provider} ({v})"),
            None => provider.clone(),
        },
        EntryKind::Totp(t) => format!("{}: {}", t.issuer, t.account),
        EntryKind::Note { .. } => String::new(),
        EntryKind::Card { number, brand, .. } => {
            format!("{brand} •••• {}", card::last_four(number.expose()))
                .trim()
                .to_owned()
        }
        EntryKind::Identity {
            full_name, email, ..
        } => match (full_name.is_empty(), email.is_empty()) {
            (false, false) => format!("{full_name} <{email}>"),
            (false, true) => full_name.clone(),
            _ => email.clone(),
        },
        EntryKind::SshKey {
            key_type,
            fingerprint,
            ..
        } => format!("{key_type} {fingerprint}"),
        EntryKind::Passkey {
            rp_id, user_name, ..
        } => format!("{user_name} @ {rp_id}"),
        EntryKind::FileKey { file_name, .. } => file_name.clone(),
    }
}

/// `512 B`, `12.3 KB`, `1.0 MB`.
fn format_size(bytes: u64) -> String {
    match bytes {
        b if b < 1024 => format!("{b} B"),
        b if b < 1024 * 1024 => format!("{:.1} KB", b as f64 / 1024.0),
        b => format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)),
    }
}

/// `YYYY-MM-DD` (end of that day, UTC) or `<n>d` from now.
fn parse_expiry(s: &str) -> Result<DateTime<Utc>> {
    let s = s.trim();
    if let Some(days) = s.strip_suffix('d') {
        let days: i64 = days
            .parse()
            .with_context(|| format!("invalid expiry {s:?}: use YYYY-MM-DD or e.g. 90d"))?;
        let delta = TimeDelta::try_days(days).ok_or_else(|| anyhow!("expiry {s:?} is too far"))?;
        return Ok(Utc::now() + delta);
    }
    let date = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .with_context(|| format!("invalid expiry {s:?}: use YYYY-MM-DD or e.g. 90d"))?;
    Ok(date
        .and_hms_opt(23, 59, 59)
        .expect("valid time of day")
        .and_utc())
}

fn expiry_label(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let date = at.with_timezone(&Local).format("%Y-%m-%d");
    if at <= now {
        return format!("EXPIRED {date}");
    }
    let days = (at - now).num_days();
    match days {
        0 => format!("today {date}"),
        1 => format!("in 1 day {date}"),
        n => format!("in {n} days {date}"),
    }
}

fn local_time(at: DateTime<Utc>) -> String {
    at.with_timezone(&Local)
        .format("%Y-%m-%d %H:%M")
        .to_string()
}

pub(crate) fn print_table<const N: usize>(headers: &[&str; N], rows: &[[String; N]]) {
    let mut widths = headers.map(|h| h.chars().count());
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let mut out = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i + 1 == N {
                out.push_str(cell);
            } else {
                out.push_str(&format!("{cell:<w$}  ", w = widths[i]));
            }
        }
        println!("{}", out.trim_end());
    };
    line(headers.to_vec());
    for row in rows {
        line(row.iter().map(String::as_str).collect());
    }
}
