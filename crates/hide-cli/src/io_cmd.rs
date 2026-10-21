//! `hide import` and `hide export`.

use std::{
    fs,
    io::{IsTerminal, Read},
    path::Path,
};

use anyhow::{Context, Result, bail};
use hide_core::{
    KdfParams,
    import::{self, ImportFormat, ImportOptions, ItemStatus, PasswordCsv},
};
use zeroize::Zeroizing;

use crate::{
    Ctx,
    cli::{ExportFormat, ImportFormatArg},
    input::confirm,
};

impl From<ImportFormatArg> for ImportFormat {
    fn from(f: ImportFormatArg) -> Self {
        match f {
            ImportFormatArg::Browser => ImportFormat::BrowserCsv,
            ImportFormatArg::AppleCsv => ImportFormat::AppleCsv,
            ImportFormatArg::Bitwarden => ImportFormat::Bitwarden,
            ImportFormatArg::KeepassCsv => ImportFormat::KeepassCsv,
            ImportFormatArg::KeepassXml => ImportFormat::KeepassXml,
            ImportFormatArg::Dotenv => ImportFormat::Dotenv,
            ImportFormatArg::Hide => ImportFormat::Hide,
        }
    }
}

pub struct ImportArgs<'a> {
    pub file: &'a Path,
    pub format: Option<ImportFormatArg>,
    pub profile: Option<String>,
    pub dry_run: bool,
    pub delete_source: bool,
    pub yes: bool,
}

pub fn import(ctx: &Ctx, args: ImportArgs<'_>) -> Result<()> {
    let mut vault = ctx.unlock()?;

    let mut bytes_head = Vec::new();
    fs::File::open(args.file)
        .with_context(|| format!("couldn't read {}", args.file.display()))?
        .take(64 * 1024)
        .read_to_end(&mut bytes_head)?;
    let name = args
        .file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let format = args
        .format
        .map(ImportFormat::from)
        .or_else(|| import::detect(&name, &bytes_head));
    drop(Zeroizing::new(bytes_head));

    let mut options = ImportOptions {
        profile_name: args.profile.clone(),
        ..Default::default()
    };
    if format == Some(ImportFormat::Hide) {
        options.hide_password = Some(
            ctx.input
                .secret("Backup password", ctx.input.reads_stdin())?,
        );
    }
    let plan = import::load(args.file, format, &options)?;
    let preview = plan.preview(&vault);

    eprintln!(
        "Importing {} from {}:",
        plan.format.label(),
        args.file.display()
    );
    let count = |s: ItemStatus| preview.items.iter().filter(|i| i.status == s).count();
    for item in preview.items.iter().take(40) {
        let mark = match item.status {
            ItemStatus::New => "+",
            ItemStatus::Renamed => "~",
            ItemStatus::Duplicate => "=",
        };
        eprintln!("  {mark} {} ({})", item.title, item.kind);
    }
    if preview.items.len() > 40 {
        eprintln!("  … and {} more", preview.items.len() - 40);
    }
    for p in &preview.profiles {
        eprintln!("  + profile {p:?}");
    }
    for reason in &preview.skipped {
        eprintln!("  - skipped {reason}");
    }
    eprintln!(
        "{} new, {} renamed (title taken), {} already in the vault, {} skipped.",
        count(ItemStatus::New),
        count(ItemStatus::Renamed),
        count(ItemStatus::Duplicate),
        preview.skipped.len()
    );

    if args.dry_run {
        eprintln!("Dry run: nothing was changed.");
        return Ok(());
    }
    if !args.yes {
        if !std::io::stdin().is_terminal() {
            bail!("pass --yes to import without a confirmation prompt");
        }
        if !confirm("Import these?")? {
            eprintln!("Cancelled.");
            return Ok(());
        }
    }
    let summary = vault.import(plan)?;
    vault.save()?;
    eprintln!(
        "Imported {} entr{}{}.",
        summary.added,
        if summary.added == 1 { "y" } else { "ies" },
        if summary.profiles > 0 {
            format!(" and {} profile(s)", summary.profiles)
        } else {
            String::new()
        }
    );

    if args.delete_source {
        import::shred(args.file)
            .with_context(|| format!("couldn't delete {}", args.file.display()))?;
        eprintln!("Overwrote and deleted {}.", args.file.display());
    } else if format != Some(ImportFormat::Hide) {
        eprintln!(
            "{} holds your passwords in plain text; delete it (`--delete-source` does this).",
            args.file.display()
        );
    }
    Ok(())
}

pub fn export(ctx: &Ctx, file: &Path, format: ExportFormat, plaintext: bool) -> Result<()> {
    if file.exists() {
        bail!("{} already exists", file.display());
    }
    if format != ExportFormat::Hide && !plaintext {
        let (name, what) = match format {
            ExportFormat::Json => ("JSON", "every secret"),
            ExportFormat::GoogleCsv => ("Google CSV", "every login's password"),
            ExportFormat::AppleCsv => ("Apple CSV", "every login's password and 2FA secret"),
            _ => ("CSV", "every secret"),
        };
        bail!(
            "a {name} export writes {what} unencrypted; pass --plaintext if you really mean it, \
             or use the default encrypted backup"
        );
    }
    let vault = ctx.unlock()?;
    match format {
        ExportFormat::Hide => {
            let password = ctx.input.new_master_password("Password for the backup: ")?;
            eprintln!("Encrypting…");
            vault.export_encrypted(file, &password, KdfParams::default())?;
            eprintln!(
                "Wrote an encrypted backup to {}. Restore it with `hide import {}`.",
                file.display(),
                file.display()
            );
        }
        ExportFormat::Json | ExportFormat::Csv => {
            let text = if format == ExportFormat::Json {
                vault.export_json()
            } else {
                vault.export_csv()
            };
            fs::write(file, text.as_bytes())?;
            eprintln!(
                "warning: {} contains all your secrets in plain text. Move it somewhere safe and \
                 delete it when you're done.",
                file.display()
            );
        }
        ExportFormat::GoogleCsv | ExportFormat::AppleCsv => {
            let target = if format == ExportFormat::GoogleCsv {
                PasswordCsv::Google
            } else {
                PasswordCsv::Apple
            };
            let (text, stats) = vault.export_password_csv(target);
            fs::write(file, text.as_bytes())?;
            eprintln!(
                "Wrote {} for {} to {}.",
                count(stats.logins, "login"),
                target.label(),
                file.display()
            );
            if stats.not_logins > 0 {
                eprintln!(
                    "  Left out {} that aren't logins (API keys, tokens, notes, 2FA-only).",
                    count(stats.not_logins, "entry")
                );
            }
            if stats.without_url > 0 {
                eprintln!(
                    "  No website on {}; {} may skip those when importing.",
                    count(stats.without_url, "login"),
                    target.label()
                );
            }
            if stats.totp_left_out > 0 {
                eprintln!(
                    "  Left out {}: Google's file has no column for them (apple-csv keeps them).",
                    count(stats.totp_left_out, "2FA secret")
                );
            }
            if stats.fields_left_out > 0 {
                eprintln!(
                    "  Left out the extra fields of {}: the file has no room for them.",
                    count(stats.fields_left_out, "login")
                );
            }
            eprintln!(
                "{}",
                match target {
                    PasswordCsv::Google =>
                        "Import it at passwords.google.com > Settings > Import passwords \
                         (Google imports up to 3,000 at a time).",
                    PasswordCsv::Apple =>
                        "Import it in the Passwords app on a Mac (File > Import Passwords from File) \
                         or in iCloud Passwords for Windows.",
                }
            );
            eprintln!(
                "warning: {} holds these passwords in plain text, exactly as stored. Don't open it \
                 in a spreadsheet app (values starting with = + - @ can run as formulas), and \
                 delete it once it's imported.",
                file.display()
            );
        }
    }
    Ok(())
}

/// `1 login`, `2 logins`, `3 entries`.
fn count(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else if let Some(stem) = noun.strip_suffix('y') {
        format!("{n} {stem}ies")
    } else {
        format!("{n} {noun}s")
    }
}
