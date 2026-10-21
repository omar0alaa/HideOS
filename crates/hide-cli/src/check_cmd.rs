//! `hide check`: the vault health report, plus optional online checks.

use anyhow::Result;
use chrono::{Local, Utc};
use hide_core::{EntryKind, Uuid, Vault, health};
use hide_net::validate::{self, Credential, KeyStatus};

use crate::Ctx;

pub fn run(ctx: &Ctx, breach: bool, validate_keys: bool) -> Result<()> {
    let mut vault = ctx.unlock()?;
    let report = health::report(&vault, Utc::now());
    print_report(&report);

    if breach {
        check_breaches(&vault)?;
    }
    if validate_keys {
        check_keys(&mut vault)?;
    }
    if !breach && !validate_keys {
        println!(
            "\nOnline checks are off. `hide check --breach` checks passwords against \
             Have I Been Pwned; `--validate` asks providers whether keys still work."
        );
    }
    Ok(())
}

fn section(title: &str, count: usize) -> bool {
    if count > 0 {
        println!("\n{title} ({count})");
    }
    count > 0
}

fn width<'a>(titles: impl Iterator<Item = &'a str>) -> usize {
    titles.map(|t| t.chars().count()).max().unwrap_or(0)
}

fn print_report(r: &health::HealthReport) {
    println!("Vault health: {}/100", r.score);
    if r.issue_count() == 0 {
        println!("No issues found.");
    }

    if section("Expired", r.expired.len()) {
        let w = width(r.expired.iter().map(|x| x.entry.title.as_str()));
        for x in &r.expired {
            println!("  {:w$}  expired {} days ago", x.entry.title, -x.days_left);
        }
    }
    if section("Expiring soon", r.expiring.len()) {
        let w = width(r.expiring.iter().map(|x| x.entry.title.as_str()));
        for x in &r.expiring {
            let date = x.expires_at.with_timezone(&Local).format("%Y-%m-%d");
            let when = match x.days_left {
                0 => "today".to_owned(),
                1 => "in 1 day".to_owned(),
                n => format!("in {n} days"),
            };
            println!("  {:w$}  {when} ({date})", x.entry.title);
        }
    }
    if section("Weak passwords", r.weak.len()) {
        let w = width(r.weak.iter().map(|x| x.entry.title.as_str()));
        for x in &r.weak {
            let label = ["trivial", "very weak", "weak"][usize::from(x.score.min(2))];
            match &x.warning {
                Some(warning) => println!("  {:w$}  {label}: {warning}", x.entry.title),
                None => println!("  {:w$}  {label}", x.entry.title),
            }
        }
    }
    if section("Reused passwords", r.reused.len()) {
        for group in &r.reused {
            let titles: Vec<&str> = group.iter().map(|e| e.title.as_str()).collect();
            println!("  {}", titles.join(", "));
        }
    }
    if section("Duplicate API keys", r.duplicate_keys.len()) {
        for group in &r.duplicate_keys {
            let titles: Vec<&str> = group.iter().map(|e| e.title.as_str()).collect();
            println!("  {} (same key)", titles.join(", "));
        }
    }
    if section(
        &format!(
            "Keys due for rotation (> {} days)",
            health::KEY_ROTATION_DAYS
        ),
        r.keys_to_rotate.len(),
    ) {
        let w = width(r.keys_to_rotate.iter().map(|x| x.entry.title.as_str()));
        for x in &r.keys_to_rotate {
            println!("  {:w$}  {} days old", x.entry.title, x.age_days);
        }
    }
    if section(
        &format!("Old passwords (> {} days)", health::OLD_PASSWORD_DAYS),
        r.old_passwords.len(),
    ) {
        let w = width(r.old_passwords.iter().map(|x| x.entry.title.as_str()));
        for x in &r.old_passwords {
            println!("  {:w$}  {} days old", x.entry.title, x.age_days);
        }
    }
}

fn check_breaches(vault: &Vault) -> Result<()> {
    let logins: Vec<(&str, &str)> = vault
        .entries()
        .iter()
        .filter_map(|e| match &e.kind {
            EntryKind::Password { password, .. } if !password.is_empty() => {
                Some((e.title.as_str(), password.expose()))
            }
            _ => None,
        })
        .collect();
    println!(
        "\nBreach check (Have I Been Pwned, {} passwords)",
        logins.len()
    );
    if logins.is_empty() {
        return Ok(());
    }
    let counts = hide_net::hibp::breach_counts(logins.iter().map(|(_, p)| *p))?;
    let w = width(logins.iter().map(|(t, _)| *t));
    let mut found = 0;
    for ((title, _), count) in logins.iter().zip(counts) {
        if count > 0 {
            found += 1;
            println!("  {title:w$}  seen {count} times in breaches; change it");
        }
    }
    if found == 0 {
        println!("  None of your passwords appear in known breaches.");
    }
    Ok(())
}

fn check_keys(vault: &mut Vault) -> Result<()> {
    // Each credential carries the entry's custom fields too, for providers
    // that need a companion value (Client ID, Account SID, AWS secret key).
    let keys: Vec<(Uuid, String, String, Credential)> = vault
        .entries()
        .iter()
        .filter_map(|e| match &e.kind {
            EntryKind::ApiKey { provider, .. } | EntryKind::Token { provider, .. } => {
                let provider = validate::supported(provider)?;
                Some((
                    e.id,
                    e.title.clone(),
                    provider.to_owned(),
                    Credential::from_entry(e)?,
                ))
            }
            _ => None,
        })
        .collect();
    println!("\nKey checks ({} with a supported provider)", keys.len());
    let w = width(keys.iter().map(|k| k.1.as_str()));
    let mut changed = false;
    for (id, title, provider, credential) in keys {
        let status = validate::check(&provider, &credential);
        drop(credential);
        match status {
            KeyStatus::Valid {
                detail,
                expires_at,
                scopes,
            } => {
                let mut parts = vec!["valid".to_owned()];
                parts.extend(detail);
                if let Some(at) = expires_at {
                    parts.push(format!(
                        "expires {}",
                        at.with_timezone(&Local).format("%Y-%m-%d")
                    ));
                }
                if let Some(s) = scopes.as_ref().filter(|s| !s.is_empty()) {
                    parts.push(s.join(", "));
                }
                println!("  {title:w$}  {}", parts.join(" · "));
                changed |= apply_reported(vault, id, expires_at, scopes)?;
            }
            KeyStatus::Invalid { http_status } => {
                println!(
                    "  {title:w$}  REJECTED by {provider} (HTTP {http_status}); revoked or expired?"
                );
            }
            KeyStatus::Unknown { reason } => println!("  {title:w$}  couldn't check: {reason}"),
        }
    }
    if changed {
        vault.save()?;
        println!("  Updated expiry dates and scopes reported by the providers.");
    }
    Ok(())
}

/// Copies provider-reported expiry and scopes onto the entry when they differ.
fn apply_reported(
    vault: &mut Vault,
    id: Uuid,
    expires_at: Option<chrono::DateTime<Utc>>,
    scopes: Option<Vec<String>>,
) -> Result<bool> {
    let Some(e) = vault.get(id) else {
        return Ok(false);
    };
    let current_scopes = match &e.kind {
        EntryKind::ApiKey { scopes, .. } | EntryKind::Token { scopes, .. } => scopes.clone(),
        _ => Vec::new(),
    };
    let new_expiry = expires_at.filter(|at| e.expires_at != Some(*at));
    let new_scopes = scopes.filter(|s| !s.is_empty() && *s != current_scopes);
    if new_expiry.is_none() && new_scopes.is_none() {
        return Ok(false);
    }
    vault.update(id, |e| {
        if let Some(at) = new_expiry {
            e.expires_at = Some(at);
        }
        if let (Some(s), EntryKind::ApiKey { scopes, .. } | EntryKind::Token { scopes, .. }) =
            (new_scopes, &mut e.kind)
        {
            *scopes = s;
        }
    })?;
    Ok(true)
}
