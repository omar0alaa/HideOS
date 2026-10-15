//! `hide scan`: find leaked secrets in files, git history or staged changes.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail};
use hide_core::scan::{Finding, FindingKind, Scanner};

use crate::Ctx;

const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

struct Hit {
    location: String,
    finding: Finding,
}

pub fn run(
    ctx: &Ctx,
    path: Option<PathBuf>,
    git: bool,
    staged: bool,
    all: bool,
    vault: bool,
) -> Result<()> {
    let root = path.unwrap_or_else(|| PathBuf::from("."));
    let mut scanner = Scanner::new();
    if vault {
        scanner = scanner.with_vault_secrets(&ctx.unlock()?);
    }

    let (hits, scanned) = if staged {
        scan_diff(&scanner, &root, &["diff", "--cached", "--no-color", "-U0"])?
    } else if git {
        scan_diff(
            &scanner,
            &root,
            &[
                "log",
                "-p",
                "--all",
                "--no-color",
                "-U0",
                "--format=commit %h",
            ],
        )?
    } else {
        scan_files(&scanner, &root, all)?
    };

    for hit in &hits {
        let what = match &hit.finding.kind {
            FindingKind::VaultSecret { entry, field } => match field {
                Some(f) => format!("your {f:?} field from {entry:?}"),
                None => format!("your secret from {entry:?}"),
            },
            FindingKind::KnownFormat { provider } => format!("{provider} key format"),
        };
        println!(
            "{}:{}:{}  {what}  {}",
            hit.location, hit.finding.line, hit.finding.column, hit.finding.preview
        );
    }
    let mode = if staged {
        "staged changes"
    } else if git {
        "git history"
    } else {
        "files"
    };
    if hits.is_empty() {
        eprintln!("No secrets found in {scanned} {mode}.");
        if !vault {
            eprintln!(
                "Add --match-vault to also search for the exact secrets stored in your vault."
            );
        }
        return Ok(());
    }
    eprintln!(
        "\n{} possible secret{} in {mode}. Remove them, and rotate any that were committed or shared.",
        hits.len(),
        if hits.len() == 1 { "" } else { "s" }
    );
    std::process::exit(1);
}

/// Walks `root`, honouring .gitignore unless `all`. Dotfiles like `.env` are
/// included because that's exactly where keys end up.
fn scan_files(scanner: &Scanner, root: &Path, all: bool) -> Result<(Vec<Hit>, String)> {
    if root.is_file() {
        let hits = scan_file(scanner, root)?
            .into_iter()
            .map(|finding| Hit {
                location: root.display().to_string(),
                finding,
            })
            .collect();
        return Ok((hits, "1 of".into()));
    }
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(!all)
        .git_exclude(!all)
        .ignore(!all)
        .filter_entry(|e| e.file_name() != ".git")
        .build();
    let mut hits = Vec::new();
    let mut files = 0;
    for entry in walker {
        let entry = entry?;
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        files += 1;
        let path = entry.path();
        let display = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();
        for finding in scan_file(scanner, path).unwrap_or_default() {
            hits.push(Hit {
                location: display.clone(),
                finding,
            });
        }
    }
    Ok((hits, files.to_string()))
}

/// Skips large and binary files (a NUL byte in the first 8 KiB).
fn scan_file(scanner: &Scanner, path: &Path) -> Result<Vec<Finding>> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_FILE_BYTES {
        return Ok(Vec::new());
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    fs::File::open(path)?.read_to_end(&mut bytes)?;
    if bytes.iter().take(8192).any(|b| *b == 0) {
        return Ok(Vec::new());
    }
    Ok(scanner.scan(&String::from_utf8_lossy(&bytes)))
}

/// Scans the added lines of `git <args>` output, tracking the commit, file
/// and new-file line number of each.
fn scan_diff(scanner: &Scanner, root: &Path, args: &[&str]) -> Result<(Vec<Hit>, String)> {
    let dir = if root.is_dir() {
        root
    } else {
        root.parent().unwrap_or(Path::new("."))
    };
    let program = which::which("git").context("git isn't installed or isn't on PATH")?;
    let output = Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .context("couldn't run git")?;
    if !output.status.success() {
        bail!(
            "git failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&output.stdout);

    let mut hits = Vec::new();
    let (mut commit, mut file, mut line_no) = (None::<String>, String::new(), 0usize);
    let mut commits = 0;
    for line in text.lines() {
        if let Some(hash) = line.strip_prefix("commit ") {
            commit = Some(hash.trim().to_owned());
            commits += 1;
        } else if let Some(path) = line.strip_prefix("+++ ") {
            file = path.trim_start_matches("b/").to_owned();
        } else if line.starts_with("@@") {
            // "@@ -a,b +c,d @@": added lines start at c.
            line_no = line
                .split_whitespace()
                .find_map(|part| part.strip_prefix('+'))
                .and_then(|range| range.split(',').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(1);
        } else if let Some(added) = line.strip_prefix('+') {
            for mut finding in scanner.scan(added) {
                finding.line = line_no;
                let location = match &commit {
                    Some(c) => format!("{c}:{file}"),
                    None => file.clone(),
                };
                hits.push(Hit { location, finding });
            }
            line_no += 1;
        }
    }
    let scanned = if args[0] == "log" {
        format!("{commits} commits of")
    } else {
        "the".to_owned()
    };
    Ok((hits, scanned))
}
