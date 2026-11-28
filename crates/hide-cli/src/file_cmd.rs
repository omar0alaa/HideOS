//! `hide encrypt` and `hide decrypt`: files protected by a password of their
//! own. The vault isn't opened.

use std::{
    fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

use anyhow::{Result, bail};
use hide_core::filecrypt::{self, Lock};

use crate::Ctx;

/// Prints `\r  NN%` to stderr when it changes, if stderr is a terminal.
struct Percent {
    total: u64,
    shown: Option<u64>,
    enabled: bool,
}

impl Percent {
    fn new(total: u64) -> Self {
        Self {
            total,
            shown: None,
            enabled: total > 0 && io::stderr().is_terminal(),
        }
    }

    fn update(&mut self, done: u64) {
        if !self.enabled {
            return;
        }
        let percent = (u128::from(done) * 100 / u128::from(self.total)).min(100) as u64;
        if self.shown != Some(percent) {
            self.shown = Some(percent);
            eprint!("\r  {percent}%");
            let _ = io::stderr().flush();
        }
    }

    fn finish(&self) {
        if self.shown.is_some() {
            eprintln!();
        }
    }
}

pub fn encrypt(ctx: &Ctx, path: &Path, output: Option<PathBuf>) -> Result<()> {
    if !path.exists() {
        bail!("{} doesn't exist", path.display());
    }
    let output = match output {
        Some(output) => output,
        None => {
            let id = hide_core::crypto::random_array::<4>()?;
            let name = format!(
                "encrypted-{}.bin",
                id.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from(&name), |dir| dir.join(&name))
        }
    };
    if output.exists() {
        bail!("{} already exists", output.display());
    }
    let password = ctx.input.new_file_password()?;
    let mut percent = Percent::new(filecrypt::source_size(path));
    let sealed = filecrypt::encrypt(path, &output, &Lock::Password(&password), &mut |done| {
        percent.update(done);
        true
    })?;
    percent.finish();
    eprintln!(
        "Encrypted to {} ({} bytes). It can't be told apart from random data. The original is untouched.",
        output.display(),
        sealed.file_bytes
    );
    Ok(())
}

pub fn decrypt(ctx: &Ctx, file: &Path, output: Option<PathBuf>) -> Result<()> {
    if !file.exists() {
        bail!("{} doesn't exist", file.display());
    }
    let folder = match output {
        Some(folder) => folder,
        None => std::env::current_dir()?,
    };
    let password = ctx.input.file_password()?;
    let mut percent = Percent::new(fs::metadata(file)?.len());
    let opened = filecrypt::decrypt(file, &folder, &Lock::Password(&password), &mut |done| {
        percent.update(done);
        true
    })?;
    percent.finish();
    eprintln!("Decrypted to {}.", opened.path.display());
    Ok(())
}
