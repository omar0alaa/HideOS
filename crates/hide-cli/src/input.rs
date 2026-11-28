use std::io::{self, BufRead, IsTerminal, Read, Write};

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

pub const MIN_MASTER_PASSWORD_LEN: usize = 8;

/// Reads passwords and secrets from the console, or from stdin for scripting.
/// With `--password-stdin` the master password is stdin's first line, and a
/// `--secret-stdin` secret is everything after it.
pub struct Input {
    password_stdin: bool,
}

impl Input {
    pub fn new(password_stdin: bool) -> Self {
        Self { password_stdin }
    }

    /// Whether passwords come from stdin rather than the terminal.
    pub fn reads_stdin(&self) -> bool {
        self.password_stdin
    }

    pub fn master_password(&self) -> Result<Zeroizing<String>> {
        if self.password_stdin {
            return read_stdin_line().context("reading master password from stdin");
        }
        prompt_hidden("Master password: ")
    }

    pub fn new_master_password(&self, prompt: &str) -> Result<Zeroizing<String>> {
        let password = if self.password_stdin {
            read_stdin_line().context("reading new master password from stdin")?
        } else {
            let first = prompt_hidden(prompt)?;
            let second = prompt_hidden("Repeat it: ")?;
            if *first != *second {
                bail!("passwords don't match");
            }
            first
        };
        if password.chars().count() < MIN_MASTER_PASSWORD_LEN {
            bail!("master password must be at least {MIN_MASTER_PASSWORD_LEN} characters");
        }
        Ok(password)
    }

    /// A line of input (a recovery code, say): stdin's next line with
    /// `--password-stdin`, otherwise a hidden prompt.
    pub fn line(&self, prompt: &str) -> Result<Zeroizing<String>> {
        if self.password_stdin {
            return read_stdin_line();
        }
        prompt_hidden(prompt)
    }

    /// The password for a new encrypted file, asked for twice.
    pub fn new_file_password(&self) -> Result<Zeroizing<String>> {
        let password = if self.password_stdin {
            read_stdin_line().context("reading the file password from stdin")?
        } else {
            let first = prompt_hidden("Password for this file: ")?;
            let second = prompt_hidden("Repeat it: ")?;
            if *first != *second {
                bail!("passwords don't match");
            }
            first
        };
        if password.chars().count() < MIN_MASTER_PASSWORD_LEN {
            bail!("the password must be at least {MIN_MASTER_PASSWORD_LEN} characters");
        }
        Ok(password)
    }

    /// The password of an existing encrypted file.
    pub fn file_password(&self) -> Result<Zeroizing<String>> {
        if self.password_stdin {
            return read_stdin_line().context("reading the file password from stdin");
        }
        prompt_hidden("Password for this file: ")
    }

    /// A secret value: the rest of stdin with `from_stdin`, otherwise a hidden prompt.
    pub fn secret(&self, label: &str, from_stdin: bool) -> Result<Zeroizing<String>> {
        let value = if from_stdin {
            let mut rest = Zeroizing::new(String::new());
            io::stdin().lock().read_to_string(&mut rest)?;
            let trimmed = rest.trim_end_matches(['\r', '\n']).len();
            rest.truncate(trimmed);
            rest
        } else {
            prompt_hidden(&format!("{label}: "))?
        };
        if value.is_empty() {
            bail!("{label} can't be empty");
        }
        Ok(value)
    }
}

pub fn confirm(question: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        bail!("refusing to ask for confirmation without a terminal; pass --yes");
    }
    eprint!("{question} [y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

fn prompt_hidden(prompt: &str) -> Result<Zeroizing<String>> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .context("couldn't read from the terminal (use --password-stdin when scripting)")
}

fn read_stdin_line() -> Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    if io::stdin().lock().read_line(&mut line)? == 0 {
        bail!("stdin is empty");
    }
    let trimmed = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(trimmed);
    Ok(line)
}
