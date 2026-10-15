use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "hide",
    version,
    about = "HideOS: an encrypted vault for passwords, API keys and tokens"
)]
pub struct Cli {
    /// Vault file [default: %APPDATA%\HideOS\vault.hide]
    #[arg(long, global = true, env = "HIDE_VAULT")]
    pub vault: Option<PathBuf>,

    /// Read the master password from the first line of stdin instead of prompting
    #[arg(long, global = true)]
    pub password_stdin: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create a new vault
    Init,

    /// Add an entry (the secret is prompted for unless --generate or --secret-stdin)
    Add(AddArgs),

    /// List entries, optionally filtered by a search query
    #[command(visible_alias = "ls")]
    List {
        query: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long = "type", value_enum)]
        kind: Option<Kind>,
    },

    /// Show an entry's details (secrets hidden unless --reveal)
    Show {
        name: String,
        #[arg(long)]
        reveal: bool,
    },

    /// Copy a field to the clipboard (auto-cleared), or print it with --print
    Get {
        name: String,
        #[arg(long, value_enum, default_value_t = Field::Secret)]
        field: Field,
        /// Write to stdout instead of the clipboard
        #[arg(long)]
        print: bool,
        /// Seconds before the clipboard is cleared (0 = never)
        #[arg(long, default_value_t = 30)]
        clear_after: u64,
    },

    /// Change an entry's fields or secret
    Edit(EditArgs),

    /// Delete an entry
    #[command(visible_alias = "rm")]
    Remove {
        name: String,
        /// Don't ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },

    /// Generate a password or passphrase (no vault needed)
    Gen(GenArgs),

    /// Change the master password
    Passwd,

    /// Internal: clears the clipboard after a delay if it still holds the secret on stdin
    #[command(name = "__clear-clipboard", hide = true)]
    ClearClipboard { after: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Kind {
    Password,
    ApiKey,
    Token,
    Totp,
    Note,
}

impl Kind {
    pub fn type_name(self) -> &'static str {
        match self {
            Kind::Password => "password",
            Kind::ApiKey => "api_key",
            Kind::Token => "token",
            Kind::Totp => "totp",
            Kind::Note => "note",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Field {
    /// Password, key, token, TOTP seed or note body
    Secret,
    Username,
    Notes,
    Url,
    /// The env var name, e.g. ANTHROPIC_API_KEY
    Env,
}

#[derive(Args)]
pub struct AddArgs {
    #[arg(value_enum)]
    pub kind: Kind,
    pub title: String,

    #[arg(short, long)]
    pub username: Option<String>,
    /// Service the key/token belongs to, e.g. anthropic, github
    #[arg(short, long)]
    pub provider: Option<String>,
    /// Env var name used when injecting, e.g. ANTHROPIC_API_KEY
    #[arg(long)]
    pub env: Option<String>,
    #[arg(long = "url")]
    pub urls: Vec<String>,
    #[arg(short, long = "tag")]
    pub tags: Vec<String>,
    /// Expiry as YYYY-MM-DD or a number of days like 90d
    #[arg(long)]
    pub expires: Option<String>,
    /// TOTP issuer
    #[arg(long)]
    pub issuer: Option<String>,
    /// TOTP account name
    #[arg(long)]
    pub account: Option<String>,

    #[command(flatten)]
    pub secret: SecretSource,
}

#[derive(Args)]
pub struct EditArgs {
    pub name: String,

    #[arg(long)]
    pub title: Option<String>,
    #[arg(short, long)]
    pub username: Option<String>,
    #[arg(short, long)]
    pub provider: Option<String>,
    #[arg(long)]
    pub env: Option<String>,
    #[arg(long = "add-url")]
    pub add_urls: Vec<String>,
    #[arg(long = "add-tag")]
    pub add_tags: Vec<String>,
    #[arg(long = "remove-tag")]
    pub remove_tags: Vec<String>,
    /// Expiry as YYYY-MM-DD or a number of days like 90d
    #[arg(long, conflicts_with = "no_expiry")]
    pub expires: Option<String>,
    #[arg(long)]
    pub no_expiry: bool,
    #[arg(long, conflicts_with = "unfavorite")]
    pub favorite: bool,
    #[arg(long)]
    pub unfavorite: bool,

    /// Prompt for a new secret (the old one is kept in history)
    #[arg(long)]
    pub new_secret: bool,
    #[command(flatten)]
    pub secret: SecretSource,
}

#[derive(Args)]
pub struct SecretSource {
    /// Generate a password instead of entering one
    #[arg(long, conflicts_with = "secret_stdin")]
    pub generate: bool,
    /// Length for --generate
    #[arg(long, default_value_t = 24, requires = "generate")]
    pub length: usize,
    /// Read the secret from stdin (after the master password line, if any)
    #[arg(long)]
    pub secret_stdin: bool,
}

#[derive(Args)]
pub struct GenArgs {
    #[arg(short, long, default_value_t = 24)]
    pub length: usize,
    #[arg(long)]
    pub no_lower: bool,
    #[arg(long)]
    pub no_upper: bool,
    #[arg(long)]
    pub no_digits: bool,
    #[arg(long)]
    pub no_symbols: bool,
    /// Leave out look-alike characters (I l 1 O 0 o)
    #[arg(long)]
    pub avoid_ambiguous: bool,

    /// Generate a word passphrase instead
    #[arg(long)]
    pub passphrase: bool,
    #[arg(long, default_value_t = 6)]
    pub words: usize,
    #[arg(long, default_value = "-")]
    pub separator: String,
    #[arg(long)]
    pub capitalize: bool,
    /// Add a digit to one word
    #[arg(long)]
    pub number: bool,

    /// Copy to the clipboard instead of printing
    #[arg(long)]
    pub copy: bool,
}
