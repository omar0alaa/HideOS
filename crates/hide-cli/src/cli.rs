use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Where the vault goes when `--vault` isn't given.
const VAULT_HELP: &str = if cfg!(windows) {
    "Vault file [default: %APPDATA%\\HideOS\\vault.hide]"
} else {
    "Vault file [default: ~/.local/share/HideOS/vault.hide]"
};

#[derive(Parser)]
#[command(
    name = "hide",
    version,
    about = "HideOS: an encrypted vault for passwords, API keys and tokens"
)]
pub struct Cli {
    #[arg(long, global = true, env = "HIDE_VAULT", help = VAULT_HELP)]
    pub vault: Option<PathBuf>,

    /// Read the master password from the first line of stdin instead of prompting
    #[arg(long, global = true)]
    pub password_stdin: bool,

    /// Don't ask the HideOS app; always open the vault with the master password
    #[arg(
        long,
        global = true,
        env = "HIDE_NO_AGENT",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    pub no_agent: bool,

    /// Key file, for a vault that needs one besides the master password
    #[arg(long, global = true, env = "HIDE_KEY_FILE")]
    pub key_file: Option<PathBuf>,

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
        /// secret, username, notes, url, env, totp, or a custom field's name
        #[arg(long, default_value = "secret", value_name = "FIELD")]
        field: String,
        /// Write to stdout instead of the clipboard
        #[arg(long)]
        print: bool,
        /// Seconds before the clipboard is cleared (0 = never)
        #[arg(long, default_value_t = 30)]
        clear_after: u64,
    },

    /// Change an entry's fields or secret
    Edit(EditArgs),

    /// Delete an entry (it stays in the Trash for 30 days)
    #[command(visible_alias = "rm")]
    Remove {
        name: String,
        /// Don't ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },

    /// List, restore or empty the Trash: deleted entries, kept for 30 days
    Trash {
        #[command(subcommand)]
        command: Option<crate::trash_cmd::TrashCommand>,
    },

    /// List the copies the vault keeps of itself, or restore from one
    Backups {
        #[command(subcommand)]
        command: Option<crate::backups_cmd::BackupsCommand>,
    },

    /// Generate a password or passphrase (no vault needed)
    Gen(GenArgs),

    /// Change the master password
    Passwd,

    /// Run a command with secrets injected as environment variables
    ///
    /// Uses --profile/--with if given, otherwise the nearest .hideos file.
    /// Example: hide run --profile dev -- npm run dev
    Run {
        #[command(flatten)]
        source: EnvArgs,
        /// The command to run, after `--`
        #[arg(required = true, last = true, value_name = "COMMAND")]
        command: Vec<String>,
    },

    /// Print secrets as environment variables (plaintext; prefer `hide run`)
    Env {
        #[command(flatten)]
        source: EnvArgs,
        #[arg(long, value_enum, default_value_t = EnvFormat::Dotenv)]
        format: EnvFormat,
    },

    /// Manage profiles: named sets of entries to inject together
    #[command(subcommand)]
    Profile(ProfileCommand),

    /// Manage .hideos project files
    #[command(subcommand)]
    Project(ProjectCommand),

    /// Show whether the HideOS app is running and unlocked
    Agent,

    /// Print the current 2FA code of an entry
    Totp {
        name: String,
        /// Copy it to the clipboard instead of printing it
        #[arg(long)]
        copy: bool,
    },

    /// List the API key formats HideOS recognises
    Providers,

    /// Report weak, reused, old and expiring secrets (offline unless asked)
    Check {
        /// Check passwords against Have I Been Pwned (only 5-character hash prefixes are sent)
        #[arg(long)]
        breach: bool,
        /// Ask each key's own provider whether it still works
        #[arg(long)]
        validate: bool,
        /// Both online checks
        #[arg(long)]
        online: bool,
    },

    /// Import from a browser, Google Password Manager, Apple Passwords,
    /// Bitwarden, KeePass, a .env file or a HideOS backup
    ///
    /// Shows what will be imported first. Duplicates are skipped and title
    /// clashes get a number. The format is detected from the file; Google's and
    /// Apple's CSV exports are recognised by their header row.
    Import {
        file: PathBuf,
        /// Format, if it can't be detected
        #[arg(long, value_enum)]
        format: Option<ImportFormatArg>,
        /// For .env files: also create a profile with the imported variables
        #[arg(long)]
        profile: Option<String>,
        /// Show what would be imported without changing anything
        #[arg(long)]
        dry_run: bool,
        /// Overwrite and delete the source file after a successful import
        #[arg(long)]
        delete_source: bool,
        /// Don't ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },

    /// Export the vault: an encrypted backup with its own password by default
    ///
    /// google-csv and apple-csv write your logins (not keys, tokens or notes)
    /// in the CSV layout passwords.google.com and Apple's Passwords app import.
    /// Those files are unencrypted: import them, then delete them.
    Export {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = ExportFormat::Hide)]
        format: ExportFormat,
        /// Required for the unencrypted json, csv, google-csv and apple-csv formats
        #[arg(long)]
        plaintext: bool,
    },

    /// Look for leaked secrets in files, git history or staged changes
    ///
    /// Exits with status 1 when anything is found, so it works as a pre-commit hook:
    /// hide scan --staged. Lines containing `hide:allow` are skipped.
    Scan {
        /// Folder or file to scan [default: current folder]
        path: Option<PathBuf>,
        /// Scan every commit in the repository's history
        #[arg(long, conflicts_with = "staged")]
        git: bool,
        /// Scan only the changes staged for commit
        #[arg(long)]
        staged: bool,
        /// Include files ignored by .gitignore
        #[arg(long)]
        all: bool,
        /// Also find your actual vault secrets (asks for the master password)
        #[arg(long)]
        match_vault: bool,
    },

    /// Internal: clears the clipboard after a delay if it still holds the secret on stdin
    #[command(name = "__clear-clipboard", hide = true)]
    ClearClipboard { after: u64 },

    /// Require a key file besides the master password
    #[command(subcommand)]
    Keyfile(KeyFileCommand),

    /// A recovery code that can replace a forgotten master password
    #[command(subcommand)]
    Recovery(RecoveryCommand),

    /// Encrypt a file or folder into one file that looks like random data
    ///
    /// The result shows no name, type or contents. It has its own password,
    /// separate from your master password.
    Encrypt {
        path: PathBuf,
        /// Where to write the result [default: next to the original, with a neutral name]
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Decrypt a file made by `hide encrypt`
    Decrypt {
        file: PathBuf,
        /// Folder to put the result in [default: current folder]
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Kind {
    Password,
    ApiKey,
    Token,
    Totp,
    Note,
    // For `list --kind`: `hide add` can't make these yet (see `can_add`).
    Card,
    Identity,
    SshKey,
    Passkey,
    FileKey,
}

impl Kind {
    pub fn type_name(self) -> &'static str {
        match self {
            Kind::Password => "password",
            Kind::ApiKey => "api_key",
            Kind::Token => "token",
            Kind::Totp => "totp",
            Kind::Note => "note",
            Kind::Card => "card",
            Kind::Identity => "identity",
            Kind::SshKey => "ssh_key",
            Kind::Passkey => "passkey",
            Kind::FileKey => "file_key",
        }
    }

    /// Kinds `hide add` can make.
    pub fn can_add(self) -> bool {
        matches!(
            self,
            Kind::Password | Kind::ApiKey | Kind::Token | Kind::Totp | Kind::Note
        )
    }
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
    /// Also prompt for this login's 2FA secret (or otpauth:// URI)
    #[arg(long)]
    pub totp: bool,
    /// Extra secret value, e.g. an OAuth client secret; NAME alone prompts for it
    #[arg(long = "field", value_name = "NAME[=VALUE]")]
    pub fields: Vec<String>,
    /// Extra value that isn't secret, e.g. an OAuth client ID
    #[arg(long = "plain-field", value_name = "NAME=VALUE")]
    pub plain_fields: Vec<String>,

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
    /// Prompt for a new 2FA secret (or otpauth:// URI) for this login
    #[arg(long, conflicts_with = "remove_totp")]
    pub totp: bool,
    /// Remove this login's 2FA secret
    #[arg(long)]
    pub remove_totp: bool,

    /// Add or replace an extra secret value; NAME alone prompts for it
    #[arg(long = "set-field", value_name = "NAME[=VALUE]")]
    pub set_fields: Vec<String>,
    /// Add or replace an extra value that isn't secret
    #[arg(long = "set-plain-field", value_name = "NAME=VALUE")]
    pub set_plain_fields: Vec<String>,
    /// Remove an extra value
    #[arg(long = "rm-field", value_name = "NAME")]
    pub rm_fields: Vec<String>,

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

#[derive(Args)]
pub struct EnvArgs {
    /// Inject a profile's variables
    #[arg(short, long)]
    pub profile: Option<String>,
    /// Inject an entry: NAME=Entry title, or just the title to use its env var name
    #[arg(short = 'w', long = "with", value_name = "[NAME=]ENTRY")]
    pub with: Vec<String>,
    /// Use this .hideos file instead of searching from the current directory up
    #[arg(long, conflicts_with = "no_project")]
    pub project: Option<PathBuf>,
    /// Don't look for a .hideos file
    #[arg(long)]
    pub no_project: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ImportFormatArg {
    /// Chrome, Edge, Brave, Firefox or Google Password Manager CSV
    #[value(alias = "google-csv", alias = "google")]
    Browser,
    /// Apple Passwords / iCloud Passwords CSV (Title,URL,Username,Password,Notes,OTPAuth)
    #[value(alias = "apple")]
    AppleCsv,
    /// Bitwarden unencrypted JSON
    Bitwarden,
    KeepassCsv,
    KeepassXml,
    Dotenv,
    /// A HideOS backup
    Hide,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    /// Encrypted HideOS backup
    Hide,
    /// Plaintext JSON (needs --plaintext)
    Json,
    /// Plaintext CSV (needs --plaintext)
    Csv,
    /// Logins for passwords.google.com and Chrome: name,url,username,password,note (needs --plaintext)
    GoogleCsv,
    /// Logins for Apple Passwords, with 2FA: Title,URL,Username,Password,Notes,OTPAuth (needs --plaintext)
    AppleCsv,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EnvFormat {
    /// NAME="value" lines
    Dotenv,
    /// $env:NAME = 'value' lines
    Powershell,
    /// A JSON object
    Json,
}

#[derive(Subcommand)]
pub enum ProfileCommand {
    /// List profiles
    #[command(visible_alias = "ls")]
    List,
    /// Show a profile's variables
    Show { name: String },
    /// Create an empty profile
    Create {
        name: String,
        #[arg(short, long)]
        description: Option<String>,
    },
    /// Add an entry to a profile, or point an existing variable at another entry
    Add {
        profile: String,
        entry: String,
        /// Variable name [default: the entry's env var name]
        #[arg(long = "as", value_name = "NAME")]
        env_var: Option<String>,
        /// Inject this custom field of the entry instead of its main secret
        #[arg(long, value_name = "NAME")]
        field: Option<String>,
    },
    /// Remove a variable from a profile
    #[command(name = "rm-var")]
    RemoveVar { profile: String, env_var: String },
    /// Rename a profile
    Rename { profile: String, new_name: String },
    /// Delete a profile (its entries are kept)
    Delete {
        profile: String,
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum ProjectCommand {
    /// Create a .hideos file in the current directory
    Init {
        #[arg(short, long)]
        profile: Option<String>,
        /// NAME=Entry title
        #[arg(short = 'w', long = "with", value_name = "NAME=ENTRY")]
        with: Vec<String>,
        /// Overwrite an existing .hideos file
        #[arg(long)]
        force: bool,
    },
    /// Show the .hideos file that applies to the current directory
    Show,
    /// Let `hide run` use the current .hideos file without asking (until it changes)
    Trust {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Stop trusting the current .hideos file
    Untrust {
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum KeyFileCommand {
    /// Make a key file and require it for this vault
    New { file: PathBuf },
    /// Stop requiring the key file
    Remove,
    /// Show whether this vault needs a key file
    Status,
}

#[derive(Subcommand)]
pub enum RecoveryCommand {
    /// Make a recovery code (replacing any earlier one)
    New {
        /// Don't ask before replacing an existing code
        #[arg(short, long)]
        yes: bool,
    },
    /// Show the recovery code
    Show,
    /// Remove the recovery code
    Off,
    /// Show whether a recovery code is set up
    Status,
    /// Set a new master password with the recovery code
    Use,
}
