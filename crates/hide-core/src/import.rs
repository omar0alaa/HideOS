//! Importing from other password managers, browsers, `.env` files and HideOS
//! backups, and exporting. Imports are two-step: parse into an [`ImportPlan`],
//! preview it against the vault, then apply it.
//!
//! Google Password Manager and Apple Passwords have no API for other apps, so
//! moving logins to and from them goes through their CSV files: Google's
//! `name,url,username,password,note` (read by the browser CSV importer) and
//! Apple's `Title,URL,Username,Password,Notes,OTPAuth`. See
//! [`Vault::export_password_csv`] for the other direction.

use std::{collections::HashMap, fs, io::Write, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    crypto::KdfParams,
    entry::{Entry, EntryKind, TotpAlgorithm, TotpConfig},
    error::{Error, Result},
    profile::{Profile, is_valid_env_var, is_valid_profile_name},
    secret::SecretString,
    templates,
    vault::Vault,
};

/// Import files larger than this are refused.
pub const MAX_IMPORT_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    /// Chrome, Edge, Brave, Firefox or Google Password Manager password CSV.
    BrowserCsv,
    /// Apple Passwords / iCloud Keychain CSV (`Title,URL,Username,Password,Notes,OTPAuth`).
    AppleCsv,
    /// Bitwarden unencrypted JSON export.
    Bitwarden,
    /// KeePassXC or KeePass 2 CSV export.
    KeepassCsv,
    /// KeePass 2 / KeePassXC XML export.
    KeepassXml,
    /// A `.env` file: secret-looking variables become API keys and tokens.
    Dotenv,
    /// Another HideOS vault or backup (needs its password).
    Hide,
}

impl ImportFormat {
    pub fn label(self) -> &'static str {
        match self {
            ImportFormat::BrowserCsv => "browser passwords (CSV)",
            ImportFormat::AppleCsv => "Apple Passwords (CSV)",
            ImportFormat::Bitwarden => "Bitwarden (JSON)",
            ImportFormat::KeepassCsv => "KeePass (CSV)",
            ImportFormat::KeepassXml => "KeePass (XML)",
            ImportFormat::Dotenv => ".env file",
            ImportFormat::Hide => "HideOS backup",
        }
    }
}

#[derive(Default)]
pub struct ImportOptions {
    /// Password of a HideOS backup.
    pub hide_password: Option<Zeroizing<String>>,
    /// For `.env` imports: also create a profile with all imported variables.
    pub profile_name: Option<String>,
}

pub struct ImportPlan {
    pub format: ImportFormat,
    pub entries: Vec<Entry>,
    pub profiles: Vec<Profile>,
    /// Why some rows weren't imported (never contains secrets).
    pub skipped: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ItemStatus {
    New,
    /// Same title, type and secret already in the vault; not imported again.
    Duplicate,
    /// Title taken by a different entry; imported under a numbered title.
    Renamed,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewItem {
    pub title: String,
    pub kind: &'static str,
    pub status: ItemStatus,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub format: ImportFormat,
    pub items: Vec<PreviewItem>,
    pub profiles: Vec<String>,
    pub skipped: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub added: usize,
    pub duplicates: usize,
    pub renamed: usize,
    pub profiles: usize,
    pub skipped: Vec<String>,
}

// ---------------------------------------------------------------------------
// Detection and parsing

/// Guesses the format from the file name and contents.
pub fn detect(file_name: &str, bytes: &[u8]) -> Option<ImportFormat> {
    if bytes.starts_with(crate::format::MAGIC) {
        return Some(ImportFormat::Hide);
    }
    let name = file_name.to_ascii_lowercase();
    let base = name.rsplit(['/', '\\']).next().unwrap_or(&name);
    if base == ".env" || base.starts_with(".env.") || base.ends_with(".env") {
        return Some(ImportFormat::Dotenv);
    }
    // Callers may pass just the start of a file, which can end mid-character.
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?,
    };
    let text = text.trim_start_matches('\u{feff}').trim_start();
    if text.starts_with('{') {
        return text
            .contains("\"items\"")
            .then_some(ImportFormat::Bitwarden);
    }
    if text.starts_with('<') && text.contains("<KeePassFile") {
        return Some(ImportFormat::KeepassXml);
    }
    let header = text.lines().next()?.to_ascii_lowercase();
    let has = |col: &str| header.contains(col);
    if (has("group") && has("title") && has("password")) || (has("account") && has("login name")) {
        return Some(ImportFormat::KeepassCsv);
    }
    let columns = header_columns(&header);
    let column = |name: &str| columns.iter().any(|c| c == name);
    if column("password")
        && (column("otpauth") || (column("title") && column("url") && column("username")))
    {
        return Some(ImportFormat::AppleCsv);
    }
    if has("password") && (has("url") || has("login_uri")) {
        return Some(ImportFormat::BrowserCsv);
    }
    None
}

/// The lowercased, trimmed column names of a CSV header line.
fn header_columns(line: &str) -> Vec<String> {
    csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(line.as_bytes())
        .records()
        .next()
        .and_then(|r| r.ok())
        .map(|r| r.iter().map(|c| c.trim().to_ascii_lowercase()).collect())
        .unwrap_or_default()
}

/// Reads and parses `path`. `format` overrides detection.
pub fn load(
    path: &Path,
    format: Option<ImportFormat>,
    options: &ImportOptions,
) -> Result<ImportPlan> {
    if fs::metadata(path)?.len() > MAX_IMPORT_BYTES {
        return Err(Error::Import("that file is too large to import".into()));
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let bytes = Zeroizing::new(fs::read(path)?);
    let format = format.or_else(|| detect(&name, &bytes)).ok_or_else(|| {
        Error::Import("couldn't tell what kind of export this is; pick the format".into())
    })?;
    if format == ImportFormat::Hide {
        let password = options
            .hide_password
            .as_ref()
            .ok_or_else(|| Error::Import("this HideOS backup needs its password".into()))?;
        let source = Vault::open(path, password)?;
        return Ok(ImportPlan {
            format,
            entries: source.data.entries.clone(),
            profiles: source.data.profiles.clone(),
            skipped: Vec::new(),
        });
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::Import("the file isn't UTF-8 text".into()))?
        .trim_start_matches('\u{feff}');
    parse(format, text, options)
}

pub fn parse(format: ImportFormat, text: &str, options: &ImportOptions) -> Result<ImportPlan> {
    let mut plan = ImportPlan {
        format,
        entries: Vec::new(),
        profiles: Vec::new(),
        skipped: Vec::new(),
    };
    match format {
        ImportFormat::BrowserCsv | ImportFormat::AppleCsv => parse_login_csv(text, &mut plan)?,
        ImportFormat::Bitwarden => parse_bitwarden(text, &mut plan)?,
        ImportFormat::KeepassCsv => parse_keepass_csv(text, &mut plan)?,
        ImportFormat::KeepassXml => parse_keepass_xml(text, &mut plan)?,
        ImportFormat::Dotenv => parse_dotenv(text, options.profile_name.as_deref(), &mut plan)?,
        ImportFormat::Hide => return Err(Error::Import("use `load` for HideOS backups".into())),
    }
    Ok(plan)
}

fn login(
    title: String,
    username: &str,
    password: &str,
    url: &str,
    notes: &str,
    totp: &str,
    plan: &mut ImportPlan,
) -> Entry {
    let mut urls = Vec::new();
    if !url.trim().is_empty() {
        urls.push(url.trim().to_owned());
    }
    let mut notes = notes.trim().to_owned();
    let totp = match totp.trim() {
        "" => None,
        value => match TotpConfig::from_input(value, &title, username.trim()) {
            Ok(config) => Some(config),
            Err(_) => {
                plan.skipped.push(format!(
                    "{title}: kept an unreadable 2FA value in the notes"
                ));
                notes = format!("{notes}\n2FA: {value}").trim().to_owned();
                None
            }
        },
    };
    let mut entry = Entry::new(
        title,
        EntryKind::Password {
            username: username.trim().to_owned(),
            password: SecretString::new(password),
            urls,
            totp,
        },
    );
    entry.notes = SecretString::new(notes);
    entry
}

/// `https://www.example.com/login` → `example.com`.
fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.trim_start_matches("www.");
    (!host.is_empty()).then(|| host.to_owned())
}

fn csv_reader(text: &str) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::Headers)
        .from_reader(text.as_bytes())
}

/// Column lookup by any of several (lowercased) header names.
struct Columns(HashMap<String, usize>);

impl Columns {
    fn new(headers: &csv::StringRecord) -> Self {
        Self(
            headers
                .iter()
                .enumerate()
                .map(|(i, h)| (h.trim().to_ascii_lowercase(), i))
                .collect(),
        )
    }

    fn has_any(&self, names: &[&str]) -> bool {
        names.iter().any(|n| self.0.contains_key(*n))
    }

    fn get<'a>(&self, row: &'a csv::StringRecord, names: &[&str]) -> &'a str {
        names
            .iter()
            .find_map(|n| self.0.get(*n).and_then(|&i| row.get(i)))
            .unwrap_or("")
    }
}

fn csv_err(e: csv::Error) -> Error {
    Error::Import(format!("couldn't read the CSV: {e}"))
}

/// Browser, Google and Apple password CSVs: one login per row. Rows that only
/// differ by URL (browsers and Apple write one row per website) become one
/// login with several URLs; repeated rows are imported once.
fn parse_login_csv(text: &str, plan: &mut ImportPlan) -> Result<()> {
    let mut reader = csv_reader(text);
    let cols = Columns::new(reader.headers().map_err(csv_err)?);
    if !cols.has_any(&["password", "login_password"]) {
        return Err(Error::Import("this CSV has no password column".into()));
    }
    // (lowercased title, username) → indexes into `plan.entries` and their rows.
    let mut seen: HashMap<(String, String), Vec<(usize, usize)>> = HashMap::new();
    for (i, row) in reader.records().enumerate() {
        let row = row.map_err(csv_err)?;
        let line = i + 2;
        let url = cols.get(&row, &["url", "login_uri", "origin"]);
        let password = cols.get(&row, &["password", "login_password"]);
        if password.is_empty() {
            plan.skipped.push(format!("row {line}: no password"));
            continue;
        }
        let title = Some(cols.get(&row, &["name", "title"]).trim())
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .or_else(|| host_of(url))
            .unwrap_or_else(|| "Imported login".into());
        let entry = login(
            title,
            cols.get(&row, &["username", "login_username"]),
            password,
            url,
            cols.get(&row, &["note", "notes", "extra"]),
            cols.get(&row, &["totp", "login_totp", "otpauth"]),
            plan,
        );
        let username = match &entry.kind {
            EntryKind::Password { username, .. } => username.clone(),
            _ => String::new(),
        };
        let key = (entry.title.to_lowercase(), username);
        let candidates = seen.entry(key).or_default();
        let same = candidates
            .iter()
            .copied()
            .find(|&(idx, _)| same_login_but_url(&plan.entries[idx], &entry));
        match same {
            Some((idx, first_line)) => {
                let new_urls = match &entry.kind {
                    EntryKind::Password { urls, .. } => urls.clone(),
                    _ => Vec::new(),
                };
                let EntryKind::Password { urls, .. } = &mut plan.entries[idx].kind else {
                    unreachable!("login rows are logins");
                };
                let before = urls.len();
                for u in new_urls {
                    if !urls.contains(&u) {
                        urls.push(u);
                    }
                }
                if urls.len() == before {
                    plan.skipped
                        .push(format!("row {line}: same login as row {first_line}"));
                }
            }
            None => {
                candidates.push((plan.entries.len(), line));
                plan.entries.push(entry);
            }
        }
    }
    Ok(())
}

/// Same login apart from its URLs: password, notes and 2FA match.
fn same_login_but_url(a: &Entry, b: &Entry) -> bool {
    match (&a.kind, &b.kind) {
        (
            EntryKind::Password {
                password: pa,
                totp: ta,
                ..
            },
            EntryKind::Password {
                password: pb,
                totp: tb,
                ..
            },
        ) => pa == pb && ta == tb && a.notes == b.notes,
        _ => false,
    }
}

fn parse_keepass_csv(text: &str, plan: &mut ImportPlan) -> Result<()> {
    let mut reader = csv_reader(text);
    let cols = Columns::new(reader.headers().map_err(csv_err)?);
    for (i, row) in reader.records().enumerate() {
        let row = row.map_err(csv_err)?;
        let password = cols.get(&row, &["password"]);
        let title = cols.get(&row, &["title", "account"]).trim().to_owned();
        if password.is_empty() && cols.get(&row, &["notes", "comments"]).trim().is_empty() {
            plan.skipped.push(format!("row {}: empty", i + 2));
            continue;
        }
        let title = if title.is_empty() {
            format!("Imported entry {}", i + 1)
        } else {
            title
        };
        let group = cols.get(&row, &["group"]);
        let notes = cols.get(&row, &["notes", "comments"]);
        let entry = if password.is_empty() {
            Entry::note(title, notes)
        } else {
            login(
                title,
                cols.get(&row, &["username", "login name", "user name"]),
                password,
                cols.get(&row, &["url", "web site"]),
                notes,
                cols.get(&row, &["totp", "otp"]),
                plan,
            )
        };
        plan.entries.push(tag_group(entry, group));
    }
    Ok(())
}

/// Uses the innermost group/folder as a tag (but not KeePass's "Root").
fn tag_group(mut entry: Entry, group: &str) -> Entry {
    let leaf = group.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if !leaf.is_empty() && !leaf.eq_ignore_ascii_case("root") {
        entry.tags.push(leaf.to_owned());
    }
    entry
}

/// roxmltree parses elements recursively, so a deeply nested file would
/// overflow the stack (unoptimised builds use ~16 KiB per level, and Windows
/// main threads get 1 MiB). KeePass exports nest groups plus about 7 levels.
const MAX_XML_DEPTH: usize = 32;

/// Whether elements nest deeper than `max`. It can over-count on malformed
/// XML (which fails to parse anyway) but never under-counts nesting the parser
/// would recurse into: comments, CDATA, processing instructions and quoted
/// attribute values are skipped, and `<x/>` doesn't nest.
fn xml_nests_deeper_than(text: &str, max: usize) -> bool {
    let b = text.as_bytes();
    let after = |from: usize, pat: &[u8]| {
        b[from..]
            .windows(pat.len())
            .position(|w| w == pat)
            .map(|p| from + p + pat.len())
    };
    let mut depth = 0usize;
    let mut i = 0;
    while let Some(p) = b[i..].iter().position(|&c| c == b'<') {
        let start = i + p;
        let rest = &b[start..];
        let next = if rest.starts_with(b"<!--") {
            after(start + 4, b"-->")
        } else if rest.starts_with(b"<![CDATA[") {
            after(start + 9, b"]]>")
        } else if rest.starts_with(b"<?") {
            after(start + 2, b"?>")
        } else if rest.starts_with(b"<!") {
            after(start + 2, b">")
        } else if rest.starts_with(b"</") {
            depth = depth.saturating_sub(1);
            Some(start + 2)
        } else {
            // A start tag: find its `>` outside quoted attribute values.
            let mut quote = None;
            let close = (start + 1..b.len()).find(|&j| match (quote, b[j]) {
                (Some(q), c) => {
                    if c == q {
                        quote = None;
                    }
                    false
                }
                (None, c @ (b'"' | b'\'')) => {
                    quote = Some(c);
                    false
                }
                (None, c) => c == b'>',
            });
            if close.is_none_or(|c| b[c - 1] != b'/') {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            close.map(|c| c + 1)
        };
        match next {
            Some(n) => i = n,
            None => return false,
        }
    }
    false
}

fn parse_keepass_xml(text: &str, plan: &mut ImportPlan) -> Result<()> {
    if xml_nests_deeper_than(text, MAX_XML_DEPTH) {
        return Err(Error::Import("the XML is nested too deeply".into()));
    }
    let doc = roxmltree::Document::parse(text)
        .map_err(|e| Error::Import(format!("couldn't read the XML: {e}")))?;
    let root = doc
        .descendants()
        .find(|n| n.has_tag_name("Root"))
        .ok_or_else(|| Error::Import("this isn't a KeePass XML export".into()))?;

    fn walk(group: roxmltree::Node, name: &str, plan: &mut ImportPlan) {
        for child in group.children().filter(|c| c.is_element()) {
            match child.tag_name().name() {
                "Group" => {
                    let child_name = child
                        .children()
                        .find(|c| c.has_tag_name("Name"))
                        .and_then(|n| n.text())
                        .unwrap_or("");
                    if child_name.eq_ignore_ascii_case("Recycle Bin") {
                        continue;
                    }
                    walk(child, child_name, plan);
                }
                // Direct entries only: <History> holds old versions.
                "Entry" => {
                    let fields: HashMap<&str, &str> = child
                        .children()
                        .filter(|c| c.has_tag_name("String"))
                        .filter_map(|s| {
                            let key = s.children().find(|c| c.has_tag_name("Key"))?.text()?;
                            let value = s
                                .children()
                                .find(|c| c.has_tag_name("Value"))?
                                .text()
                                .unwrap_or("");
                            Some((key, value))
                        })
                        .collect();
                    let get = |k: &str| fields.get(k).copied().unwrap_or("");
                    let title = Some(get("Title").trim())
                        .filter(|t| !t.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| "Imported entry".into());
                    if get("Password").is_empty() && get("Notes").trim().is_empty() {
                        plan.skipped.push(format!("{title}: empty"));
                        continue;
                    }
                    let entry = if get("Password").is_empty() {
                        Entry::note(title, get("Notes"))
                    } else {
                        let totp = if get("otp").is_empty() {
                            get("TOTP Seed")
                        } else {
                            get("otp")
                        };
                        login(
                            title,
                            get("UserName"),
                            get("Password"),
                            get("URL"),
                            get("Notes"),
                            totp,
                            plan,
                        )
                    };
                    plan.entries.push(tag_group(entry, name));
                }
                _ => {}
            }
        }
    }
    walk(root, "", plan);
    Ok(())
}

fn parse_bitwarden(text: &str, plan: &mut ImportPlan) -> Result<()> {
    let json: Value = serde_json::from_str(text)
        .map_err(|e| Error::Import(format!("couldn't read the JSON: {e}")))?;
    if json["encrypted"] == true {
        return Err(Error::Import(
            "this Bitwarden export is encrypted; export again as \"JSON\" (not \"JSON (Encrypted)\")".into(),
        ));
    }
    let folders: HashMap<&str, &str> = json["folders"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| Some((f["id"].as_str()?, f["name"].as_str()?)))
        .collect();
    let s = |v: &Value| v.as_str().unwrap_or("").to_owned();

    for item in json["items"].as_array().into_iter().flatten() {
        let title = Some(s(&item["name"]))
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "Imported item".into());
        let notes = s(&item["notes"]);
        let lines = |pairs: &[(&str, String)]| -> String {
            pairs
                .iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let entry = match item["type"].as_u64() {
            Some(1) => {
                let l = &item["login"];
                let url = l["uris"]
                    .as_array()
                    .and_then(|u| u.first())
                    .map(|u| s(&u["uri"]))
                    .unwrap_or_default();
                if s(&l["password"]).is_empty() && s(&l["totp"]).is_empty() {
                    plan.skipped.push(format!("{title}: no password"));
                    continue;
                }
                let mut entry = login(
                    title,
                    &s(&l["username"]),
                    &s(&l["password"]),
                    &url,
                    &notes,
                    &s(&l["totp"]),
                    plan,
                );
                if let EntryKind::Password { urls, .. } = &mut entry.kind {
                    for extra in l["uris"].as_array().into_iter().flatten().skip(1) {
                        urls.push(s(&extra["uri"]));
                    }
                }
                entry
            }
            Some(2) => Entry::note(title, notes.trim()),
            Some(3) => {
                let c = &item["card"];
                let body = lines(&[
                    ("Cardholder", s(&c["cardholderName"])),
                    ("Brand", s(&c["brand"])),
                    ("Number", s(&c["number"])),
                    (
                        "Expires",
                        format!("{}/{}", s(&c["expMonth"]), s(&c["expYear"]))
                            .trim_matches('/')
                            .to_owned(),
                    ),
                    ("Security code", s(&c["code"])),
                ]);
                Entry::note(title, format!("{body}\n{notes}").trim())
            }
            Some(4) => {
                let i = &item["identity"];
                let keys = [
                    "title",
                    "firstName",
                    "lastName",
                    "email",
                    "phone",
                    "address1",
                    "city",
                    "postalCode",
                    "country",
                    "username",
                    "passportNumber",
                    "licenseNumber",
                    "ssn",
                ];
                let body = lines(&keys.map(|k| (k, s(&i[k]))));
                Entry::note(title, format!("{body}\n{notes}").trim())
            }
            Some(5) => {
                let k = &item["sshKey"];
                let body = lines(&[
                    ("Public key", s(&k["publicKey"])),
                    ("Fingerprint", s(&k["keyFingerprint"])),
                    ("Private key", s(&k["privateKey"])),
                ]);
                Entry::note(title, format!("{body}\n{notes}").trim())
            }
            _ => {
                plan.skipped.push(format!("{title}: unsupported item type"));
                continue;
            }
        };
        let mut entry = entry;
        // Bitwarden custom fields: type 1 is hidden, anything else is text.
        for field in item["fields"].as_array().into_iter().flatten() {
            let name = s(&field["name"]);
            let secret = field["type"].as_u64() == Some(1);
            if let Err(e) = entry.set_custom(&name, s(&field["value"]).as_str(), secret) {
                plan.skipped.push(format!("{}: {e}", entry.title));
            }
        }
        entry.favorite = item["favorite"] == true;
        if let Some(folder) = item["folderId"].as_str().and_then(|id| folders.get(id)) {
            entry.tags.push((*folder).to_owned());
        }
        plan.entries.push(entry);
    }
    Ok(())
}

/// Variable names that usually hold secrets.
fn looks_secret(name: &str) -> bool {
    const WORDS: [&str; 16] = [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PWD",
        "PAT",
        "CREDENTIAL",
        "CREDENTIALS",
        "AUTH",
        "PRIVATE",
        "APIKEY",
        "SECRETKEY",
        "ACCESSKEY",
        "AUTHTOKEN",
        "PASSPHRASE",
    ];
    let upper = name.to_ascii_uppercase();
    upper.split('_').any(|part| WORDS.contains(&part))
}

/// Parses `KEY=value` lines, with `export`, comments and quotes.
pub fn parse_dotenv_vars(text: &str) -> Vec<(String, Zeroizing<String>)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((name, raw)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if !is_valid_env_var(name) {
            continue;
        }
        let raw = raw.trim();
        let value = if let Some(inner) = raw
            .strip_prefix('"')
            .and_then(|r| r.rsplit_once('"'))
            .map(|(v, _)| v)
        {
            inner
                .replace("\\n", "\n")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
        } else if let Some(inner) = raw
            .strip_prefix('\'')
            .and_then(|r| r.rsplit_once('\''))
            .map(|(v, _)| v)
        {
            inner.to_owned()
        } else {
            // Unquoted: an inline comment starts at " #".
            raw.split(" #").next().unwrap_or("").trim().to_owned()
        };
        out.push((name.to_owned(), Zeroizing::new(value)));
    }
    out
}

fn parse_dotenv(text: &str, profile_name: Option<&str>, plan: &mut ImportPlan) -> Result<()> {
    let mut profile = match profile_name {
        Some(name) if !is_valid_profile_name(name) => {
            return Err(Error::Import(format!(
                "{name:?} isn't a valid profile name"
            )));
        }
        Some(name) => Some(Profile::new(name)),
        None => None,
    };
    for (name, value) in parse_dotenv_vars(text) {
        if value.is_empty() {
            continue;
        }
        let template = templates::detect(&value)
            .or_else(|| templates::TEMPLATES.iter().find(|t| t.env_var == name));
        if template.is_none() && !looks_secret(&name) {
            plan.skipped
                .push(format!("{name}: doesn't look like a secret"));
            continue;
        }
        let provider = template.map(|t| t.id).unwrap_or_default();
        let upper = name.to_ascii_uppercase();
        let is_token = upper.contains("TOKEN")
            || upper.ends_with("_PAT")
            || template.is_some_and(|t| t.kind == templates::TemplateKind::Token);
        let entry = if is_token {
            Entry::token(name.clone(), provider, value.as_str(), Some(&name))
        } else {
            Entry::api_key(name.clone(), provider, value.as_str(), Some(&name))
        };
        if let Some(p) = &mut profile {
            p.set_var(name.clone(), entry.id, None);
        }
        plan.entries.push(entry);
    }
    plan.profiles.extend(profile);
    Ok(())
}

// ---------------------------------------------------------------------------
// Applying

fn same_secret(a: &Entry, b: &Entry) -> bool {
    let user = |e: &Entry| match &e.kind {
        EntryKind::Password { username, .. } => username.clone(),
        _ => String::new(),
    };
    a.kind.type_name() == b.kind.type_name()
        && a.primary_secret() == b.primary_secret()
        && user(a) == user(b)
        // Identities have no secret to tell them apart.
        && (!matches!(a.kind, EntryKind::Identity { .. }) || a.kind == b.kind)
}

/// What would happen to each planned entry: (status, final title, id in the vault).
fn decide(vault: &Vault, plan: &ImportPlan) -> Vec<(ItemStatus, String, Option<Uuid>)> {
    let mut taken: Vec<String> = vault
        .entries()
        .iter()
        .map(|e| e.title.to_lowercase())
        .collect();
    plan.entries
        .iter()
        .map(|e| {
            let dup = vault
                .entries()
                .iter()
                .find(|x| x.title.eq_ignore_ascii_case(&e.title) && same_secret(x, e));
            if let Some(existing) = dup {
                return (
                    ItemStatus::Duplicate,
                    existing.title.clone(),
                    Some(existing.id),
                );
            }
            let mut title = e.title.clone();
            let mut n = 2;
            while taken.contains(&title.to_lowercase()) {
                title = format!("{} ({n})", e.title);
                n += 1;
            }
            taken.push(title.to_lowercase());
            let status = if title == e.title {
                ItemStatus::New
            } else {
                ItemStatus::Renamed
            };
            (status, title, None)
        })
        .collect()
}

impl ImportPlan {
    pub fn preview(&self, vault: &Vault) -> ImportPreview {
        ImportPreview {
            format: self.format,
            items: self
                .entries
                .iter()
                .zip(decide(vault, self))
                .map(|(e, (status, title, _))| PreviewItem {
                    title,
                    kind: e.kind.type_name(),
                    status,
                })
                .collect(),
            profiles: self.profiles.iter().map(|p| p.name.clone()).collect(),
            skipped: self.skipped.clone(),
        }
    }
}

impl Vault {
    /// Adds a plan's entries and profiles; duplicates are skipped and title
    /// clashes get a number. Profiles keep pointing at the right entries.
    pub fn import(&mut self, plan: ImportPlan) -> Result<ImportSummary> {
        let decisions = decide(self, &plan);
        let mut summary = ImportSummary {
            skipped: plan.skipped,
            ..Default::default()
        };
        let mut id_map: HashMap<Uuid, Uuid> = HashMap::new();
        for (mut entry, (status, title, existing)) in plan.entries.into_iter().zip(decisions) {
            let old_id = entry.id;
            if status == ItemStatus::Duplicate {
                summary.duplicates += 1;
                id_map.insert(old_id, existing.expect("duplicates have an id"));
                continue;
            }
            if status == ItemStatus::Renamed {
                summary.renamed += 1;
            }
            entry.title = title;
            if self.get(entry.id).is_some() {
                entry.id = Uuid::new_v4();
            }
            id_map.insert(old_id, entry.id);
            self.add(entry)?;
            summary.added += 1;
        }
        for mut profile in plan.profiles {
            if self.find_profile(&profile.name).is_some() {
                summary
                    .skipped
                    .push(format!("profile {:?} already exists", profile.name));
                continue;
            }
            profile.vars.retain_mut(|v| match id_map.get(&v.entry) {
                Some(id) => {
                    v.entry = *id;
                    true
                }
                None => false,
            });
            if self.profile(profile.id).is_some() {
                profile.id = Uuid::new_v4();
            }
            self.add_profile(profile)?;
            summary.profiles += 1;
        }
        Ok(summary)
    }

    /// Writes a standalone encrypted copy with its own password. Trusted
    /// project files are left out: they're tied to this machine's paths.
    pub fn export_encrypted(
        &self,
        path: impl AsRef<Path>,
        password: &str,
        params: KdfParams,
    ) -> Result<()> {
        let mut copy = Vault::create(path, password, params)?;
        copy.data.entries = self.data.entries.clone();
        copy.data.profiles = self.data.profiles.clone();
        copy.dirty = true;
        copy.save()
    }

    /// Everything as plaintext JSON. Handle the result like the vault itself.
    pub fn export_json(&self) -> Zeroizing<String> {
        #[derive(Serialize)]
        struct Export<'a> {
            exported_by: &'static str,
            entries: &'a [Entry],
            profiles: &'a [Profile],
        }
        Zeroizing::new(
            serde_json::to_string_pretty(&Export {
                exported_by: concat!("HideOS ", env!("CARGO_PKG_VERSION")),
                entries: &self.data.entries,
                profiles: &self.data.profiles,
            })
            .expect("entries always serialize"),
        )
    }

    /// One row per entry, in a shape other managers' CSV importers accept.
    pub fn export_csv(&self) -> Zeroizing<String> {
        let mut out = csv::Writer::from_writer(Vec::new());
        let _ = out.write_record([
            "title", "type", "username", "secret", "url", "provider", "env_var", "totp", "notes",
            "tags",
        ]);
        for e in self.entries() {
            let (username, url, provider) = match &e.kind {
                EntryKind::Password { username, urls, .. } => (
                    username.as_str(),
                    urls.first().map_or("", String::as_str),
                    "",
                ),
                EntryKind::ApiKey { provider, .. } | EntryKind::Token { provider, .. } => {
                    ("", "", provider.as_str())
                }
                EntryKind::Card { holder, brand, .. } => (holder.as_str(), "", brand.as_str()),
                EntryKind::Identity { email, .. } => (email.as_str(), "", ""),
                EntryKind::Passkey {
                    user_name, rp_id, ..
                } => (user_name.as_str(), rp_id.as_str(), ""),
                _ => ("", "", ""),
            };
            let totp = e.totp().map(|t| t.secret.expose()).unwrap_or("");
            let _ = out.write_record([
                e.title.as_str(),
                e.kind.type_name(),
                username,
                e.primary_secret().expose(),
                url,
                provider,
                e.env_var().unwrap_or(""),
                totp,
                e.notes.expose(),
                &e.tags.join(","),
            ]);
        }
        let bytes = Zeroizing::new(out.into_inner().unwrap_or_default());
        Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned())
    }
}

// ---------------------------------------------------------------------------
// Google Password Manager and Apple Passwords CSV

/// The CSV layouts Google Password Manager and Apple Passwords read and write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordCsv {
    /// `name,url,username,password,note` (passwords.google.com, Chrome).
    Google,
    /// `Title,URL,Username,Password,Notes,OTPAuth` (Passwords app, iCloud Passwords).
    Apple,
}

impl PasswordCsv {
    pub fn label(self) -> &'static str {
        match self {
            PasswordCsv::Google => "Google Password Manager",
            PasswordCsv::Apple => "Apple Passwords",
        }
    }

    /// Suggested name for the exported file.
    pub fn file_name(self) -> &'static str {
        match self {
            PasswordCsv::Google => "hideos-for-google.csv",
            PasswordCsv::Apple => "hideos-for-apple.csv",
        }
    }

    /// The importer that reads this layout back.
    pub fn import_format(self) -> ImportFormat {
        match self {
            PasswordCsv::Google => ImportFormat::BrowserCsv,
            PasswordCsv::Apple => ImportFormat::AppleCsv,
        }
    }

    fn header(self) -> &'static [&'static str] {
        match self {
            PasswordCsv::Google => &["name", "url", "username", "password", "note"],
            PasswordCsv::Apple => &["Title", "URL", "Username", "Password", "Notes", "OTPAuth"],
        }
    }
}

/// What went into a Google or Apple CSV export (no secrets).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordCsvStats {
    /// Logins written.
    pub logins: usize,
    /// CSV rows: one per website, so a login with three URLs takes three.
    pub rows: usize,
    /// Logins without a website. They're written, but Google and Apple may
    /// skip them on import.
    pub without_url: usize,
    /// Google only: logins whose 2FA secret was left out (Google's file has no
    /// column for it).
    pub totp_left_out: usize,
    /// Logins whose custom fields were left out (neither file has room).
    pub fields_left_out: usize,
    /// API keys, tokens, notes and standalone 2FA entries, which aren't logins.
    pub not_logins: usize,
}

impl Vault {
    /// Logins as a Google Password Manager or Apple Passwords CSV, one row per
    /// website. Values are written exactly as stored (quoted per RFC 4180),
    /// including ones that start with `=`, `+`, `-` or `@`: spreadsheet apps may
    /// run those as formulas, so the file shouldn't be opened in one.
    pub fn export_password_csv(
        &self,
        format: PasswordCsv,
    ) -> (Zeroizing<String>, PasswordCsvStats) {
        let mut stats = PasswordCsvStats::default();
        // The header unquoted, exactly as Google and Apple write it; every
        // value quoted, so spaces and line breaks survive any reader.
        let mut header = csv::Writer::from_writer(Vec::new());
        let _ = header.write_record(format.header());
        let buf = header.into_inner().unwrap_or_default();
        let mut out = csv::WriterBuilder::new()
            .quote_style(csv::QuoteStyle::Always)
            .from_writer(buf);
        for e in self.entries() {
            let EntryKind::Password {
                username,
                password,
                urls,
                totp,
            } = &e.kind
            else {
                stats.not_logins += 1;
                continue;
            };
            stats.logins += 1;
            if !e.fields.is_empty() {
                stats.fields_left_out += 1;
            }
            let otpauth = match (format, totp) {
                (PasswordCsv::Apple, Some(t)) => otpauth_uri(t),
                (PasswordCsv::Google, Some(_)) => {
                    stats.totp_left_out += 1;
                    Zeroizing::new(String::new())
                }
                (_, None) => Zeroizing::new(String::new()),
            };
            let urls: Vec<&str> = urls
                .iter()
                .map(|u| u.trim())
                .filter(|u| !u.is_empty())
                .collect();
            if urls.is_empty() {
                stats.without_url += 1;
            }
            for url in urls.iter().copied().chain(urls.is_empty().then_some("")) {
                stats.rows += 1;
                let mut row = vec![
                    e.title.as_str(),
                    url,
                    username.as_str(),
                    password.expose(),
                    e.notes.expose(),
                ];
                if format == PasswordCsv::Apple {
                    row.push(otpauth.as_str());
                }
                let _ = out.write_record(&row);
            }
        }
        let bytes = Zeroizing::new(out.into_inner().unwrap_or_default());
        (
            Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned()),
            stats,
        )
    }
}

/// `otpauth://totp/Issuer:account?secret=…&issuer=…&algorithm=…&digits=…&period=…`,
/// which [`TotpConfig::parse_uri`] reads back.
pub fn otpauth_uri(t: &TotpConfig) -> Zeroizing<String> {
    /// Percent-encodes everything but RFC 3986 unreserved characters.
    fn enc(out: &mut String, s: &str) {
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    let mut uri = Zeroizing::new(String::with_capacity(128));
    uri.push_str("otpauth://totp/");
    // The label's issuer is split off at the first `:`, so leave out an
    // issuer that contains one (the `issuer` parameter still carries it).
    if !t.issuer.is_empty() && !t.issuer.contains(':') {
        enc(&mut uri, &t.issuer);
        uri.push(':');
    }
    enc(&mut uri, &t.account);
    uri.push_str("?secret=");
    enc(&mut uri, t.secret.expose());
    if !t.issuer.is_empty() {
        uri.push_str("&issuer=");
        enc(&mut uri, &t.issuer);
    }
    let algorithm = match t.algorithm {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
        TotpAlgorithm::Sha512 => "SHA512",
    };
    uri.push_str(&format!(
        "&algorithm={algorithm}&digits={}&period={}",
        t.digits, t.period
    ));
    uri
}

/// Overwrites a file with zeros before deleting it. Best effort: SSDs and
/// filesystem snapshots can still keep old copies.
pub fn shred(path: &Path) -> std::io::Result<()> {
    let len = fs::metadata(path)?.len();
    {
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        let zeros = vec![0u8; 64 * 1024];
        let mut left = len;
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            file.write_all(&zeros[..n])?;
            left -= n as u64;
        }
        file.sync_all()?;
    }
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_extraction() {
        assert_eq!(
            host_of("https://www.example.com/login?x=1").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host_of("http://user:pw@sub.site.io:8080/").as_deref(),
            Some("sub.site.io")
        );
        assert_eq!(host_of("").as_deref(), None);
    }

    #[test]
    fn secret_looking_names() {
        for yes in [
            "OPENAI_API_KEY",
            "GITHUB_TOKEN",
            "DB_PASSWORD",
            "JWT_SECRET",
            "GH_PAT",
            "AUTH",
            "PRIVATE_KEY",
            "APIKEY",
        ] {
            assert!(looks_secret(yes), "{yes}");
        }
        for no in ["PORT", "NODE_ENV", "DEBUG", "APP_NAME", "MONKEY_COUNT_X"] {
            assert!(!looks_secret(no), "{no}");
        }
    }

    #[test]
    fn dotenv_syntax() {
        let vars = parse_dotenv_vars(
            "# comment\nexport A_KEY=plain # trailing\nB_TOKEN=\"multi\\nline \\\"quoted\\\"\"\nC_SECRET='single # not comment'\nbad line\n1X=nope\nEMPTY=\n",
        );
        let get = |n: &str| {
            vars.iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.as_str().to_owned())
        };
        assert_eq!(get("A_KEY").as_deref(), Some("plain"));
        assert_eq!(get("B_TOKEN").as_deref(), Some("multi\nline \"quoted\""));
        assert_eq!(get("C_SECRET").as_deref(), Some("single # not comment"));
        assert_eq!(get("1X"), None);
        assert_eq!(get("EMPTY").as_deref(), Some(""));
    }
}
