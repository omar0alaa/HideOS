//! Robustness ("fuzz-style") tests: corrupted vault files must never open, and
//! the text parsers must never panic, whatever they're fed.

use std::{
    fs::{self, File},
    io::{Seek, SeekFrom, Write},
    path::PathBuf,
    thread,
    time::Instant,
};

use hide_core::{
    Entry, KdfParams, ProjectFile, TotpConfig, VarRef, Vault,
    format::HEADER_LEN,
    import::{self, ImportFormat, ImportOptions},
    scan::{self, Scanner},
    templates,
    totp::base32_decode,
};
use proptest::prelude::*;
use tempfile::TempDir;

const PW: &str = "correct horse battery staple";

/// Offset of the little-endian `memory KiB` field (see the layout in `format.rs`).
const MEMORY_KIB_OFFSET: usize = 7;

fn cheap() -> KdfParams {
    KdfParams::new(1024, 1, 1).unwrap()
}

/// A saved vault with a few entries, plus its raw bytes and raw vault key.
struct Fixture {
    dir: TempDir,
    bytes: Vec<u8>,
    key: [u8; 32],
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.hide");
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault
        .add(Entry::password("Email", "omar", "hunter2"))
        .unwrap();
    vault
        .add(Entry::api_key(
            "Service",
            "custom",
            "not-a-real-key",
            Some("SERVICE_API_KEY"),
        ))
        .unwrap();
    vault
        .add(Entry::note("Groceries", "remember the milk"))
        .unwrap();
    vault.save().unwrap();
    let key = *vault.vault_key_bytes();
    let bytes = fs::read(&path).unwrap();
    assert!(bytes.len() > HEADER_LEN);
    Fixture { dir, bytes, key }
}

/// A scratch file that mutated vault bytes are written to and opened from.
struct Mutant<'a> {
    fixture: &'a Fixture,
    path: PathBuf,
    /// Kept open and rewritten in place: much cheaper than a create per case.
    file: File,
}

impl Fixture {
    fn mutant(&self, name: &str) -> Mutant<'_> {
        let path = self.dir.path().join(format!("{name}.hide"));
        let m = Mutant {
            fixture: self,
            file: File::create(&path).unwrap(),
            path,
        };
        // The pristine bytes open both ways, so a failure is the mutation's doing.
        assert_eq!(
            m.open_with_password(&self.bytes).unwrap().entries().len(),
            3
        );
        assert_eq!(m.open_with_key(&self.bytes).unwrap().entries().len(), 3);
        m
    }

    /// Checks every case, spread over a few threads with a file each: on
    /// Windows, antivirus scanning makes each open of a changed file take
    /// milliseconds, which dominates the run time.
    fn check_all<T: Sync>(&self, cases: &[T], check: impl Fn(&Mutant, &T) + Sync) {
        let threads = thread::available_parallelism().map_or(4, |n| n.get().min(16));
        let chunk = cases.len().div_ceil(threads).max(1);
        thread::scope(|scope| {
            for (i, cases) in cases.chunks(chunk).enumerate() {
                let check = &check;
                scope.spawn(move || {
                    let mutant = self.mutant(&format!("mutant-{i}"));
                    for case in cases {
                        check(&mutant, case);
                    }
                });
            }
        });
    }
}

impl Mutant<'_> {
    fn put(&self, bytes: &[u8]) {
        let mut file = &self.file;
        file.set_len(0).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(bytes).unwrap();
    }

    fn open_with_password(&self, bytes: &[u8]) -> hide_core::Result<Vault> {
        self.put(bytes);
        Vault::open(&self.path, PW)
    }

    fn open_with_key(&self, bytes: &[u8]) -> hide_core::Result<Vault> {
        self.put(bytes);
        Vault::open_with_key(&self.path, &self.fixture.key)
    }

    /// Both ways of opening must fail.
    fn assert_rejected(&self, bytes: &[u8], what: &str) {
        assert!(
            self.open_with_password(bytes).is_err(),
            "{what} opened with the password"
        );
        assert!(
            self.open_with_key(bytes).is_err(),
            "{what} opened with the key"
        );
    }
}

/// A flip that leaves the KDF memory valid but over 128 MiB would make Argon2
/// allocate up to 1 GiB just to fail. Those few cases skip the password path;
/// the key path still covers them (it checks the header without Argon2).
fn expensive_kdf(bytes: &[u8]) -> bool {
    let field = &bytes[MEMORY_KIB_OFFSET..MEMORY_KIB_OFFSET + 4];
    let memory_kib = u32::from_le_bytes(field.try_into().unwrap());
    memory_kib > 128 * 1024 && memory_kib <= KdfParams::MAX_MEMORY_KIB
}

fn flipped(bytes: &[u8], pos: usize, bit: u8) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[pos] ^= 1 << bit;
    bytes
}

#[test]
fn every_single_bit_flip_is_rejected() {
    let f = fixture();
    let start = Instant::now();
    let flips: Vec<(usize, u8)> = (0..f.bytes.len())
        .flat_map(|pos| (0..8).map(move |bit| (pos, bit)))
        .collect();
    let skipped = flips
        .iter()
        .filter(|&&(pos, bit)| expensive_kdf(&flipped(&f.bytes, pos, bit)))
        .count();
    // Only bits 1..=3 of the memory field's third byte land in that range
    // (bits 4 and up put it over the cap, which is refused before Argon2).
    assert_eq!(skipped, 3);
    f.check_all(&flips, |m, &(pos, bit)| {
        let bytes = flipped(&f.bytes, pos, bit);
        let what = format!("flip of byte {pos} bit {bit}");
        if !expensive_kdf(&bytes) {
            assert!(
                m.open_with_password(&bytes).is_err(),
                "{what} opened with the password"
            );
        }
        assert!(
            m.open_with_key(&bytes).is_err(),
            "{what} opened with the key"
        );
    });
    eprintln!(
        "{} bit flips of a {}-byte vault: {:?}",
        flips.len(),
        f.bytes.len(),
        start.elapsed()
    );
}

#[test]
fn every_truncation_is_rejected() {
    let f = fixture();
    let start = Instant::now();
    let lengths: Vec<usize> = (0..f.bytes.len()).collect();
    f.check_all(&lengths, |m, &len| {
        m.assert_rejected(&f.bytes[..len], &format!("truncation to {len} bytes"));
    });
    eprintln!("{} truncations: {:?}", lengths.len(), start.elapsed());
}

#[test]
fn appended_garbage_is_rejected() {
    let f = fixture();
    let m = f.mutant("garbage");
    let tails: [&[u8]; 6] = [
        &[0],
        &[0xff; 16],
        b"}",
        b" ",
        &[0xab; 1000],
        &f.bytes[HEADER_LEN..],
    ];
    for tail in tails {
        let mut bytes = f.bytes.clone();
        bytes.extend_from_slice(tail);
        m.assert_rejected(&bytes, &format!("appending {} bytes", tail.len()));
    }
}

#[test]
fn degenerate_files_are_rejected() {
    let f = fixture();
    let m = f.mutant("degenerate");
    let mut zeroed_payload = f.bytes.clone();
    zeroed_payload[HEADER_LEN..].fill(0);
    let mut swapped_nonces = f.bytes.clone();
    swapped_nonces.swap(43, 115);
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"HIDE".to_vec(),
        vec![0; HEADER_LEN + 16],
        vec![0xff; f.bytes.len()],
        f.bytes[..HEADER_LEN].to_vec(),
        zeroed_payload,
        swapped_nonces,
        f.bytes.iter().rev().copied().collect(),
    ];
    for (i, bytes) in cases.iter().enumerate() {
        m.assert_rejected(bytes, &format!("case {i}"));
    }
    m.put(&f.bytes);
    assert!(Vault::open(&m.path, "wrong password").is_err());
    assert!(Vault::open_with_key(&m.path, &[0; 32]).is_err());
}

// ---------------------------------------------------------------------------
// Deeply nested input: must fail (or succeed) without overflowing the stack.

const DEPTH: usize = 100_000;

fn keepass_xml(open: &str, close: &str, depth: usize) -> String {
    let entry = concat!(
        "<Entry><String><Key>Title</Key><Value>Deep</Value></String>",
        "<String><Key>Password</Key><Value>pw</Value></String></Entry>",
    );
    format!(
        "<KeePassFile><Root>{}{entry}{}</Root></KeePassFile>",
        open.repeat(depth),
        close.repeat(depth)
    )
}

#[test]
fn deeply_nested_keepass_xml_is_rejected() {
    let parse =
        |text: &str| import::parse(ImportFormat::KeepassXml, text, &ImportOptions::default());
    assert!(parse(&keepass_xml("<Group>", "</Group>", DEPTH)).is_err());
    assert!(parse(&keepass_xml("<a>", "", DEPTH)).is_err());
    // Things that look like closing or self-closing tags but aren't.
    assert!(parse(&keepass_xml("<a b=\"/>\">", "</a>", DEPTH)).is_err());
    assert!(parse(&keepass_xml("<a b='</a>'>", "</a>", DEPTH)).is_err());
    assert!(parse(&keepass_xml("<a><!-- </a> -->", "</a>", DEPTH)).is_err());
    assert!(parse(&keepass_xml("<a><![CDATA[</a>]]>", "</a>", DEPTH)).is_err());
    assert!(parse(&keepass_xml("<a><?pi </a> ?>", "</a>", DEPTH)).is_err());
}

#[test]
fn nesting_near_the_limit_is_safe_on_a_small_stack() {
    // 1 MiB is the default main-thread stack on Windows.
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            let group = "<Group><Name>g</Name><Meta/><X a=\"/>\"/><!-- <Group> -->";
            let parse = |depth| {
                let text = keepass_xml(group, "</Group>", depth);
                import::parse(ImportFormat::KeepassXml, &text, &ImportOptions::default())
            };
            // 24 nested groups (29 elements deep) still import...
            let plan = parse(24).unwrap();
            assert_eq!(plan.entries.len(), 1);
            assert_eq!(plan.entries[0].tags, ["g"]);
            // ...and anything deeper is refused before the parser recurses.
            for depth in [30, 60, 200] {
                assert!(parse(depth).is_err(), "depth {depth}");
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn deeply_nested_bitwarden_json_does_not_overflow() {
    let text = format!("{{\"items\":{}", "[".repeat(DEPTH));
    assert!(import::parse(ImportFormat::Bitwarden, &text, &ImportOptions::default()).is_err());
}

#[test]
fn deeply_nested_project_file_does_not_overflow() {
    let _ = ProjectFile::parse(&format!("a = {}", "[".repeat(DEPTH)));
    let _ = ProjectFile::parse(&format!("a = {}", "{ b = ".repeat(DEPTH)));
}

// ---------------------------------------------------------------------------
// Parsers on arbitrary input: Ok or Err, never a panic.

const FORMATS: [ImportFormat; 5] = [
    ImportFormat::BrowserCsv,
    ImportFormat::Bitwarden,
    ImportFormat::KeepassCsv,
    ImportFormat::KeepassXml,
    ImportFormat::Dotenv,
];

fn parse_all(text: &str) {
    for format in FORMATS {
        let _ = import::parse(format, text, &ImportOptions::default());
    }
}

/// Text heavy in the characters the parsers care about.
fn spicy() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[a-zA-Z0-9 ,;:=\"'#%&?/<>{}\\[\\]\\\\\r\n\t\u{feff}é…-]{0,200}",
    ]
}

/// If a parsed TOTP config claims to be valid, generating a code must work.
fn exercise_totp(config: &TotpConfig, now: u64) {
    if config.validate().is_ok() {
        let code = config.code_at(now).unwrap();
        assert_eq!(code.len(), usize::from(config.digits));
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
    }
}

proptest! {
    #[test]
    fn totp_parse_uri_never_panics(s in spicy(), now in any::<u64>()) {
        if let Ok(config) = TotpConfig::parse_uri(&s) {
            exercise_totp(&config, now);
        }
    }

    #[test]
    fn totp_parse_uri_structured(
        label in "[A-Za-z0-9:%@ .+-]{0,30}",
        secret in "[A-Za-z2-7= -]{0,40}",
        digits in prop_oneof!["[0-9]{0,4}".boxed(), any::<u32>().prop_map(|d| d.to_string()).boxed()],
        period in prop_oneof!["[0-9]{0,6}".boxed(), any::<u64>().prop_map(|p| p.to_string()).boxed()],
        algorithm in "(SHA1|sha256|SHA512|MD5|)",
        suffix in spicy(),
        now in any::<u64>(),
    ) {
        let uri = format!(
            "otpauth://totp/{label}?secret={secret}&digits={digits}&period={period}&algorithm={algorithm}&{suffix}"
        );
        if let Ok(config) = TotpConfig::parse_uri(&uri) {
            exercise_totp(&config, now);
        }
        let _ = TotpConfig::parse_uri(&format!("otpauth://totp/{suffix}"));
    }

    #[test]
    fn totp_from_input_never_panics(input in spicy(), issuer in ".{0,10}", account in ".{0,10}", now in any::<u64>()) {
        for input in [input.clone(), format!("otpauth://totp/{input}")] {
            if let Ok(config) = TotpConfig::from_input(&input, &issuer, &account) {
                exercise_totp(&config, now);
            }
        }
    }

    #[test]
    fn base32_decode_never_panics(s in spicy()) {
        let _ = base32_decode(&s);
    }

    #[test]
    fn base32_decodes_valid_alphabet(s in "[A-Za-z2-7]{0,200}") {
        let decoded = base32_decode(&s).unwrap();
        prop_assert_eq!(decoded.len(), s.len() * 5 / 8);
    }

    #[test]
    fn project_file_parse_never_panics(s in spicy()) {
        let _ = ProjectFile::parse(&s);
    }

    #[test]
    fn project_file_parse_structured(profile in spicy(), key in spicy(), value in spicy()) {
        let text = format!("profile = {profile:?}\n[env]\n{key:?} = {value:?}\n");
        let _ = ProjectFile::parse(&text);
        let _ = ProjectFile::parse(&format!("profile = \"dev\"\n[env]\n{key} = {value}\n"));
    }

    #[test]
    fn import_detect_never_panics(name in ".{0,40}", bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = import::detect(&name, &bytes);
        let mut hide = b"HIDE".to_vec();
        hide.extend_from_slice(&bytes);
        prop_assert_eq!(import::detect(&name, &hide), Some(ImportFormat::Hide));
    }

    #[test]
    fn import_detect_truncated_utf8(text in any::<String>(), cut in any::<prop::sample::Index>()) {
        let bytes = text.as_bytes();
        let cut = if bytes.is_empty() { 0 } else { cut.index(bytes.len() + 1) };
        let _ = import::detect("export.csv", &bytes[..cut]);
    }

    #[test]
    fn import_parse_never_panics(text in spicy()) {
        parse_all(&text);
    }

    #[test]
    fn import_parse_bytes_lossy(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        parse_all(&String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn import_csv_structured(
        header in prop::sample::select(vec![
            "name,url,username,password,note",
            "name,url,username,password,note,totp",
            "folder,favorite,type,name,notes,fields,login_uri,login_username,login_password,login_totp",
            "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"",
            "Account,Login Name,Password,Web Site,Comments",
        ]),
        rows in prop::collection::vec(spicy(), 0..8),
    ) {
        let text = format!("{header}\n{}", rows.join("\n"));
        let _ = import::parse(ImportFormat::BrowserCsv, &text, &ImportOptions::default());
        let _ = import::parse(ImportFormat::KeepassCsv, &text, &ImportOptions::default());
        // Rows of otpauth URIs and secrets reach the TOTP parser through `login`.
        let totp_rows: Vec<String> = rows
            .iter()
            .map(|r| format!("n,https://x,u,p,note,otpauth://totp/{r}"))
            .collect();
        let text = format!("name,url,username,password,note,totp\n{}", totp_rows.join("\n"));
        let _ = import::parse(ImportFormat::BrowserCsv, &text, &ImportOptions::default());
    }

    #[test]
    fn import_bitwarden_structured(suffix in spicy(), item_type in any::<i64>(), value in spicy()) {
        let _ = import::parse(ImportFormat::Bitwarden, &format!("{{\"items\":{suffix}"), &ImportOptions::default());
        // Well-formed JSON with odd shapes and types.
        let items = [
            format!(r#"{{"items":[{{"type":{item_type},"name":{value:?},"login":{{"password":{value:?},"totp":{value:?},"uris":[{{"uri":{value:?}}},5]}}}}]}}"#),
            format!(r#"{{"items":[{{"type":1,"login":{value:?},"fields":[{{"name":1,"value":null}}],"folderId":{value:?}}}],"folders":[{{"id":{value:?},"name":{value:?}}}]}}"#),
            format!(r#"{{"items":{{"type":{item_type}}},"folders":{value:?},"encrypted":{value:?}}}"#),
            format!(r#"{{"items":[null,1,"x",[],{{"type":3,"card":{value:?}}},{{"type":4,"identity":[]}},{{"type":5,"sshKey":{{"privateKey":{value:?}}}}}]}}"#),
        ];
        for text in items {
            let _ = import::parse(ImportFormat::Bitwarden, &text, &ImportOptions::default());
        }
    }

    #[test]
    fn import_keepass_xml_structured(suffix in spicy(), value in "[^<>&]{0,40}") {
        let _ = import::parse(ImportFormat::KeepassXml, &format!("<KeePassFile><Root>{suffix}"), &ImportOptions::default());
        let text = format!(
            "<KeePassFile><Root><Group><Name>{value}</Name><Entry><String><Key>Title</Key><Value>{value}</Value></String>\
             <String><Key>Password</Key><Value>{value}</Value></String><String><Key>otp</Key><Value>otpauth://totp/{value}</Value></String>\
             <String><Key>{value}</Key></String><String><Value/></String></Entry>{suffix}</Group></Root></KeePassFile>"
        );
        let _ = import::parse(ImportFormat::KeepassXml, &text, &ImportOptions::default());
    }

    #[test]
    fn import_dotenv_structured(lines in prop::collection::vec((spicy(), spicy()), 0..8), profile in prop::option::of(".{0,20}")) {
        let text: String = lines.iter().map(|(k, v)| format!("{k}={v}\nexport {k}=\"{v}\nX_KEY='{v}\n")).collect();
        let _ = import::parse_dotenv_vars(&text);
        let options = ImportOptions { profile_name: profile, ..Default::default() };
        let _ = import::parse(ImportFormat::Dotenv, &text, &options);
    }

    #[test]
    fn parse_dotenv_vars_never_panics(text in spicy()) {
        let _ = import::parse_dotenv_vars(&text);
    }

    #[test]
    fn scanner_never_panics(text in spicy()) {
        let lines = text.lines().count();
        for finding in Scanner::new().scan(&text) {
            prop_assert!(finding.line >= 1 && finding.line <= lines);
            prop_assert!(finding.column >= 1);
        }
    }

    #[test]
    fn scanner_on_key_shaped_text(
        before in spicy(),
        template in any::<prop::sample::Index>(),
        tail in "[A-Za-z0-9_.-]{0,60}",
        after in spicy(),
    ) {
        let prefixes: Vec<&str> = templates::TEMPLATES.iter().flat_map(|t| t.prefixes.iter().copied()).collect();
        let key = format!("{}{tail}", template.get(&prefixes));
        let text = format!("{before}{key}{after}");
        for finding in Scanner::new().scan(&text) {
            prop_assert!(finding.line >= 1 && finding.line <= text.lines().count());
            // Previews are masked, so the secret's tail never shows up whole.
            if tail.len() >= 20 {
                prop_assert!(!finding.preview.contains(&key));
            }
        }
        let _ = templates::detect(&key);
    }

    #[test]
    fn mask_shows_only_the_first_four_chars(s in prop_oneof![any::<String>(), "[A-Za-z0-9_-]{0,80}"]) {
        let out = scan::mask(&s);
        let count = s.chars().count();
        let head: String = s.chars().take(4).collect();
        // Exactly the first four characters, then a fixed suffix with the length.
        prop_assert_eq!(out.strip_suffix(&format!("…({count} chars)")), Some(head.as_str()));
        if count >= 8 {
            let hidden: String = s.chars().skip(4).take(4).collect();
            let frame = format!("{head}…({count} chars)");
            // `out` is just `frame`, so the hidden chars can only appear by coincidence.
            prop_assert!(!out.contains(&hidden) || frame.contains(&hidden));
        }
    }

    #[test]
    fn var_ref_parse_never_panics(s in spicy()) {
        let var = VarRef::parse(&s);
        prop_assert_eq!(var.entry.trim(), var.entry.as_str());
    }

    #[test]
    fn templates_detect_never_panics(s in spicy()) {
        if let Some(template) = templates::detect(&s) {
            prop_assert!(template.prefixes.iter().any(|p| s.trim().starts_with(p)));
        }
    }
}
