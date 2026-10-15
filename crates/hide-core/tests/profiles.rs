use std::fs;

use hide_core::{Entry, EnvSpec, Error, KdfParams, Profile, Project, ProjectFile, VarRef, Vault};
use tempfile::TempDir;

const PW: &str = "correct horse battery staple";

fn vault() -> (TempDir, Vault) {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(
        dir.path().join("v.hide"),
        PW,
        KdfParams::new(1024, 1, 1).unwrap(),
    )
    .unwrap();
    v.add(Entry::api_key(
        "Claude",
        "anthropic",
        "sk-ant-1",
        Some("ANTHROPIC_API_KEY"),
    ))
    .unwrap();
    v.add(Entry::token(
        "GitHub PAT",
        "github",
        "ghp_1",
        Some("GITHUB_TOKEN"),
    ))
    .unwrap();
    v.add(Entry::password("DB", "admin", "db-pass")).unwrap();
    (dir, v)
}

fn id(v: &Vault, title: &str) -> hide_core::Uuid {
    v.find_by_title(title).unwrap().id
}

fn pairs(vars: &[hide_core::ResolvedVar]) -> Vec<(String, String)> {
    vars.iter()
        .map(|v| (v.env_var.clone(), v.value.expose().to_owned()))
        .collect()
}

#[test]
fn profile_resolves_and_survives_reopen() {
    let (dir, mut v) = vault();
    let mut p = Profile::new("hideos-dev");
    p.set_var("ANTHROPIC_API_KEY", id(&v, "Claude"), None);
    p.set_var("DATABASE_PASSWORD", id(&v, "DB"), None);
    v.add_profile(p).unwrap();
    v.save().unwrap();

    let v = Vault::open(dir.path().join("v.hide"), PW).unwrap();
    let spec = EnvSpec {
        profile: Some("HIDEOS-DEV".into()),
        vars: vec![],
    };
    assert_eq!(
        pairs(&v.resolve_env(&spec).unwrap()),
        [
            ("ANTHROPIC_API_KEY".into(), "sk-ant-1".into()),
            ("DATABASE_PASSWORD".into(), "db-pass".into())
        ]
    );
}

#[test]
fn explicit_vars_override_and_default_to_entry_env_name() {
    let (_dir, mut v) = vault();
    let mut p = Profile::new("p");
    p.set_var("GITHUB_TOKEN", id(&v, "Claude"), None);
    v.add_profile(p).unwrap();

    let spec = EnvSpec {
        profile: Some("p".into()),
        vars: vec![VarRef::parse("github pat"), VarRef::parse("PW=DB")],
    };
    assert_eq!(
        pairs(&v.resolve_env(&spec).unwrap()),
        [
            ("GITHUB_TOKEN".into(), "ghp_1".into()),
            ("PW".into(), "db-pass".into())
        ]
    );
}

#[test]
fn profile_vars_can_point_at_a_custom_field() {
    let (_dir, mut v) = vault();
    let claude = id(&v, "Claude");
    v.update(claude, |e| {
        e.set_custom("Client ID", "123.apps", false).unwrap()
    })
    .unwrap();
    let mut p = Profile::new("p");
    p.set_var("ANTHROPIC_API_KEY", claude, None);
    p.set_var("CLIENT_ID", claude, Some("client id".into()));
    v.add_profile(p).unwrap();

    let spec = EnvSpec {
        profile: Some("p".into()),
        vars: vec![],
    };
    assert_eq!(
        pairs(&v.resolve_env(&spec).unwrap()),
        [
            ("ANTHROPIC_API_KEY".into(), "sk-ant-1".into()),
            ("CLIENT_ID".into(), "123.apps".into())
        ]
    );

    // Dropping the field is reported per variable, not silently ignored.
    v.update(claude, |e| assert!(e.remove_custom("Client ID")))
        .unwrap();
    match v.resolve_env(&spec) {
        Err(Error::Env(problems)) => {
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(problems[0].contains("CLIENT_ID"), "{problems:?}");
            assert!(problems[0].contains("client id"), "{problems:?}");
        }
        other => panic!("expected Env error, got {other:?}"),
    }
}

#[test]
fn resolve_reports_every_problem() {
    let (_dir, v) = vault();
    let spec = EnvSpec {
        profile: Some("missing".into()),
        vars: vec![VarRef::parse("Nope"), VarRef::parse("DB")],
    };
    match v.resolve_env(&spec) {
        Err(Error::Env(problems)) => {
            assert_eq!(problems.len(), 3, "{problems:?}");
            assert!(problems[2].contains("has no env var name"));
        }
        other => panic!("expected Env error, got {other:?}"),
    }
}

#[test]
fn profile_validation() {
    let (_dir, mut v) = vault();
    assert!(v.add_profile(Profile::new("bad name")).is_err());
    v.add_profile(Profile::new("dup")).unwrap();
    assert!(v.add_profile(Profile::new("DUP")).is_err());

    let mut bad_var = Profile::new("x");
    bad_var.set_var("1BAD", id(&v, "DB"), None);
    assert!(v.add_profile(bad_var).is_err());

    // An invalid edit is rolled back.
    let dup = v.find_profile("dup").unwrap().id;
    assert!(
        v.update_profile(dup, |p| p.name = "has space".into())
            .is_err()
    );
    assert_eq!(v.profile(dup).unwrap().name, "dup");
    v.update_profile(dup, |p| p.name = "renamed".into())
        .unwrap();
    assert!(v.find_profile("renamed").is_some());
    v.remove_profile(dup).unwrap();
    assert!(v.profiles().is_empty());
}

#[test]
fn deleting_an_entry_removes_it_from_profiles() {
    let (_dir, mut v) = vault();
    let claude = id(&v, "Claude");
    let mut p = Profile::new("p");
    p.set_var("ANTHROPIC_API_KEY", claude, None);
    p.set_var("GITHUB_TOKEN", id(&v, "GitHub PAT"), None);
    v.add_profile(p).unwrap();

    v.remove(claude).unwrap();
    let vars = &v.find_profile("p").unwrap().vars;
    assert_eq!(vars.len(), 1);
    assert_eq!(vars[0].env_var, "GITHUB_TOKEN");
}

#[test]
fn project_file_find_spec_and_trust() {
    let (dir, mut v) = vault();
    let root = dir.path().join("repo");
    let nested = root.join("src").join("deep");
    fs::create_dir_all(&nested).unwrap();
    fs::write(
        root.join(".hideos"),
        "profile = \"p\"\n\n[env]\nGH = \"GitHub PAT\"\n",
    )
    .unwrap();
    v.add_profile(Profile::new("p")).unwrap();

    let project = Project::find(&nested)
        .unwrap()
        .expect("found from a subdirectory");
    assert!(project.path.ends_with(".hideos"));
    assert_eq!(project.file.profile.as_deref(), Some("p"));
    assert_eq!(
        pairs(&v.resolve_env(&project.file.spec()).unwrap()),
        [("GH".into(), "ghp_1".into())]
    );

    assert!(!v.is_trusted(&project));
    v.trust_project(&project);
    assert!(v.is_trusted(&project));

    // Any edit to the file invalidates trust.
    fs::write(root.join(".hideos"), "[env]\nGH = \"DB\"\n").unwrap();
    let edited = Project::load(&root.join(".hideos")).unwrap();
    assert_ne!(edited.hash, project.hash);
    assert!(!v.is_trusted(&edited));

    // Re-trusting replaces the old record instead of adding a second one.
    v.trust_project(&edited);
    assert_eq!(v.trusted_projects().len(), 1);
    assert!(v.untrust_project(&edited.path.to_string_lossy()));
    assert!(v.trusted_projects().is_empty());

    assert!(Project::find(dir.path()).unwrap().is_none());
}

#[test]
fn project_file_rejects_unknown_keys_and_round_trips() {
    assert!(ProjectFile::parse("profle = \"typo\"").is_err());
    let mut file = ProjectFile {
        profile: Some("dev".into()),
        ..Default::default()
    };
    file.env.insert("A".into(), "Claude".into());
    assert_eq!(ProjectFile::parse(&file.to_toml()).unwrap(), file);
}
