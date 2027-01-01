//! End-to-end tests for profiles, `hide run`, `hide env`, `.hideos` files and
//! the agent path (against a fake agent).
//!
//! Windows only: the fake agent listens on a named pipe.

#![cfg(windows)]

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex},
};

use hide_agent::{EnvSource, EnvVar, ErrorCode, Request, Response, server};
use tempfile::TempDir;

const PW: &str = "test master password";
const NO_AGENT_PIPE: &str = r"\\.\pipe\hideos-inject-tests-no-agent";

struct Env {
    dir: TempDir,
    vault: PathBuf,
}

impl Env {
    /// A vault with a Claude key, a GitHub token and a DB password.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault.hide");
        let env = Self { dir, vault };
        env.ok(&["init"], "");
        env.ok(
            &[
                "add",
                "api-key",
                "Claude",
                "-p",
                "anthropic",
                "--env",
                "ANTHROPIC_API_KEY",
                "--secret-stdin",
            ],
            "sk-ant-test\n",
        );
        env.ok(
            &[
                "add",
                "token",
                "GitHub PAT",
                "-p",
                "github",
                "--env",
                "GITHUB_TOKEN",
                "--secret-stdin",
            ],
            "ghp_test\n",
        );
        env.ok(
            &["add", "password", "DB", "-u", "admin", "--secret-stdin"],
            "db pass with \"quotes\"\n",
        );
        env
    }

    fn run_full(&self, args: &[&str], extra_stdin: &str, pipe: &str, cwd: Option<&Path>) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hide"));
        cmd.arg("--vault")
            .arg(&self.vault)
            .arg("--password-stdin")
            .args(args)
            .env_remove("HIDE_VAULT")
            .env_remove("HIDE_NO_AGENT")
            .env("HIDE_AGENT_PIPE", pipe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{PW}\n{extra_stdin}").as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn ok_in(&self, cwd: Option<&Path>, args: &[&str], extra_stdin: &str) -> String {
        let out = self.run_full(args, extra_stdin, NO_AGENT_PIPE, cwd);
        assert!(
            out.status.success(),
            "hide {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn ok(&self, args: &[&str], extra_stdin: &str) -> String {
        self.ok_in(None, args, extra_stdin)
    }

    fn fails_in(&self, cwd: Option<&Path>, args: &[&str]) -> String {
        let out = self.run_full(args, "", NO_AGENT_PIPE, cwd);
        assert!(
            !out.status.success(),
            "hide {args:?} unexpectedly succeeded"
        );
        String::from_utf8(out.stderr).unwrap()
    }
}

/// `cmd /C echo %NAME%` prints the variable, or `%NAME%` itself when unset.
fn echo(var: &str) -> Vec<String> {
    ["--", "cmd", "/C", "echo", &format!("%{var}%")]
        .map(String::from)
        .to_vec()
}

fn args<'a>(head: &[&'a str], tail: &'a [String]) -> Vec<&'a str> {
    head.iter()
        .copied()
        .chain(tail.iter().map(String::as_str))
        .collect()
}

#[test]
fn profile_lifecycle() {
    let env = Env::new();
    env.ok(&["profile", "create", "dev", "-d", "Local development"], "");
    env.ok(&["profile", "add", "dev", "Claude"], "");
    env.ok(&["profile", "add", "dev", "github", "--as", "GH_TOKEN"], "");

    let shown = env.ok(&["profile", "show", "DEV"], "");
    assert!(shown.contains("ANTHROPIC_API_KEY  ← \"Claude\""), "{shown}");
    assert!(shown.contains("GH_TOKEN"));
    assert!(
        env.ok(&["profile", "list"], "")
            .contains("Local development")
    );

    // DB has no env var name of its own.
    let err = env.fails_in(None, &["profile", "add", "dev", "DB"]);
    assert!(err.contains("pass --as NAME"), "{err}");
    assert!(
        env.fails_in(None, &["profile", "create", "Dev"])
            .contains("already exists")
    );

    env.ok(&["profile", "rm-var", "dev", "GH_TOKEN"], "");
    env.ok(&["profile", "rename", "dev", "work"], "");
    assert!(
        !env.ok(&["profile", "show", "work"], "")
            .contains("GH_TOKEN")
    );
    env.ok(&["profile", "delete", "work", "--yes"], "");
    assert!(
        env.fails_in(None, &["profile", "show", "work"])
            .contains("no profile")
    );
}

#[test]
fn run_injects_profile_and_with_vars_and_passes_exit_code() {
    let env = Env::new();
    env.ok(&["profile", "create", "dev"], "");
    env.ok(&["profile", "add", "dev", "Claude"], "");

    let cmd = echo("ANTHROPIC_API_KEY");
    assert_eq!(
        env.ok(&args(&["run", "--profile", "dev"], &cmd), "").trim(),
        "sk-ant-test"
    );

    let cmd = echo("DATABASE_PASSWORD");
    let out = env.ok(&args(&["run", "--with", "DATABASE_PASSWORD=DB"], &cmd), "");
    assert_eq!(out.trim(), "db pass with \"quotes\"");

    let exit = ["--", "cmd", "/C", "exit", "7"].map(String::from);
    let out = env.run_full(&args(&["run", "-p", "dev"], &exit), "", NO_AGENT_PIPE, None);
    assert_eq!(out.status.code(), Some(7));

    // Every problem is reported, and nothing runs.
    let cmd = echo("X");
    let err = env.fails_in(None, &args(&["run", "-p", "nope", "-w", "Missing"], &cmd));
    assert!(
        err.contains("no profile named") && err.contains("no entry titled"),
        "{err}"
    );
}

/// A Google Drive credential: the client secret is the entry's secret, the
/// client ID a custom field, and one profile injects both.
#[test]
fn two_vars_can_point_at_two_fields_of_one_entry() {
    let env = Env::new();
    env.ok(
        &[
            "add",
            "api-key",
            "Google Drive",
            "-p",
            "google_oauth",
            "--plain-field",
            "Client ID=123.apps.googleusercontent.com",
            "--secret-stdin",
        ],
        "GOCSPX-client-secret\n",
    );
    assert_eq!(
        env.ok(&["get", "Google Drive", "--print"], "").trim(),
        "GOCSPX-client-secret"
    );
    assert_eq!(
        env.ok(
            &["get", "Google Drive", "--field", "Client ID", "--print"],
            ""
        )
        .trim(),
        "123.apps.googleusercontent.com"
    );

    env.ok(&["profile", "create", "drive"], "");
    env.ok(&["profile", "add", "drive", "Google Drive"], "");
    env.ok(
        &[
            "profile",
            "add",
            "drive",
            "Google Drive",
            "--as",
            "GOOGLE_CLIENT_ID",
            "--field",
            "client id",
        ],
        "",
    );
    let shown = env.ok(&["profile", "show", "drive"], "");
    assert!(shown.contains("field \"Client ID\""), "{shown}");
    assert!(shown.contains("GOOGLE_CLIENT_SECRET"), "{shown}");

    let cmd = [
        "--",
        "cmd",
        "/C",
        "echo",
        "%GOOGLE_CLIENT_ID% %GOOGLE_CLIENT_SECRET%",
    ]
    .map(String::from)
    .to_vec();
    let out = env.ok(&args(&["run", "--profile", "drive"], &cmd), "");
    // cmd keeps the quotes it needed around the argument.
    assert_eq!(
        out.trim().trim_matches('"'),
        "123.apps.googleusercontent.com GOCSPX-client-secret"
    );

    let err = env.fails_in(
        None,
        &["profile", "add", "drive", "Google Drive", "--field", "Nope"],
    );
    assert!(err.contains("it has: Client ID"), "{err}");
}

#[test]
fn env_formats() {
    let env = Env::new();
    let base = ["env", "-w", "ANTHROPIC_API_KEY=Claude", "-w", "PW=DB"];
    let dotenv = env.ok(&base, "");
    assert!(dotenv.contains("ANTHROPIC_API_KEY=\"sk-ant-test\""));
    assert!(
        dotenv.contains(r#"PW="db pass with \"quotes\"""#),
        "{dotenv}"
    );

    let ps = env.ok(&[&base[..], &["--format", "powershell"]].concat(), "");
    assert!(ps.contains("$env:PW = 'db pass with \"quotes\"'"), "{ps}");

    let json = env.ok(&[&base[..], &["--format", "json"]].concat(), "");
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["ANTHROPIC_API_KEY"], "sk-ant-test");
}

#[test]
fn project_file_needs_trust_and_trust_pins_content() {
    let env = Env::new();
    let project = env.dir.path().join("repo");
    let sub = project.join("src");
    fs::create_dir_all(&sub).unwrap();
    env.ok_in(
        Some(&project),
        &["project", "init", "-w", "TOKEN=GitHub PAT"],
        "",
    );
    let text = fs::read_to_string(project.join(".hideos")).unwrap();
    assert!(text.contains("TOKEN = \"GitHub PAT\""), "{text}");
    assert!(!text.contains("ghp_"));

    let cmd = echo("TOKEN");
    // Untrusted, and no terminal to ask on.
    let err = env.fails_in(Some(&sub), &args(&["run"], &cmd));
    assert!(err.contains("hide project trust"), "{err}");

    env.ok_in(Some(&sub), &["project", "trust"], "");
    assert_eq!(
        env.ok_in(Some(&sub), &args(&["run"], &cmd), "").trim(),
        "ghp_test"
    );

    // Editing the file revokes trust.
    fs::write(project.join(".hideos"), "[env]\nTOKEN = \"Claude\"\n").unwrap();
    assert!(
        env.fails_in(Some(&sub), &args(&["run"], &cmd))
            .contains("isn't trusted")
    );

    // Explicit flags skip the project file entirely.
    let out = env.ok_in(Some(&sub), &args(&["run", "-w", "TOKEN=DB"], &cmd), "");
    assert_eq!(out.trim(), "db pass with \"quotes\"");

    assert!(
        env.ok_in(Some(&sub), &["project", "show"], "")
            .contains("TOKEN = \"Claude\"")
    );
    let none = env.dir.path().join("elsewhere");
    fs::create_dir_all(&none).unwrap();
    assert!(
        env.fails_in(Some(&none), &args(&["run"], &cmd))
            .contains("nothing to inject")
    );
}

/// Starts a fake HideOS agent serving `vault_path`; `reply` answers env/get.
fn fake_agent(
    tag: &str,
    vault_path: &Path,
    unlocked: bool,
    reply: impl Fn(Request) -> Response + Send + Sync + 'static,
) -> (tokio::runtime::Runtime, String, Arc<Mutex<Vec<Request>>>) {
    let pipe = format!(r"\\.\pipe\hideos-inject-{tag}-{}", std::process::id());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let vault_path = vault_path.display().to_string();
    let log = seen.clone();
    let handler: server::Handler = Arc::new(move |_client, req: Request| {
        log.lock().unwrap().push(req.clone());
        match req {
            Request::Status => Response::Status {
                unlocked,
                vault_path: vault_path.clone(),
                app_version: "test".into(),
            },
            other => reply(other),
        }
    });
    let listener = {
        let _guard = rt.enter();
        server::bind(&pipe).unwrap()
    };
    rt.spawn(listener.serve(handler));
    (rt, pipe, seen)
}

#[test]
fn run_and_get_use_the_unlocked_app() {
    let env = Env::new();
    let (_rt, pipe, seen) = fake_agent("ok", &env.vault, true, |req| match req {
        Request::Env { .. } => Response::Env {
            vars: vec![EnvVar {
                name: "FROM_AGENT".into(),
                value: "agent-secret".into(),
            }],
        },
        Request::Get { .. } => Response::Secret {
            title: "Claude".into(),
            value: "agent-key".into(),
        },
        _ => Response::error(ErrorCode::Invalid, "?"),
    });

    // No master password on stdin: it must not be needed.
    let cmd = echo("FROM_AGENT");
    let out = Command::new(env!("CARGO_BIN_EXE_hide"))
        .arg("--vault")
        .arg(&env.vault)
        .args(args(&["run", "--profile", "dev"], &cmd))
        .env("HIDE_AGENT_PIPE", &pipe)
        .env_remove("HIDE_NO_AGENT")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "agent-secret");

    let out = env.run_full(&["get", "claude", "--print"], "", &pipe, None);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "agent-key\n");

    let requests = seen.lock().unwrap();
    let env_req = requests
        .iter()
        .find(|r| matches!(r, Request::Env { .. }))
        .unwrap();
    match env_req {
        Request::Env {
            source: EnvSource::Spec(spec),
            context,
        } => {
            assert_eq!(spec.profile.as_deref(), Some("dev"));
            assert!(
                context
                    .command
                    .as_deref()
                    .unwrap()
                    .starts_with("cmd /C echo")
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn denial_in_the_app_is_final() {
    let env = Env::new();
    let (_rt, pipe, _) = fake_agent("deny", &env.vault, true, |_| {
        Response::error(ErrorCode::Denied, "denied")
    });
    let out = env.run_full(&["get", "Claude", "--print"], "", &pipe, None);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("denied in HideOS"));
    assert!(out.stdout.is_empty());
}

#[test]
fn locked_app_or_other_vault_falls_back_to_the_password() {
    let env = Env::new();
    let (_rt, pipe, seen) = fake_agent("locked", &env.vault, false, |_| {
        panic!("a locked app must not be asked for secrets")
    });
    let out = env.run_full(&["get", "Claude", "--print"], "", &pipe, None);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "sk-ant-test\n");
    assert_eq!(seen.lock().unwrap().len(), 1, "only a status check");

    let other = env.dir.path().join("other.hide");
    let (_rt2, pipe2, seen2) = fake_agent("othervault", &other, true, |_| {
        panic!("an app with a different vault must not be asked")
    });
    let out = env.run_full(&["get", "Claude", "--print"], "", &pipe2, None);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "sk-ant-test\n");
    assert_eq!(seen2.lock().unwrap().len(), 1);

    // --no-agent never even checks.
    let (_rt3, pipe3, seen3) = fake_agent("noagent", &env.vault, true, |_| panic!("asked"));
    let out = env.run_full(
        &["--no-agent", "get", "Claude", "--print"],
        "",
        &pipe3,
        None,
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "sk-ant-test\n");
    assert!(seen3.lock().unwrap().is_empty());
}
