#![cfg(all(windows, feature = "server"))]

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use hide_agent::{
    Context, EnvSource, EnvVar, ErrorCode, Field, FieldRef, Request, Response,
    client::{ClientError, request_to},
    server::{self, ClientInfo},
};
use hide_core::EnvSpec;

fn unique_pipe(tag: &str) -> String {
    format!(r"\\.\pipe\hideos-test-{tag}-{}", std::process::id())
}

fn spawn_server(name: &str, seen: Arc<AtomicUsize>) {
    let listener = server::bind(name).unwrap();
    let handler: server::Handler = Arc::new(move |client: ClientInfo, req: Request| {
        seen.fetch_add(1, Ordering::SeqCst);
        // The client is this very test process.
        assert_eq!(client.pid, Some(std::process::id()));
        assert!(client.exe.as_deref().is_some_and(|e| e.ends_with(".exe")));
        match req {
            Request::Status => Response::Status {
                unlocked: true,
                vault_path: "C:\\v.hide".into(),
                app_version: "test".into(),
            },
            Request::Env {
                source: EnvSource::Spec(spec),
                ..
            } => Response::Env {
                vars: vec![EnvVar {
                    name: spec.profile.unwrap_or_default(),
                    value: "secret".into(),
                }],
            },
            _ => Response::error(ErrorCode::Denied, "nope"),
        }
    });
    tokio::spawn(listener.serve(handler));
}

#[tokio::test(flavor = "multi_thread")]
async fn round_trips_and_reports_client_process() {
    let name = unique_pipe("rt");
    let seen = Arc::new(AtomicUsize::new(0));
    spawn_server(&name, seen.clone());

    let n = name.clone();
    let (status, env, denied) = tokio::task::spawn_blocking(move || {
        let status = request_to(&n, &Request::Status).unwrap();
        let env = request_to(
            &n,
            &Request::Env {
                source: EnvSource::Spec(EnvSpec {
                    profile: Some("VAR".into()),
                    vars: vec![],
                }),
                context: Context::default(),
            },
        )
        .unwrap();
        let denied = request_to(
            &n,
            &Request::Get {
                entry: "x".into(),
                field: FieldRef::Builtin(Field::Secret),
                context: Context::default(),
            },
        )
        .unwrap();
        (status, env, denied)
    })
    .await
    .unwrap();

    assert!(matches!(status, Response::Status { unlocked: true, .. }));
    match env {
        Response::Env { vars } => {
            assert_eq!(vars[0].name, "VAR");
            assert_eq!(vars[0].value.expose(), "secret");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        denied,
        Response::Error {
            code: ErrorCode::Denied,
            ..
        }
    ));
    assert_eq!(seen.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_clients() {
    let name = unique_pipe("many");
    let seen = Arc::new(AtomicUsize::new(0));
    spawn_server(&name, seen.clone());

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let n = name.clone();
            tokio::task::spawn_blocking(move || request_to(&n, &Request::Status).unwrap())
        })
        .collect();
    for h in handles {
        assert!(matches!(h.await.unwrap(), Response::Status { .. }));
    }
    assert_eq!(seen.load(Ordering::SeqCst), 8);
}

#[tokio::test(flavor = "multi_thread")]
async fn second_server_cannot_take_the_name() {
    let name = unique_pipe("squat");
    let _first = server::bind(&name).unwrap();
    assert!(server::bind(&name).is_err());
}

#[test]
fn no_agent_means_not_running() {
    let err = request_to(&unique_pipe("absent"), &Request::Status).unwrap_err();
    assert!(matches!(err, ClientError::NotRunning), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn handler_sees_the_client_hang_up() {
    use std::{io::Write, sync::atomic::AtomicBool, time::Duration};

    let name = unique_pipe("hangup");
    let noticed = Arc::new(AtomicBool::new(false));
    let flag = noticed.clone();
    let listener = server::bind(&name).unwrap();
    let handler: server::Handler = Arc::new(move |client: ClientInfo, _req: Request| {
        assert!(!client.hung_up.is_set());
        // Wait like a pending approval would, until the client goes away.
        for _ in 0..100 {
            if client.hung_up.is_set() {
                flag.store(true, Ordering::SeqCst);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Response::error(ErrorCode::Timeout, "gone")
    });
    tokio::spawn(listener.serve(handler));

    let n = name.clone();
    tokio::task::spawn_blocking(move || {
        let mut pipe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&n)
            .unwrap();
        pipe.write_all(b"{\"v\":2,\"request\":{\"type\":\"status\"}}\n")
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        // Dropped without reading the reply.
    })
    .await
    .unwrap();

    for _ in 0..100 {
        if noticed.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(noticed.load(Ordering::SeqCst));
}

/// A pipe some other account created (here, one of Windows' own service
/// pipes) is never spoken to, even though it opens fine.
#[test]
fn a_pipe_owned_by_someone_else_is_refused() {
    for name in [r"\\.\pipe\wkssvc", r"\\.\pipe\ntsvcs", r"\\.\pipe\srvsvc"] {
        match request_to(name, &Request::Status) {
            Err(ClientError::Untrusted) => return,
            // Not present or not openable on this machine: try the next.
            Err(e @ (ClientError::NotRunning | ClientError::Io(_))) => eprintln!("{name}: {e}"),
            other => panic!("{name}: {other:?}"),
        }
    }
    eprintln!("skipped: no system pipe could be opened here");
}
