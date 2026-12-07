//! Phase 2A.1 R8 hermetic multi-step workflow integration test against a real `orxnud` daemon.
//!
//! Spawns only processes it creates: a loopback TLS `FakeProvider` with a self-signed
//! certificate and synthetic credential, plus an isolated `orxnud` daemon under a private
//! temporary state root. No external provider, keyring, or user state directory is touched.
//!
//! NOTE on crate boundary: `Cargo.toml` manifests are intentionally unmodified, so the
//! Ratatui `TestBackend` multi-step UI rendering test lives in `orxnu-tui`
//! (`t2a1_multistep_ratatui_testbackend_boundary_replacement_and_step2_completion`) while this
//! binary tests the real `orxnuctl::workflow` + `orxnuctl::client::Client` + `orxnud` daemon +
//! TLS provider path end to end using Tier-0 `text/word-count` (`awaiting-next-step` ->
//! `OutstandingKind::StepBoundary` preservation -> `task/continue` -> step 2 completion).

#![cfg(unix)]

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use orxnuctl::approval::{self, ApprovalStart, PreviewRequests};
use orxnuctl::client::{CallFailure, Client, ClientError};
use orxnuctl::workflow::{DoneOutcome, OutstandingKind, Phase, Session, execute, submit};
use serde_json::{Value, json};

const BROKEN_SESSION_BUS: &str = "unix:path=/nonexistent-orxnu-phase2a1-session-bus";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

fn daemon_bin() -> PathBuf {
    let exe = std::env::current_exe().expect("test executable path");
    for ancestor in exe.ancestors().skip(1) {
        let candidate = ancestor.join("orxnud");
        if candidate.is_file() {
            assert_the_daemon_binary_is_current(&candidate);
            return candidate;
        }
        if ancestor.file_name().is_some_and(|n| n == "target") {
            break;
        }
    }
    let manifest_fallback = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/orxnud");
    assert!(
        manifest_fallback.is_file(),
        "missing workspace binary: {} (searched from {})",
        manifest_fallback.display(),
        exe.display()
    );
    assert_the_daemon_binary_is_current(&manifest_fallback);
    manifest_fallback
}

fn assert_the_daemon_binary_is_current(binary: &Path) {
    assert!(
        binary.is_file(),
        "missing workspace binary: {}",
        binary.display()
    );
    let Some(source) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.join("orxnud-daemon").join("src"))
    else {
        return;
    };
    if !source.is_dir() {
        return;
    }
    let mut stack = vec![source];
    let mut newest = None;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(modified) = entry.metadata().and_then(|m| m.modified()) {
                newest = Some(newest.map_or(modified, |n: std::time::SystemTime| n.max(modified)));
            }
        }
    }
    if let (Ok(binary_time), Some(source_time)) =
        (std::fs::metadata(binary).and_then(|m| m.modified()), newest)
    {
        assert!(
            binary_time >= source_time,
            "daemon binary {} is older than daemon source; run `cargo build --bins` first",
            binary.display()
        );
    }
}

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let base = option_env!("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp"));
    std::fs::create_dir_all(&base).expect("create target tmp base");
    let seq = TEST_SEQ.fetch_add(1, Ordering::SeqCst);
    // Keep path short so Linux `sun_path` (<=107 bytes) fits `orxnud.sock`, and live under
    // the workspace owner (`target/tmp`) so ancestor-ownership checks succeed cleanly.
    let root = base.join(format!("p2a1-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create isolated state root");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
        .expect("restrict isolated state root");
    root
}

fn synthetic_credential() -> String {
    let mut bytes = [0_u8; 24];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .expect("read kernel random source");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("orxnud-phase2a1-e2e-synthetic-{hex}")
}

fn write_private(path: &Path, contents: &[u8]) {
    std::fs::write(path, contents).expect("write private test fixture");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .expect("restrict private test fixture");
}

struct FakeProvider {
    address: String,
    cert_file: PathBuf,
    credential_file: PathBuf,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    done_rx: std::sync::mpsc::Receiver<()>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl FakeProvider {
    fn start(contents: &[&str], credential: &str, root: &Path) -> Self {
        use rcgen::{CertificateParams, KeyPair, SanType};

        let mut params = CertificateParams::new(Vec::new()).expect("certificate parameters");
        params.subject_alt_names = vec![SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))];
        let key = KeyPair::generate().expect("key pair");
        let certificate = params.self_signed(&key).expect("self-signed certificate");
        let certs = vec![rustls::pki_types::CertificateDer::from(
            certificate.der().to_vec(),
        )];
        let signing_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
        );
        let config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, signing_key)
                .expect("TLS server config"),
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let address = listener.local_addr().expect("bound addr").to_string();
        let cert_file = root.join("provider.pem");
        let credential_file = root.join("provider-key.txt");
        write_private(&cert_file, certificate.pem().as_bytes());
        write_private(&credential_file, credential.as_bytes());

        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let expected = format!("Bearer {credential}");
        let contents: Vec<String> = contents.iter().map(|c| (*c).to_owned()).collect();

        let handle = std::thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        serve(stream, &config, &expected, &contents, &counted);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            let _ = done_tx.send(());
        });

        Self {
            address,
            cert_file,
            credential_file,
            requests,
            stop,
            done_rx,
            handle: Some(handle),
        }
    }

    fn count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.done_rx.recv_timeout(Duration::from_secs(5));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for FakeProvider {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve(
    stream: std::net::TcpStream,
    config: &rustls::ServerConfig,
    expected: &str,
    contents: &[String],
    counted: &AtomicUsize,
) {
    let _ = stream.set_read_timeout(Some(REQUEST_TIMEOUT));
    let _ = stream.set_write_timeout(Some(REQUEST_TIMEOUT));
    let Ok(connection) = rustls::ServerConnection::new(Arc::new(config.clone())) else {
        return;
    };
    let mut tls = rustls::StreamOwned::new(connection, stream);

    let mut head = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut length = 0usize;
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
        }
        if head.len() > 64 * 1024 {
            return;
        }
    }
    let split = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("complete header");
    let header_text = String::from_utf8_lossy(&head[..split]);
    for line in header_text.lines() {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap_or(usize::MAX);
        }
    }
    if length > 1024 * 1024 {
        return;
    }
    let header_bytes = split + 4;
    let mut body = Vec::new();
    body.extend_from_slice(&head[header_bytes..]);
    while body.len() < length {
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&chunk[..n.min(length - body.len())]),
        }
    }

    let presented = header_text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("authorization")
                .then(|| value.trim())
        })
        .unwrap_or_default();
    if presented != expected {
        let refusal = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = tls.write_all(refusal.as_bytes());
        let _ = tls.flush();
        let _ = tls.sock.shutdown(std::net::Shutdown::Both);
        return;
    }

    let ordinal = counted.fetch_add(1, Ordering::SeqCst);
    let Some(content) = contents.get(ordinal) else {
        let refusal =
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = tls.write_all(refusal.as_bytes());
        let _ = tls.flush();
        let _ = tls.sock.shutdown(std::net::Shutdown::Both);
        return;
    };
    let response_body = json!({
        "id": "chatcmpl-phase2a1",
        "object": "chat.completion",
        "model": "fake-model-1",
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": content },
            "finish_reason": "stop",
        }],
    })
    .to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
        response_body.len()
    );
    let _ = tls.write_all(response.as_bytes());
    let _ = tls.flush();
    let _ = tls.sock.shutdown(std::net::Shutdown::Both);
}

struct Guard {
    daemon: Option<Child>,
    root: PathBuf,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(daemon) = self.daemon.as_mut() {
            let _ = daemon.kill();
            let _ = daemon.wait();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Real `Client` wrapper that injects `max_steps: 2` only on the first `task/create` so
/// `workflow::submit/execute` drives a genuine daemon multi-step boundary without modifying
/// production workflow signatures or schemas.
struct MultiStepClient<'a> {
    inner: &'a Client,
    inject_next_create_max_steps: AtomicBool,
}

impl<'a> MultiStepClient<'a> {
    fn new(inner: &'a Client) -> Self {
        Self {
            inner,
            inject_next_create_max_steps: AtomicBool::new(true),
        }
    }
}

impl PreviewRequests for MultiStepClient<'_> {
    fn call(&self, method: &str, mut params: Value) -> Result<Value, ClientError> {
        if method == "task/create"
            && self
                .inject_next_create_max_steps
                .swap(false, Ordering::SeqCst)
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert("max_steps".to_owned(), json!(2));
        }
        self.inner.call(method, params)
    }

    fn call_staged(&self, method: &str, mut params: Value) -> Result<Value, CallFailure> {
        if method == "task/create"
            && self
                .inject_next_create_max_steps
                .swap(false, Ordering::SeqCst)
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert("max_steps".to_owned(), json!(2));
        }
        self.inner.call_staged(method, params)
    }
}

#[test]
fn t2a1_r8_multistep_step_boundary_preservation_and_step2_continuation_against_real_daemon() {
    let root = temp_root("r8");
    let state_root = root.join("orxnud");
    let credential = synthetic_credential();
    let mut guard = Guard {
        daemon: None,
        root: root.clone(),
    };

    // Strict RawProposal / RawDone schemas (`proposer.rs` uses `#[serde(deny_unknown_fields)]`,
    // so proposals contain only `capability`, `target`, and `params` — never `action`).
    let step1_proposal =
        r#"{"capability":"text/word-count","target":null,"params":{"text":"alpha beta gamma"}}"#;
    let task2_done = r#"{"done":true,"summary":"Independent replacement task completed without clearing step boundary"}"#;
    let step2_proposal =
        r#"{"capability":"text/word-count","target":null,"params":{"text":"delta epsilon"}}"#;

    let provider = FakeProvider::start(
        &[step1_proposal, task2_done, step2_proposal],
        &credential,
        &root,
    );
    let cert_file = provider.cert_file.clone();
    let credential_file = provider.credential_file.clone();
    let base_url = format!("https://{}/v1", provider.address);

    let mut daemon = Command::new(daemon_bin())
        .arg("--state-root")
        .arg(&state_root)
        .arg("--provider-base-url")
        .arg(&base_url)
        .arg("--provider-model")
        .arg("fake-model-1")
        .arg("--provider-credential-file")
        .arg(&credential_file)
        .env("XDG_STATE_HOME", &root)
        .env("SSL_CERT_FILE", &cert_file)
        .env("DBUS_SESSION_BUS_ADDRESS", BROKEN_SESSION_BUS)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn isolated orxnud daemon");

    let endpoint = state_root.join("orxnud.sock");
    let client = Client::new(&endpoint);
    let ready_deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    let mut last_err = String::new();
    while Instant::now() < ready_deadline {
        if let Ok(Some(exit_status)) = daemon.try_wait() {
            let mut err_out = String::new();
            if let Some(mut s) = daemon.stderr.take() {
                let _ = s.read_to_string(&mut err_out);
            }
            panic!("isolated daemon exited prematurely with {exit_status}: {err_out}");
        }
        if endpoint.exists() {
            match client.call("daemon/status", json!({})) {
                Ok(_) => {
                    ready = true;
                    break;
                }
                Err(e) => {
                    last_err = format!("{e}");
                }
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    guard.daemon = Some(daemon);
    assert!(
        ready,
        "isolated daemon never became ready (endpoint_exists={}, last_err={last_err})",
        endpoint.exists()
    );

    let wrapped = MultiStepClient::new(&client);
    let mut session = Session::new();

    // ---- Part A: Task 1 step 1 -> real daemon `awaiting-next-step` via workflow::submit/execute ----
    submit(
        &wrapped,
        &mut session,
        "Count words for multi-step task one",
    );
    assert_eq!(
        session.phase(),
        Phase::ReadyToExecute,
        "direct text/word-count proposal must reach ReadyToExecute: {:?}",
        session.events()
    );
    let task1_id = session
        .task_id()
        .expect("task 1 id must be populated")
        .to_owned();

    execute(&wrapped, &mut session);
    assert_eq!(
        session.phase(),
        Phase::Done,
        "step 1 verified reply must settle cleanly: {:?}",
        session.events()
    );
    assert_eq!(
        session.done_outcome(),
        Some(DoneOutcome::StepBoundary),
        "real daemon multi-step task must settle as DoneOutcome::StepBoundary"
    );
    assert!(!session.no_replay());
    assert!(!session.execution_uncertain());
    assert!(!session.approval_submission_uncertain());
    assert_eq!(session.task_id(), Some(task1_id.as_str()));
    assert!(session.proposal_id().is_none());
    assert!(session.claim_generation().is_none());

    // ---- Part B: Task 2 replacement preserves Task 1 StepBoundary in session.outstanding() ----
    submit(
        &wrapped,
        &mut session,
        "Complete an independent second task",
    );
    assert_eq!(session.phase(), Phase::Done);
    assert_eq!(session.done_outcome(), Some(DoneOutcome::Completed));
    let task2_id = session
        .task_id()
        .expect("task 2 id must be populated")
        .to_owned();
    assert_ne!(task1_id, task2_id);
    assert_eq!(session.outstanding().len(), 1);
    let preserved = &session.outstanding()[0];
    assert_eq!(preserved.kind, OutstandingKind::StepBoundary);
    assert_eq!(preserved.task_id, task1_id);
    assert!(preserved.protected);
    let preserved_worker = preserved.worker.clone();

    let listed = client
        .call("task/list", json!({}))
        .expect("task/list must succeed");
    let tasks = listed["tasks"].as_array().expect("tasks array");
    assert_eq!(tasks.len(), 2);
    let t1_row = tasks
        .iter()
        .find(|row| row["id"].as_str() == Some(&task1_id))
        .expect("task 1 row present");
    assert_eq!(t1_row["state"].as_str(), Some("awaiting-next-step"));
    assert_eq!(t1_row["steps_completed"].as_u64(), Some(1));
    assert_eq!(t1_row["max_steps"].as_u64(), Some(2));

    // ---- Part C: Task 1 step 2 continuation -> preview -> approve -> execute -> completed ----
    let cont = client
        .call(
            "task/continue",
            json!({ "task": task1_id, "worker": preserved_worker }),
        )
        .expect("task/continue from retained StepBoundary must succeed");
    assert_eq!(cont["continued"].as_bool(), Some(true), "{cont}");
    assert_eq!(cont["step"].as_u64(), Some(2), "{cont}");
    let step2_proposal_id = cont["proposal"]["proposal_id"]
        .as_str()
        .expect("step 2 proposal id")
        .to_owned();

    match approval::begin_approval_staged(
        &wrapped,
        true,
        &step2_proposal_id,
        json!({ "proposal": step2_proposal_id }),
    )
    .expect("step 2 preview + approval must succeed")
    {
        ApprovalStart::Submitted { .. } => {}
        other => panic!("expected direct approval submission for text/word-count, got {other:?}"),
    }

    let exec2 = client
        .call(
            "task/execute",
            json!({ "proposal": step2_proposal_id, "worker": preserved_worker }),
        )
        .expect("step 2 execution must succeed");
    assert_eq!(exec2["verified"].as_bool(), Some(true), "{exec2}");
    assert_eq!(
        exec2["task"]["state"].as_str(),
        Some("completed"),
        "{exec2}"
    );
    assert_eq!(
        exec2["task"]["steps_completed"].as_u64(),
        Some(2),
        "{exec2}"
    );
    assert_eq!(exec2["task"]["max_steps"].as_u64(), Some(2), "{exec2}");
    assert_eq!(exec2["step"]["completed"].as_u64(), Some(2), "{exec2}");

    let final_list = client
        .call("task/list", json!({}))
        .expect("final task/list must succeed");
    let final_t1 = final_list["tasks"]
        .as_array()
        .expect("tasks array")
        .iter()
        .find(|row| row["id"].as_str() == Some(&task1_id))
        .expect("task 1 row present");
    assert_eq!(final_t1["state"].as_str(), Some("completed"));
    assert_eq!(final_t1["steps_completed"].as_u64(), Some(2));
    assert_eq!(
        provider.count(),
        3,
        "three authenticated provider calls total"
    );
}
