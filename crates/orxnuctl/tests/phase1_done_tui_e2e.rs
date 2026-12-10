//! Phase 1 live acceptance: two deterministic `Done` outcomes through the real daemon and TUI.
//!
//! This is a dedicated local test, ignored in ordinary runs. It spawns only processes it
//! creates: a loopback TLS fake provider, a debug `orxnud`, and `orxnu-tui` under a PTY.
//! The credential is synthetic and never printed; no external provider is contacted.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Each authenticated provider request gets a distinct summary. The second summary is
/// the only evidence that can prove the second request reached the TUI: the completion
/// sentence itself is identical for both and a full redraw re-renders the conversation
/// history, so it cannot by itself distinguish the two Results.
const DONE_CONTENT_ONE: &str = r#"{"done":true,"summary":"Deterministic completion one"}"#;
const DONE_CONTENT_TWO: &str = r#"{"done":true,"summary":"Deterministic completion two"}"#;
const COMPLETION: &str = "OpenRayNux completed this task. No action or approval was required.";
const SUMMARY_ONE: &str = "Summary: Deterministic completion one";
const SUMMARY_TWO: &str = "Summary: Deterministic completion two";
const BROKEN_SESSION_BUS: &str = "unix:path=/nonexistent-orxnu-e2e-session-bus";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Removes ANSI/control sequences and all whitespace so a rendered sentence can be
/// matched regardless of styling escape codes or line wrapping in the PTY stream.
fn normalize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI: ESC [ ... final-byte. Also swallow a lone ESC and the next byte
            // for simple two-byte sequences, so no escape residue is left behind.
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            } else {
                chars.next();
            }
            continue;
        }
        if c.is_whitespace() || c.is_control() {
            continue;
        }
        out.push(c);
    }
    out
}

/// A binary built by this workspace, next to the test executable in `<profile>/`.
fn binary(name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("the test executable");
    let profile = exe
        .parent()
        .expect("the deps directory")
        .parent()
        .expect("the profile directory");
    let path = profile.join(name);
    assert!(path.is_file(), "missing workspace binary: {name}");
    path
}

/// A private, unique state root: never the owner's manual-test directory.
fn temp_root(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!(
        "orxnuctl-phase1-done-{pid}-{tag}-{nonce}",
        pid = std::process::id(),
        nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("a monotonic clock")
            .as_nanos()
    ));
    for attempt in 0..64u32 {
        let root = if attempt == 0 {
            base.clone()
        } else {
            std::path::PathBuf::from(format!("{}-{attempt:x}", base.display()))
        };
        #[allow(unused_mut)] // mutated only by the cfg(unix) mode() below; unused on Windows
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&root) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(&root)
                        .expect("workspace metadata")
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(mode, 0o700, "temp workspace must be private: {root:?}");
                }
                return root;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("create private temp dir {root:?}: {e}"),
        }
    }
    panic!("could not create a unique private temp dir");
}

/// A synthetic credential, never one from the owner's keyring.
fn synthetic_credential() -> String {
    use std::io::Read as _;
    let mut bytes = [0_u8; 24];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .expect("the kernel random source");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("orxnud-phase1-e2e-synthetic-{hex}")
}

fn write_private(path: &Path, contents: &[u8]) {
    std::fs::write(path, contents).expect("write test-only material");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .expect("restrict test-only material");
}

/// Loopback HTTPS provider returning an OpenAI-compatible content string chosen by the
/// authenticated request sequence (first request -> first content, second -> second).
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
        assert_eq!(
            contents.len(),
            2,
            "this test serves exactly two distinct Done replies"
        );
        use rcgen::{CertificateParams, KeyPair, SanType};

        let mut params = CertificateParams::new(Vec::new()).expect("certificate parameters");
        params.subject_alt_names = vec![SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))];
        let key = KeyPair::generate().expect("a key pair");
        let certificate = params.self_signed(&key).expect("a certificate");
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
                .expect("a TLS server configuration"),
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        listener
            .set_nonblocking(true)
            .expect("a nonblocking accept loop");
        let address = listener
            .local_addr()
            .expect("the bound address")
            .to_string();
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

/// Serves one TLS request. Logs no header values, request bodies or credentials.
///
/// The content is selected by the ordinal of this authenticated request, not by any
/// wall-clock assumption: `fetch_add` hands out 0 for the first, 1 for the second. An
/// unexpected third request is refused with a non-Done response rather than answered
/// with a fabricated completion.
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
        .expect("a complete header block");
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
    let _ = body; // the body is read in full but never logged or asserted on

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

    // The counter is incremented only after the credential was checked and the whole
    // request body was read, so its returned value is the ordinal of an authenticated
    // request. There is no timing dependency: request 1 always gets content[0], request
    // 2 always gets content[1], and anything beyond that is refused.
    let ordinal = counted.fetch_add(1, Ordering::SeqCst);
    let Some(content) = contents.get(ordinal) else {
        let refusal =
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = tls.write_all(refusal.as_bytes());
        let _ = tls.flush();
        let _ = tls.sock.shutdown(std::net::Shutdown::Both);
        return;
    };
    let response_body = serde_json::json!({
        "id": "chatcmpl-phase1",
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

/// A direct, read-only JSON-RPC call over the isolated daemon socket.
fn rpc_call(endpoint: &Path, method: &str) -> serde_json::Value {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(endpoint).expect("connect to the isolated daemon");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set the read deadline");
    let frame = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "phase1",
        "method": method,
        "params": {},
    });
    stream
        .write_all(&serde_json::to_vec(&frame).expect("encode the request"))
        .expect("write the request");
    stream.write_all(b"\n").expect("terminate the request");
    stream.flush().expect("flush the request");
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .expect("read the reply");
    serde_json::from_str(&line).expect("a JSON reply")
}

/// Safe task metadata only: ID, state, kind, attempts. No content is read or printed.
fn task_metadata(endpoint: &Path) -> Vec<(String, String, String, u64)> {
    let reply = rpc_call(endpoint, "task/list");
    let tasks = reply
        .get("result")
        .and_then(|r| r.get("tasks"))
        .and_then(serde_json::Value::as_array)
        .expect("a task array");
    tasks
        .iter()
        .map(|task| {
            (
                task.get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                task.get("state")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                task.get("kind")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                task.get("attempts")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or_default(),
            )
        })
        .collect()
}

/// Polls the structured, read-only task list until `n` tasks exist and every one is
/// durably `completed`, or the deadline passes. Returns the last observed rows so the
/// caller's assertions carry the evidence either way. Never reads task content.
fn wait_all_completed(
    endpoint: &Path,
    n: usize,
    timeout: Duration,
) -> Vec<(String, String, String, u64)> {
    let deadline = Instant::now() + timeout;
    let mut rows = Vec::new();
    while Instant::now() < deadline {
        rows = task_metadata(endpoint);
        if rows.len() == n && rows.iter().all(|row| row.1 == "completed") {
            return rows;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    rows
}

/// A real terminal session around the shipped TUI binary.
struct Pty {
    child: Child,
    writer: std::fs::File,
    /// Kept open so the child's slave descriptors remain valid for the session.
    _master: std::fs::File,
    /// The slave device path, used to change the window size and force a clean redraw.
    slave_path: PathBuf,
    /// The current row count, toggled to trigger a full clear+redraw on demand.
    rows: u16,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    seen: String,
}

impl Pty {
    fn start(root: &Path) -> Self {
        use rustix::pty::{OpenptFlags, openpt, ptsname, unlockpt};

        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("a PTY master");
        unlockpt(&master).expect("unlock the PTY");
        let master = std::fs::File::from(master);
        let slave_path = PathBuf::from(
            ptsname(&master, Vec::new())
                .expect("the PTY slave name")
                .to_string_lossy()
                .into_owned(),
        );
        // `rustix` in this workspace exposes only `pty`, so the window size is set with
        // the system `stty` utility before the child is spawned. No dependency changes.
        let size = Command::new("stty")
            .args(["rows", "40", "cols", "120"])
            .stdin(
                std::fs::OpenOptions::new()
                    .read(true)
                    .open(&slave_path)
                    .expect("open the PTY slave for stty"),
            )
            .status()
            .expect("run stty on the PTY slave");
        assert!(size.success(), "stty must set a 120x40 terminal");

        let slave = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&slave_path)
            .expect("open the PTY slave");
        let mut command = Command::new(binary("orxnu-tui"));
        command
            .env("XDG_STATE_HOME", root)
            .env("TERM", "xterm-256color")
            .stdin(Stdio::from(slave.try_clone().expect("clone the slave")))
            .stdout(Stdio::from(slave.try_clone().expect("clone the slave")))
            .stderr(Stdio::from(slave));
        let child = command.spawn().expect("spawn the real TUI under a PTY");

        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let mut reader = master
            .try_clone()
            .expect("clone the PTY master for reading");
        std::thread::spawn(move || {
            let mut chunk = [0_u8; 8192];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(chunk[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Self {
            child,
            writer: master.try_clone().expect("a writer"),
            _master: master,
            slave_path,
            rows: 40,
            rx,
            seen: String::new(),
        }
    }

    fn drain(&mut self) {
        loop {
            match self.rx.recv_timeout(Duration::from_millis(10)) {
                Ok(chunk) => self.seen.push_str(&String::from_utf8_lossy(&chunk)),
                Err(
                    std::sync::mpsc::RecvTimeoutError::Timeout
                    | std::sync::mpsc::RecvTimeoutError::Disconnected,
                ) => return,
            }
        }
    }

    /// The captured stream with ANSI/control sequences and all whitespace removed.
    ///
    /// A real terminal backend writes styled runs and wraps long lines, so a sentence
    /// is not guaranteed to appear as one contiguous, unbroken substring in the raw
    /// bytes. Normalizing both sides makes the match about the visible text, not the
    /// escape codes or the wrap points.
    fn normalized(&self) -> String {
        normalize(&self.seen)
    }

    /// Waits until `needle` appears (after normalization) at least `count` times.
    fn wait_for_text(&mut self, needle: &str, count: usize, timeout: Duration) -> bool {
        let want = normalize(needle);
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            self.drain();
            if self.normalized().matches(&want).count() >= count {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Forces one full, hole-free redraw of the current screen and waits for it.
    ///
    /// Ratatui's terminal backend only writes cells that changed since the previous
    /// frame, so a sentence accumulated across many incremental frames can have holes
    /// wherever a cell happened to be unchanged. Changing the row count makes
    /// `Terminal::autoresize` clear the screen and reset the diff buffer, so the next
    /// `draw` emits every cell of the current screen exactly once. Only the row count
    /// is toggled, never the column count, so line wrapping is identical.
    fn redraw_clean(&mut self) {
        self.drain();
        self.seen.clear();
        self.rows = if self.rows == 40 { 41 } else { 40 };
        let status = Command::new("stty")
            .args(["rows", &self.rows.to_string(), "cols", "120"])
            .stdin(
                std::fs::OpenOptions::new()
                    .read(true)
                    .open(&self.slave_path)
                    .expect("open the PTY slave for stty"),
            )
            .status()
            .expect("run stty to resize the PTY");
        assert!(status.success(), "stty must resize the PTY");
    }

    fn wait_for_count(&mut self, marker: &str, count: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            self.drain();
            if self.seen.matches(marker).count() >= count {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn send(&mut self, text: &str) {
        self.writer
            .write_all(text.as_bytes())
            .expect("write to the TUI");
        self.writer.flush().expect("flush to the TUI");
    }

    fn submit(&mut self, request: &str) {
        self.send(request);
        self.send("\r"); // Enter, verified in the TUI key map
    }

    fn has_any(&self, markers: &[&str]) -> bool {
        let hay = self.normalized();
        markers
            .iter()
            .any(|marker| hay.contains(&normalize(marker)))
    }

    fn exit(&mut self, timeout: Duration) -> bool {
        self.send("\x1b"); // Esc with an empty composer exits
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            self.drain();
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill(); // only this exact child
        let _ = self.child.wait();
        false
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Owns the one daemon child this test spawns and the one private temp root, so that on
/// any exit path the exact child is stopped and only this test's temporary material
/// (certificate, synthetic credential, state database, socket) is removed. The TUI
/// child and the provider thread are owned by their own locals and clean themselves up
/// through their own `Drop` impls before this guard runs.
struct Guard {
    daemon: Option<Child>,
    root: PathBuf,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(daemon) = self.daemon.as_mut() {
            let _ = daemon.kill(); // only the daemon spawned by this test
            let _ = daemon.wait();
        }
        // The root is unique to this invocation (pid + nonce) and was never the owner's
        // directory, so removing it whole only deletes this test's own material.
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
#[ignore = "local PTY acceptance test; run explicitly with --ignored --nocapture"]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Unix sockets and PTYs are required"
)]
fn phase1_done_completion_through_real_daemon_and_tui() {
    let root = temp_root("run");
    let state_root = root.join("orxnud");
    let credential = synthetic_credential();
    let mut guard = Guard {
        daemon: None,
        root: root.clone(),
    };

    let provider = FakeProvider::start(&[DONE_CONTENT_ONE, DONE_CONTENT_TWO], &credential, &root);
    let cert_file = provider.cert_file.clone();
    let credential_file = provider.credential_file.clone();
    let base_url = format!("https://{}/v1", provider.address);

    let daemon = Command::new(binary("orxnud"))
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
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the isolated daemon");
    let daemon_pid = daemon.id();

    let endpoint = state_root.join("orxnud.sock");
    let ready_deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    while Instant::now() < ready_deadline {
        if endpoint.exists()
            && rpc_call(&endpoint, "daemon/status")
                .get("result")
                .and_then(serde_json::Value::as_object)
                .is_some()
        {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "the isolated daemon never became ready");
    guard.daemon = Some(daemon);

    let mut tui = Pty::start(&root);
    assert!(
        tui.wait_for_count("PERSONAL AI WORKSPACE", 1, Duration::from_secs(15)),
        "the real TUI did not render its initial frame"
    );
    // The active model is shown in the header at 120 columns, without opening the
    // read-only settings view (which would cover the transcript). No credential value
    // is ever rendered; only the fixed non-secret model label is matched.
    assert!(
        tui.wait_for_text("fake-model-1", 1, Duration::from_secs(5)),
        "the TUI did not display the active model"
    );

    // ---- First independent request ----
    tui.submit("What is 2 + 2?");

    // Durable state is the authoritative evidence of Done. Wait for the task to be
    // completed on disk before trusting anything the terminal shows.
    let first_rows = wait_all_completed(&endpoint, 1, Duration::from_secs(90));
    assert_eq!(
        first_rows.len(),
        1,
        "exactly one task must exist after the first request"
    );
    assert!(
        !first_rows[0].0.is_empty(),
        "the first task must have a distinct id"
    );
    assert_eq!(
        first_rows[0].1, "completed",
        "the first task must be completed"
    );
    assert_eq!(
        first_rows[0].2, "query",
        "the first task kind must be query"
    );
    assert!(
        first_rows[0].3 >= 1,
        "the first task must record an attempt"
    );
    assert_eq!(provider.count(), 1, "one provider call for the first task");

    // Observe the first completion on a clean, full redraw of the real TUI, then
    // capture that snapshot before anything from request two can be rendered.
    tui.redraw_clean();
    assert!(
        tui.wait_for_text(COMPLETION, 1, Duration::from_secs(15)),
        "the first request did not display a completion Result on the real TUI"
    );
    assert!(
        tui.wait_for_text(SUMMARY_ONE, 1, Duration::from_secs(15)),
        "the first request did not display its unique summary"
    );
    let first_snapshot = tui.normalized();
    assert!(
        first_snapshot.contains(&normalize(SUMMARY_ONE)),
        "the captured first snapshot must contain the first unique summary"
    );
    assert!(
        !first_snapshot.contains(&normalize(SUMMARY_TWO)),
        "the second summary must not appear before the second request is submitted"
    );
    assert!(
        !tui.has_any(&[
            "no usable proposal id",
            "malformed",
            "unresolved outcome",
            "Action proposal prepared",
            "DISCLOSURE REVIEW",
            "awaiting your decision",
        ]),
        "the first request entered a failure or proposal path"
    );

    // ---- Second independent request (sent only after the first is fully done) ----
    tui.submit("What is 3 + 5?");

    let rows = wait_all_completed(&endpoint, 2, Duration::from_secs(90));
    assert_eq!(
        rows.len(),
        2,
        "exactly two tasks must exist after the second request"
    );
    assert_ne!(rows[0].0, rows[1].0, "the two task IDs must be distinct");
    assert!(
        rows.iter().any(|row| row.0 == first_rows[0].0),
        "the first task must still be present alongside the second"
    );
    assert!(
        rows.iter().all(|row| row.1 == "completed"),
        "both tasks must be completed"
    );
    assert!(
        rows.iter().all(|row| row.2 == "query"),
        "both tasks must be queries"
    );
    assert_eq!(provider.count(), 2, "exactly two provider calls in total");

    // Capture a fresh clean snapshot strictly AFTER the second request was submitted,
    // its task was durably completed, and the second provider request was confirmed.
    // `redraw_clean` clears the previously captured bytes and forces a full repaint, so
    // only the current screen can satisfy these assertions. The completion sentence is
    // identical for both requests, so the unique second summary is what proves that the
    // second Result was actually rendered; it was asserted absent in the first snapshot.
    tui.redraw_clean();
    assert!(
        tui.wait_for_text(COMPLETION, 1, Duration::from_secs(15)),
        "the second request did not display an independent completion Result"
    );
    assert!(
        tui.wait_for_text(SUMMARY_TWO, 1, Duration::from_secs(15)),
        "the second request did not display its unique summary"
    );
    let second_snapshot = tui.normalized();
    assert!(
        second_snapshot.contains(&normalize(SUMMARY_TWO)),
        "the captured second snapshot must contain the second unique summary"
    );
    // The first summary is intentionally not required to remain in the viewport: the
    // transcript follows the bottom and the first snapshot already proved it.
    assert!(
        !tui.has_any(&[
            "no usable proposal id",
            "malformed",
            "unresolved outcome",
            "Action proposal prepared",
            "DISCLOSURE REVIEW",
            "awaiting your decision",
        ]),
        "the second request entered a failure or proposal path"
    );

    // Normal exit via the verified key, then scoped cleanup of only this test's children.
    assert!(
        tui.exit(Duration::from_secs(5)),
        "the TUI did not exit with its normal key"
    );
    assert!(daemon_pid > 0, "the daemon child had a real PID");
}
