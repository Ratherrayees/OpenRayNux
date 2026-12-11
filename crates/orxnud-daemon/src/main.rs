// Modified by OpenRayNux contributors.
//! The daemon executable: the one canonical long-lived process.
//!
//! # Lifecycle
//!
//! ```text
//! parse arguments -> start the runtime (durable state, then endpoint) -> serve
//!   -> SIGINT / SIGTERM -> stop accepting, remove the endpoint, exit 0
//! ```
//!
//! Deliberately minimal. There is no CLI product surface here: `orxnuctl` is the
//! command-line client and depends only on `orxnud-protocol`, so the two never
//! compete. This binary's whole job is to *be* the process an interface connects
//! to.
//!
//! # Exit codes
//!
//! | code | meaning |
//! |------|---------|
//! | 0 | clean shutdown, or `--version` / `--doctor` |
//! | 1 | could not start, or failed while serving |
//! | 2 | bad arguments |
//!
//! A failure to start is a refusal to serve, not a degraded start: if durable
//! security state cannot be established, nothing binds and this exits 1.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use orxnud_daemon::runtime::Runtime;
use orxnud_daemon::{Paths, prepare_state_paths};
use orxnud_platform_secrets::KeyringSecrets;

const USAGE: &str = "\
orxnud -- the OpenRayNux daemon

USAGE:
    orxnud [--state-root <DIR>] [--provider-base-url <URL> --provider-model <NAME>]

OPTIONS:
    --state-root <DIR>          Where state lives. Defaults to
                                $XDG_STATE_HOME/orxnud, or ~/.local/state/orxnud.
    --provider-base-url <URL>   An OpenAI-compatible base URL, e.g.
                                https://api.openai.com/v1. Both provider options must
                                be given together; with neither, `task/ai-propose`
                                answers `provider-not-configured`. https is the only
                                scheme that may carry a credential: a plaintext endpoint
                                is refused rather than used.
    --provider-model <NAME>     The model to ask for, e.g. gpt-4o-mini.
    --provider-scripted         Use the built-in non-model script instead of a real
                                provider. For deterministic testing on a host with no
                                credentials; it answers one fixed proposal and records
                                scripted/none in the audit record. Cannot be combined with
                                the two options above.
    --permit-argv-payload-       DEBUG BUILDS ONLY. Permits a capability that puts user
    exposure-for-tests           content in argv, which the shipped posture refuses.
                                Exists so the end-to-end suites can measure the
                                governed path. It is NOT an owner approval and does not
                                satisfy the plan's bounded-approval requirement; do not
                                use it outside testing.
    --version                   Print the version and exit.
    --doctor                    Print a diagnosis of the configured paths and exit.
    --help                      Print this and exit.

PROVIDER CREDENTIAL:
    Read from the platform credential store, never from the command line or the
    environment: key `provider-api-key`, account `local`. An argument or an
    environment variable is visible to every process of the same user and ends up in
    `ps` output and crash dumps, so neither is accepted for a secret here. Store one with

        orxnuctl provider credential set < key.txt

    Until a key is stored, a configured provider answers `provider-credential-absent`.

PROVIDER SELECTION:
    Manual, and authoritative. The provider and model given here are exactly what the
    runtime uses. If they fail, the failure is reported: there is no automatic retry,
    no second provider, and no fallback to the scripted one. A provider outage is an
    outage, and a task's text may be private, so it is not permission to send the same
    context somewhere else.

The daemon serves a local endpoint only. Its single outbound connection is the
provider request above, and nothing else.
";

/// Argument parsing, hand-written.
///
/// The verb set is closed and tiny, and refusing an unexpected argument is a rule
/// worth writing by hand -- the same reasoning `orxnuctl` records for not taking
/// `clap`.
fn parse_args() -> Result<Action, String> {
    let mut root: Option<String> = None;
    // Non-secret provider settings. The credential is *not* here and cannot be: it is
    // read from the platform secret store by reference, because an argument is visible
    // in `ps` output and in the shell history.
    let mut base_url: Option<String> = None;
    let mut model: Option<String> = None;
    // Only ever set in a debug build. In a release build the match arm that writes it
    // is compiled out, so this stays `false` and the flag is an unrecognised argument --
    // `cargo check --release` warns about the unused `mut`, which is the proof.
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let mut permit_argv_payload_for_tests = false;
    // Only ever set in a debug build, for the same reason as the flag above.
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let mut provider_credential_file: Option<std::path::PathBuf> = None;
    let mut scripted = false;
    let mut doctor = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => return Ok(Action::Version),
            "--help" | "-h" => return Ok(Action::Help),
            // Deferred to the end of parsing, not returned here.
            //
            // `--doctor` used to `return Ok(Action::Doctor)` inside this loop, which
            // meant (a) `--state-root` had to appear *before* `--doctor` to be seen at
            // all, and (b) even when it was seen, the `Action::Doctor` variant carried
            // no root, so the value was dropped and `doctor` reported the default
            // root's paths. The flag was accepted, validated, and ignored — worse than
            // rejecting it, because the output looked like a real diagnosis of the
            // root the operator asked about.
            "--doctor" => doctor = true,
            "--state-root" => {
                root = Some(
                    args.next()
                        .ok_or_else(|| "--state-root needs a directory".to_owned())?,
                );
            }
            other if other.starts_with("--state-root=") => {
                root = Some(other["--state-root=".len()..].to_owned());
            }
            "--provider-base-url" => {
                base_url = Some(
                    args.next()
                        .ok_or_else(|| "--provider-base-url needs a URL".to_owned())?,
                );
            }
            other if other.starts_with("--provider-base-url=") => {
                base_url = Some(other["--provider-base-url=".len()..].to_owned());
            }
            "--provider-scripted" => {
                scripted = true;
            }
            "--provider-model" => {
                model = Some(
                    args.next()
                        .ok_or_else(|| "--provider-model needs a model name".to_owned())?,
                );
            }
            other if other.starts_with("--provider-model=") => {
                model = Some(other["--provider-model=".len()..].to_owned());
            }
            // A test affordance, and deliberately not reachable in a shipped binary.
            //
            // `cfg(debug_assertions)` means the flag is an *unrecognised argument* in a
            // release build, so a daemon a user installs has no route at all to permit an
            // argv payload -- not a configuration key, not an environment variable, not
            // a flag. That is the property this slice is buying.
            //
            // The suites that spawn this binary (cli_e2e, uncertain_outcome,
            // v25_measure) measure the governed path -- approval, single use, expiry,
            // settlement, audit across restart -- and need a capability that actually
            // executes. They get it here rather than from an ambient value.
            //
            // **This does not satisfy R-1's option 2**, which requires an owner decision
            // with a stated bounded period, a named host model and a review date. It is
            // a test seam, and it is recorded as an open owner decision.
            #[cfg(debug_assertions)]
            "--permit-argv-payload-exposure-for-tests" => {
                permit_argv_payload_for_tests = true;
            }
            // A test affordance, and deliberately not reachable in a shipped binary.
            //
            // The provider credential comes from the platform credential store, which
            // on a developer's machine holds the developer's own secret. A suite that
            // spawns this binary needs a *synthetic* credential instead, so this names
            // a file to read one from.
            //
            // It does not disable the credential check. The daemon still resolves a
            // credential through the ordinary contract, still refuses when there is
            // none, and still sends it in the `Authorization` header. And it never
            // falls back to the platform store: a file that cannot be read is a
            // refusal to start, so a misconfigured test fails loudly instead of
            // quietly using whatever secret the machine happens to hold.
            //
            // `cfg(debug_assertions)` means a shipped release binary rejects this as
            // an unrecognised argument, exactly as it does the argv-payload flag.
            #[cfg(debug_assertions)]
            "--provider-credential-file" => {
                provider_credential_file =
                    Some(std::path::PathBuf::from(args.next().ok_or_else(|| {
                        "--provider-credential-file needs a path".to_owned()
                    })?));
            }
            #[cfg(debug_assertions)]
            other if other.starts_with("--provider-credential-file=") => {
                provider_credential_file = Some(std::path::PathBuf::from(
                    &other["--provider-credential-file=".len()..],
                ));
            }
            other => return Err(format!("unrecognised argument: {other}")),
        }
    }
    // Resolved once, for every verb that has a state root.
    let root = root.map_or_else(
        orxnud_platform_ipc::default_state_root,
        std::path::PathBuf::from,
    );
    if doctor {
        return Ok(Action::Doctor { root });
    }
    Ok(Action::Serve {
        root,
        provider: ProviderChoice::new(base_url, model, scripted),
        permit_argv_payload_for_tests,
        provider_credential_file,
    })
}

/// What the process was asked to do.
enum Action {
    /// Print the version and exit.
    Version,
    /// Print usage and exit.
    Help,
    /// Print the state layout and exit.
    Doctor {
        /// The root to report on. Carried rather than re-derived, because re-deriving
        /// it from the environment is how `--state-root` came to be ignored.
        root: std::path::PathBuf,
    },
    /// Serve, optionally with a proposal provider configured.
    Serve {
        /// Durable state root.
        root: std::path::PathBuf,
        /// Which provider, if any.
        provider: ProviderChoice,
        /// Grant the argv-payload exception. See [`Action::Serve`]: only settable by a
        /// debug build, and only by a flag whose name says what it is.
        permit_argv_payload_for_tests: bool,
        /// Read the provider credential from this file instead of the platform store.
        /// Only settable by a debug build; `None` means the platform store.
        provider_credential_file: Option<std::path::PathBuf>,
    },
}

/// Which proposal provider a daemon was asked to use.
///
/// Three states and no default, because every default here is a way to be wrong
/// unnoticeably: a missing model name would be substituted, or a missing provider would be
/// filled with a script that answers a fixed string.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProviderChoice {
    /// Nothing configured. `task/ai-propose` answers `provider-not-configured`.
    None,
    /// A fixed, non-model provider, for deterministic testing without credentials.
    Scripted,
    /// An OpenAI-compatible endpoint.
    Remote {
        /// The base URL.
        base_url: String,
        /// The model to ask for.
        model: String,
    },
    /// `--provider-scripted` together with a real endpoint: contradictory.
    Conflicted,
    /// One of the two remote settings without the other.
    Incomplete,
}

impl ProviderChoice {
    fn new(base_url: Option<String>, model: Option<String>, scripted: bool) -> Self {
        match (base_url, model, scripted) {
            (None, None, false) => Self::None,
            (None, None, true) => Self::Scripted,
            (Some(base_url), Some(model), false) => Self::Remote { base_url, model },
            (_, _, true) => Self::Conflicted,
            _ => Self::Incomplete,
        }
    }
}

fn main() -> ExitCode {
    let action = match parse_args() {
        Ok(a) => a,
        Err(why) => {
            eprintln!("orxnud: {why}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let root = match &action {
        Action::Serve { root, .. } => root.clone(),
        Action::Doctor { root } => root.clone(),
        Action::Version | Action::Help => orxnud_platform_ipc::default_state_root(),
    };
    // Handles the verbs that return here; the Serve arm falls through, and its
    // provider and argv flag are read from `action` below.
    match &action {
        Action::Version => {
            println!("orxnud {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Action::Help => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Action::Doctor { .. } => {
            // Honour `--state-root`.
            //
            // This used to call `default_state_root()` unconditionally, so
            // `orxnud --doctor --state-root /somewhere/else` printed a confident
            // diagnosis of the *default* root and said nothing about the one asked
            // for. An operator auditing a specific state root — after an incident, or
            // when several instances exist on one host — was therefore reading a
            // report about a different installation's paths. Silently ignoring an
            // argument is worse than refusing it, and this now simply answers the
            // question that was asked.
            doctor(&Paths::under(&root));
            return ExitCode::SUCCESS;
        }
        Action::Serve { .. } => {}
    };
    let (provider, permit_argv_payload_for_tests, provider_credential_file) = match &action {
        Action::Serve {
            provider,
            permit_argv_payload_for_tests,
            provider_credential_file,
            ..
        } => (
            provider.clone(),
            *permit_argv_payload_for_tests,
            provider_credential_file.clone(),
        ),
        _ => (ProviderChoice::None, false, None),
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("orxnud: could not start a runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        serve(
            Paths::under(&root),
            provider,
            permit_argv_payload_for_tests,
            provider_credential_file,
        )
        .await
    })
}

/// Serves, with a proposal provider when one was chosen.
///
/// A provider is built only from a complete, unambiguous choice. Half a configuration is a
/// refusal at startup rather than a guess here, because a default model name silently
/// substituted for a missing one is a daemon that reports proposals from a model nobody
/// chose.
/// The secret store this daemon reads its provider credential from.
///
/// One type, two sources: the platform store in every build, and -- in a debug
/// build only -- a file, so a suite can run this binary with a synthetic
/// credential and never read the developer's own.
#[derive(Clone)]
enum DaemonSecrets {
    /// The platform credential store.
    Platform(KeyringSecrets),
    /// A file, for a test that must not touch the platform store.
    #[cfg(debug_assertions)]
    File(orxnud_daemon::test_support::FileSecrets),
}

impl DaemonSecrets {
    /// The stale probe entry to warn about, if this store has one.
    fn stale_probe_entry(&self) -> Option<&str> {
        match self {
            Self::Platform(store) => store.stale_probe_entry(),
            #[cfg(debug_assertions)]
            Self::File(_) => None,
        }
    }
}

/// A failure from either secret store.
#[derive(Debug)]
enum DaemonSecretError {
    /// The platform store failed.
    Platform(orxnud_platform_secrets::SecretError),
    /// The file-backed test store failed.
    #[cfg(debug_assertions)]
    File(String),
}

impl std::fmt::Display for DaemonSecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Platform(e) => write!(f, "{e}"),
            #[cfg(debug_assertions)]
            Self::File(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DaemonSecretError {}

impl orxnud_domain::platform::SecretsContract for DaemonSecrets {
    type Error = DaemonSecretError;

    fn get(
        &self,
        reference: &orxnud_domain::platform::SecretRef,
    ) -> Result<orxnud_domain::platform::SecretLookup, Self::Error> {
        match self {
            Self::Platform(store) => store.get(reference).map_err(DaemonSecretError::Platform),
            #[cfg(debug_assertions)]
            Self::File(store) => store
                .get(reference)
                .map_err(|e| DaemonSecretError::File(e.to_string())),
        }
    }

    fn set(
        &self,
        reference: &orxnud_domain::platform::SecretRef,
        value: &str,
    ) -> Result<(), Self::Error> {
        match self {
            Self::Platform(store) => store
                .set(reference, value)
                .map_err(DaemonSecretError::Platform),
            #[cfg(debug_assertions)]
            Self::File(store) => store
                .set(reference, value)
                .map_err(|e| DaemonSecretError::File(e.to_string())),
        }
    }

    fn delete(&self, reference: &orxnud_domain::platform::SecretRef) -> Result<(), Self::Error> {
        match self {
            Self::Platform(store) => store.delete(reference).map_err(DaemonSecretError::Platform),
            #[cfg(debug_assertions)]
            Self::File(store) => store
                .delete(reference)
                .map_err(|e| DaemonSecretError::File(e.to_string())),
        }
    }

    fn is_available(&self) -> bool {
        match self {
            Self::Platform(store) => store.is_available(),
            #[cfg(debug_assertions)]
            Self::File(_) => true,
        }
    }
}

async fn serve(
    paths: Paths,
    choice: ProviderChoice,
    permit_argv_payload_for_tests: bool,
    provider_credential_file: Option<std::path::PathBuf>,
) -> ExitCode {
    // One store, chosen once, before anything else: the provider and the runtime
    // must resolve the credential through the *same* store, or the availability
    // one of them reports cannot describe the one the other uses.
    //
    // A credential file that cannot be read is a refusal to start. Falling back to
    // the platform store here would mean a test that meant to be hermetic quietly
    // used the machine's real secret -- and the failure would be invisible until
    // something leaked.
    let secrets: DaemonSecrets = match provider_credential_file {
        #[cfg(debug_assertions)]
        Some(path) => match orxnud_daemon::test_support::FileSecrets::from_file(&path) {
            Ok(store) => DaemonSecrets::File(store),
            Err(why) => {
                eprintln!(
                    "orxnud: refusing to start: the provider credential could not be \
                          used: {why}"
                );
                return ExitCode::FAILURE;
            }
        },
        _ => DaemonSecrets::Platform(KeyringSecrets::new()),
    };
    let provider: Option<std::sync::Arc<dyn orxnud_daemon::proposer::ProposalProvider>> =
        match choice {
            ProviderChoice::None => {
                eprintln!(
                    "orxnud: no proposal provider configured; task/ai-propose will answer \
                     provider-not-configured"
                );
                None
            }
            ProviderChoice::Scripted => {
                eprintln!(
                    "orxnud: proposal provider is the built-in SCRIPT (not a model); it will \
                     answer one fixed proposal and record scripted/none in the audit record"
                );
                Some(orxnud_daemon::runtime::scripted_proposer())
            }
            ProviderChoice::Conflicted => {
                eprintln!(
                    "orxnud: --provider-scripted cannot be combined with \
                     --provider-base-url or --provider-model"
                );
                return ExitCode::FAILURE;
            }
            ProviderChoice::Incomplete => {
                eprintln!(
                    "orxnud: --provider-base-url and --provider-model must be given together"
                );
                return ExitCode::FAILURE;
            }
            ProviderChoice::Remote { base_url, model } => {
                match orxnud_daemon::http_provider::provider_from_settings(
                    Some(&base_url),
                    Some(&model),
                    secrets.clone(),
                ) {
                    Ok(p) => {
                        // The configured destination is shown through the safe
                        // projection, never raw: a base URL may carry user
                        // information, a query string, a fragment or a credential,
                        // and a startup banner is read by whoever is watching the
                        // machine, not only by the operator who typed the URL.
                        eprintln!(
                            "orxnud: proposal provider configured: {}",
                            orxnud_daemon::observation::redacted_destination(
                                &p.config().base_url,
                                &p.config().model,
                            )
                        );
                        Some(std::sync::Arc::new(p))
                    }
                    Err(e) => {
                        eprintln!("orxnud: proposal provider not usable: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
        };

    // The ordering that matters is inside `Runtime::start`: durable security state is
    // attached before the endpoint exists. If it fails here, nothing was bound.
    // The two arms are different `async fn`s, so they are awaited separately rather
    // than unified into one future: `bool::then` would give two distinct opaque types.
    //
    // The state root and workspace are validated **before** either arm runs, and the
    // validated paths are the only thing either can accept. Doing it here rather than
    // inside the constructors is what makes the ordering real: composition — including
    // building the adapter registry from the workspace path — happens after validation,
    // not before it.
    let prepared = match prepare_state_paths(paths.clone()) {
        Ok(prepared) => prepared,
        Err(e) => {
            eprintln!("orxnud: refusing to start: {e}");
            return ExitCode::FAILURE;
        }
    };
    let started = if permit_argv_payload_for_tests {
        Runtime::start_permitting_argv_payload_exposure(prepared.clone(), secrets.clone()).await
    } else {
        Runtime::start_unconfigured(prepared, secrets.clone()).await
    };
    let mut runtime = match started {
        Ok(r) => r,
        Err(e) => {
            eprintln!("orxnud: refusing to start: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(provider) = provider {
        runtime = runtime.with_proposer(provider);
    }

    if let Some(why) = secrets.stale_probe_entry() {
        eprintln!("orxnud: warning: {why}");
    }

    // S-02 operator disclosure, on the startup banner as well as `daemon/status`.
    //
    // Printed once, before the first request can arrive, because a field on `daemon/status`
    // is only discoverable by someone who already knows to ask for it. The banner is the
    // surface an operator reads without having asked for anything, so it is where "this
    // build carries an open argv exposure" has to be unmissable.
    //
    // Absent when no registered bundle exposes a payload, for the same reason the status
    // field is: a line that always prints says nothing.
    if let Some(exposure) = runtime.argv_payload_disclosure() {
        eprintln!("{}", argv_payload_banner(&exposure));
    }

    // The state root's privacy status, printed before the endpoint is announced: an
    // operator reading a log that says "serving" should not have to guess whether
    // the durable state underneath is private.
    eprintln!("{}", privacy_banner(runtime.privacy_outcome()));

    let endpoint = runtime.endpoint().to_path_buf();
    eprintln!(
        "orxnud: serving {} on {} (durable audit: {})",
        runtime.backend(),
        endpoint.display(),
        runtime.is_durable().await
    );

    // What the previous process left unsettled, reported before the first request is
    // accepted rather than on demand.
    //
    // The dispatcher settles every authorisation it creates, so this is normally
    // empty and stays that way. A non-empty report is the one case the journal cannot
    // resolve by itself: an authorisation that no terminal record names. Serving
    // continues — refusing to start would turn a reportable unknown into an outage no
    // restart could clear — but an operator reading the startup banner now learns
    // about it, instead of the information existing only in a function called from
    // tests.
    let settlement = runtime.restored_settlement().await;
    if settlement.is_settled() {
        eprintln!("orxnud: audit journal restored, fully settled");
    } else {
        eprintln!(
            "orxnud: WARNING: audit journal restored with {} unsettled authorisation(s): \
             {:?}",
            settlement.unresolved_authorisations.len(),
            settlement.unresolved_authorisations
        );
        if !settlement.dangling_settlements.is_empty() {
            eprintln!(
                "orxnud: WARNING: {} terminal record(s) name an authorisation that does \
                 not exist (terminal_seq, claimed_seq): {:?}",
                settlement.dangling_settlements.len(),
                settlement.dangling_settlements
            );
        }
        eprintln!(
            "orxnud: each listed seq is readable from the audit_log table; the action it \
             authorised has no recorded disposition"
        );
    }

    match runtime.serve(orxnud_platform_ipc::shutdown_signal()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("orxnud: transport failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Prints a diagnosis of the configured paths. Creates nothing.
///
/// # Why the list is annotated rather than bare
///
/// This used to print `paths.all()` — five paths — with no indication of which
/// existed. `audit.log` and `daemon.log` are never created: the journal is the
/// `audit_log` **table** inside `state.db`, and logs go to stderr. `daemon.lock` *is*
/// created before shared state is opened and persists after shutdown; ownership is the
/// kernel lock on that file, not its existence. An operator reading a bare list has no
/// way to tell "this file exists" from "this is a name this daemon has always had", and
/// the first thing anyone does with a diagnosis is go and look at the paths in it.
///
/// So each entry states whether it is present, and the two facts an operator cannot
/// otherwise infer — where the audit records actually live, and what actually enforces
/// one-instance-per-root — are stated outright.
fn doctor(paths: &Paths) {
    let present = |p: &std::path::Path| {
        if p.exists() { "present" } else { "absent" }
    };
    let endpoint = orxnud_platform_ipc::endpoint_for(&paths.root);
    let socket_present = endpoint.exists();
    // The two observations the report below is built from. Read, never written.
    let root_privacy = orxnud_platform_fs::observe_owner_only(&paths.root, 0o700);
    let database_privacy = orxnud_platform_fs::observe_owner_only(&paths.database, 0o600);

    println!("orxnud {}", env!("CARGO_PKG_VERSION"));
    println!(
        "state root: {} ({})",
        paths.root.display(),
        present(&paths.root)
    );
    println!("  {}", paths.database.display());
    println!("    present: {}", present(&paths.database));
    println!("  {}", endpoint.display());
    println!("    present: {}", present(&endpoint));
    println!("  {}", paths.root.join("workspace").display());
    println!("    present: {}", present(&paths.root.join("workspace")));
    println!(
        "durable audit: the audit_log table inside {}",
        paths.database.display()
    );
    println!("  (there is no separate audit.log file; the journal is SQLite, hash-chained)");
    // The canonical lock name is owned by `instance_ownership`; doctor reports it
    // read-only. Existence is not ownership: a stale lock file is normal after shutdown,
    // and this diagnostic deliberately does not take the lock to find out who owns it.
    let lock = paths.root.join("daemon.lock");
    println!(
        "single instance: exclusive kernel lock on {}",
        lock.display()
    );
    println!(
        "  (lock file present: {}; its existence alone does not prove ownership)",
        present(&lock)
    );
    println!(
        "  (the file persists after shutdown; only a live kernel lock excludes a second daemon)"
    );
    println!("  (this read-only diagnosis does not acquire or release the lock)");
    println!("logs: stderr");
    println!("  (no daemon.log is created)");
    println!("ipc backend: {}", orxnud_platform_ipc::backend_name());
    if !socket_present {
        println!(
            "ipc endpoint: {} (not currently bound — no daemon is serving this root)",
            endpoint.display()
        );
    }
    // The backend *name* is a compile-time fact and says nothing about whether this host
    // can actually isolate anything: it reads `bwrap` on a machine where `bwrap` cannot
    // create a user namespace and every Tier-1 capability is refused. So the guarantees
    // are printed too, and the verdict says whether a Tier-1 capability can run here.
    print!("{}", orxnud_platform_sandbox::host_capability().report());
    // The privacy of the installation, **as observed**.
    //
    // This used to report the *platform's capability* -- "this build has Unix mode
    // bits, therefore the state root is owner-only" -- and that was false about the
    // installation in front of the operator. A state root left at 0755 by a build
    // that did not restrict it is world-readable, and `doctor` said it was not.
    //
    // So the modes are read and reported. `doctor` creates nothing and changes
    // nothing: it is a diagnosis, and a diagnosis that repairs what it diagnoses
    // cannot be re-read to check the repair.
    println!(
        "state root privacy: {}",
        owner_only_summary("the state root", &root_privacy)
    );
    println!(
        "database privacy: {}",
        owner_only_summary("the database", &database_privacy)
    );
    println!("durable security state: the audit_log and spent_approvals tables inside");
    println!("  {}", paths.database.display());
    println!("  both are attached and verified before the endpoint is bound");
    println!("(no paths were created; --doctor only reports)");
}

/// The startup banner for the state root's privacy status.
///
/// Extracted for the same reason as the argv banner: the wording an operator
/// reads is a testable value, and this one carries a claim that must not be
/// overstated.
///
/// The wording differs by outcome, and the difference is the whole point.
/// `Restricted` says the state root is owner-only. `NotApplicable` says the
/// platform has no owner-only mechanism, that the state root inherits the ACL
/// of the per-user state root above it, and that this is **not** owner-only and
/// is unproven here (V-29). It does not say the daemon is unsafe, because the
/// daemon does not run on such a platform at all — the local IPC transport
/// refuses there — and it does not claim a protection that was not applied.
fn privacy_banner(outcome: orxnud_domain::platform::PrivacyOutcome) -> String {
    match outcome {
        orxnud_domain::platform::PrivacyOutcome::Restricted => {
            "orxnud: state root privacy RESTRICTED -- the state root was made owner-only \
             (0700) before anything was created inside it, and the database was opened \
             only after it too was made owner-only (0600). A snapshot beside them -- \
             taken or adopted -- and a restore staging image are made owner-only too."
                .to_owned()
        }
        orxnud_domain::platform::PrivacyOutcome::NotApplicable => {
            "orxnud: state root privacy NOT APPLICABLE -- this platform has no \
             owner-only file mechanism, so no mode was set. The state root inherits \
             the ACL of the per-user state root above it, which is a different \
             mechanism with a different threat model: it is NOT owner-only, and it \
             is unproven here (V-29). Nothing in this daemon claims otherwise."
                .to_owned()
        }
    }
}

/// The operator-facing text for one observed owner-only status.
///
/// # Why this says what was observed
///
/// The wording is the whole point. A report that says "owner-only" must have
/// **looked**; a report that says "this platform supports owner-only access" is
/// saying something else, and an operator reading it as the first would be
/// misled about the state of their own data.
///
/// So the five states are distinguished, and the compliant one carries the mode
/// that was seen:
///
/// * **owner-only** -- the path is at the mode it must be;
/// * **NOT owner-only** -- the path exists and other accounts may reach it, and
///   the mode that was observed is named;
/// * **absent** -- there is nothing to be private;
/// * **unverified** -- the path could not be inspected, so nothing is claimed;
/// * **not applicable** -- the platform has no owner-only mechanism, so the
///   status could not be established at all.
fn owner_only_summary(what: &str, status: &orxnud_platform_fs::OwnerOnlyStatus) -> String {
    use orxnud_platform_fs::OwnerOnlyStatus as S;
    match status {
        S::OwnerOnly => format!("owner-only ({what} is private to its owner)"),
        S::Permissive { mode } => {
            format!("NOT owner-only ({what} is at mode {mode:04o}; another account may reach it)")
        }
        S::Absent => format!("absent ({what} does not exist)"),
        S::Unreadable { reason } => {
            format!("unverified (could not inspect {what}: {reason})")
        }
        S::NotApplicable => format!(
            "not applicable -- this platform has no owner-only file mechanism, so the \
             protection of {what} could not be established; the directory inherits the \
             ACL of the per-user state root above it, which is NOT owner-only, and is \
             unproven (V-29)"
        ),
    }
}

/// The startup banner for the argv-payload disclosure.
///
/// Extracted from the call site so the **text an operator reads** is a testable
/// value rather than a string inside a `println!` that no test can reach. The wording
/// is the operator's only route to the remediation, and it was wrong: it said the
/// transport stayed unfixed until S-17, which had already landed. The refusal itself
/// is unchanged; only the explanation of it moved.
fn argv_payload_banner(exposure: &orxnud_daemon::runtime::ArgvPayloadDisclosure) -> String {
    format!(
        "orxnud: argv payload exposure OPEN -- {}\
         Exposed: {}. Refused: {}. Permitted: {}. \
         The framed-stdin transport is implemented, so a payload no longer travels in \
         argv. What is reported above is the capability's conservative \
         ArgvPayload::Content declaration, which is held on deliberately: it is an \
         upper bound on the exposure, not a claim that the landed stdin transport \
         puts the framed payload in argv. \
         This is interim containment for the default posture, not a mitigation: for \
         any execution that is permitted to run, the payload would sit in the host \
         process table for the life of the execution, and whether another uid can \
         read it depends on this host's /proc. \
         Any capability listed as refused above stays refused by default under \
         ADR-0054 Decision 7 until its R-1 evidence requirements are satisfied; an \
         approval does not override that restriction.",
        exposure.exposure,
        orxnud_daemon::runtime::join_sized(&exposure.exposed),
        orxnud_daemon::runtime::join(&exposure.refused),
        if exposure.permitted.is_empty() {
            "(none)".to_owned()
        } else {
            orxnud_daemon::runtime::join(&exposure.permitted)
        },
    )
}

#[cfg(test)]
mod argv_payload_banner_tests {
    use super::argv_payload_banner;
    use orxnud_daemon::runtime::ArgvPayloadDisclosure;

    fn disclosure() -> ArgvPayloadDisclosure {
        ArgvPayloadDisclosure {
            exposure: "argv reaches the host process table.",
            exposed: vec![],
            permitted: vec![],
            refused: vec!["filesystem/write-text".to_owned()],
            control: "none a user can reach.",
            status: "OPEN",
        }
    }

    /// The banner must not send an operator after a transport change that already
    /// landed. It is the surface an operator reads without having asked for anything,
    /// so a wrong remediation here is worse than no disclosure.
    #[test]
    fn the_banner_names_the_r1_evidence_rather_than_an_unlanded_transport_change() {
        let banner = argv_payload_banner(&disclosure());
        assert!(
            !banner.contains("until S-17"),
            "the banner still sends the operator after S-17, which has landed: {banner}"
        );
        assert!(
            !banner.contains("stays unfixed"),
            "the banner still describes the transport as unfixed: {banner}"
        );
        assert!(
            banner.contains("Decision 7") && banner.contains("R-1"),
            "the banner must name ADR-0054 Decision 7 and its R-1 evidence conditions: \
             {banner}"
        );
        assert!(
            banner.contains("not a mitigation"),
            "the banner must still say the refusal is containment, not a mitigation: \
             {banner}"
        );
    }

    /// The banner must distinguish what the **transport** does from what the
    /// **classification** conservatively asserts.
    ///
    /// The banner said the framed-stdin transport had landed and, two sentences later,
    /// that "the payload sits in argv for the life of the execution". Both cannot be
    /// true of the same execution. The resolution is that the second is a consequence
    /// of the deliberately-held `ArgvPayload::Content` declaration -- an upper bound
    /// on the exposure, kept conservative so the refusal cannot be lost -- and not a
    /// claim about the landed implementation. The wording now says so, and says it
    /// conditionally, so an operator does not read it as a live exposure finding.
    #[test]
    fn the_banner_distinguishes_the_landed_transport_from_the_conservative_classification() {
        let banner = argv_payload_banner(&disclosure());

        // The transport: implemented.
        assert!(
            banner.contains("framed-stdin transport is implemented"),
            "the banner must say the transport is implemented: {banner}"
        );
        assert!(
            banner.contains("no longer travels in argv"),
            "the banner must say the payload no longer travels in argv: {banner}"
        );

        // The classification: conservative, an upper bound, and explicitly not a claim
        // about the landed transport.
        assert!(
            banner.contains("ArgvPayload::Content"),
            "the banner must name the declaration the report comes from: {banner}"
        );
        assert!(
            banner.contains("upper bound"),
            "the banner must say the classification is an upper bound: {banner}"
        );
        assert!(
            banner.contains("not a claim that the landed stdin transport"),
            "the banner must distinguish the classification from the transport: {banner}"
        );

        // And it must not assert the old literal claim about a permitted execution.
        assert!(
            !banner.contains("the payload sits in argv"),
            "the banner must not assert that a permitted execution's payload literally \
             sits in argv merely because the conservative classification is enabled: \
             {banner}"
        );
        assert!(
            banner.contains("would sit in the host process table"),
            "the banner must keep the caution, stated as a consequence of the \
             conservative classification: {banner}"
        );
    }

    /// The banner must not read as though R-1 were satisfied, or the credential
    /// sentinel had been produced, or the capability were enabled.
    #[test]
    fn the_banner_does_not_claim_r1_is_satisfied_or_the_capability_is_enabled() {
        let banner = argv_payload_banner(&disclosure());
        assert!(
            !banner.contains("credential sentinel has been"),
            "the banner must not claim the credential-sentinel condition is met: {banner}"
        );
        assert!(
            !banner.contains("R-1 is satisfied") && !banner.contains("R-1 has been met"),
            "the banner must not claim R-1 is satisfied: {banner}"
        );
        assert!(
            banner.contains("stays refused by default"),
            "the banner must say the capability stays refused by default: {banner}"
        );
        assert!(
            banner.contains("an approval does not"),
            "the banner must say an approval does not override the restriction: {banner}"
        );
    }

    /// The banner keeps the facts that make it a disclosure rather than a disclaimer.
    #[test]
    fn the_banner_still_reports_what_is_exposed_and_refused() {
        let banner = argv_payload_banner(&disclosure());
        assert!(banner.contains("filesystem/write-text"), "{banner}");
        assert!(
            banner.contains("Refused: filesystem/write-text"),
            "{banner}"
        );
        assert!(banner.contains("Permitted: (none)"), "{banner}");
    }
}
