# OpenRayNux

**v0.5.0 — Linux MVP / Early Access**

OpenRayNux is a locally operated AI task execution layer for Linux. You
describe an intent; OpenRayNux turns it into a concrete, validated proposal;
nothing executes until you approve that exact operation; approved operations
run sandboxed, are independently verified, and are recorded in a durable
audit journal.

> **The model proposes. The user decides.**

OpenRayNux is built for people who want AI assistance with real computer
operations — starting with governed filesystem reads and writes in a
workspace you control — without handing an AI model unrestricted authority
over their machine. It is a single-developer Rust project: a daemon
(`orxnud`), a CLI (`orxnuctl`), a terminal interface (`orxnu-tui`), and
sandboxed filesystem helpers, talking to an external AI provider over HTTPS.

## How it works

```
Intent → Plan → Permission → Action → Result → Audit
```

1. **Intent** — you (or the terminal interface) create a task describing what
   you want.
2. **Plan** — a proposal is produced: either by you directly (CLI), or by an
   AI model (`task ai-propose`), which chooses from the daemon's registered
   capabilities. Model output is untrusted text until validated.
3. **Permission** — OpenRayNux validates the proposal (capability registered?
   parameters well-formed? target inside the workspace?) and binds your
   approval to the *exact* parameters via a digest. Changing anything after
   approval invalidates it.
4. **Action** — approved operations execute in a `bubblewrap` sandbox
   confined to the workspace, with no network access for the sandboxed
   helper.
5. **Result** — the daemon independently verifies the outcome (for writes it
   re-reads the file; the helper's exit code is never trusted as proof).
   Uncertain outcomes are reported as undetermined, never as success.
6. **Audit** — every governed step is recorded in a durable, hash-chained
   journal inside the state database. Inspect it read-only any time with
   `orxnuctl audit list` (see [Inspecting execution history](#6-inspecting-execution-history-audit)).

AI proposal generation never authorizes execution by itself, and approvals
are single-use and time-boxed.

## Verified features

These work today, end to end, in the installed product:

- **Governed filesystem reads with disclosure review** — for AI-proposed
  reads, the exact file, recipient provider, and byte ceilings are shown
  before approval; nothing is disclosed to the provider before you approve.
- **Governed filesystem writes** — digest-bound approval of the exact path
  and contents, sandboxed execution, independent byte verification.
  Writes use a non-atomic truncate-then-write implementation: an
  interruption may leave a partially written file (reported as
  undetermined, never as verified). Atomic replacement is **not** claimed.
- **Single-shot AI-assisted proposals** — describe an intent once; a model
  returns one validated proposal (or a completion summary). This is
  deliberately one-shot: there is no multi-turn conversation or
  clarification dialogue yet.
- **Durable task lifecycle (CLI)** — create, list, claim, propose,
  ai-propose, approve, execute, continue, complete, cancel. Tasks persist
  across daemon restarts, including the honest `needs-verification` state
  for uncertain outcomes.
- **Provider credential management** — the API key is read from stdin and
  stored in your operating-system keyring; it is retrieved per request and
  sent only in the `Authorization` header over TLS. Never via argv or
  environment variables.
- **Read-only audit inspection (CLI)** — `orxnuctl audit list` shows recorded
  authorization/execution history (optionally for one task) as a safe,
  bounded summary, plus the existing hash-chain verifier's result. It
  changes nothing and creates no records.

The terminal interface (`orxnu-tui`) covers the single-step conversational
flow (submit → review reads → approve → execute → cancel/inspect). The full
task lifecycle — including multi-step `continue`, explicit manual proposals,
and completion — is currently CLI-driven. AI-proposed *writes* pause in a
write-review card showing destination and exact contents before any approval
is submitted; a write too large to fit the terminal is blocked in the TUI
(enlarge it, decline, or review the exact parameters in CLI proposal output).

## System requirements

- **Linux, x86_64** (`x86_64-unknown-linux-gnu` release archive). Tested on
  Fedora (kernel 6.x) and on hosted Ubuntu 26.04 for the sandbox lane.
  Other distributions are expected to work where the prerequisites below
  hold, but are not individually verified.
- **`bwrap` (bubblewrap)** on `PATH` — the sandbox backend. E.g. Fedora:
  `sudo dnf install bubblewrap`; Debian/Ubuntu: `sudo apt install bubblewrap`.
- **Unprivileged user namespaces must be allowed** for your user, or Tier-1
  (sandboxed) capabilities will be refused — fail-closed, by design. Note:
  Ubuntu 24.04's default `kernel.apparmor_restrict_unprivileged_userns`
  setting blocks this; such hosts will refuse sandboxed operations until
  the administrator changes that setting. `orxnud --doctor` reports whether
  this host can sandbox.
- **A Secret Service / OS keyring** (e.g. GNOME Keyring, KWallet, or a
  headless equivalent attached to your D-Bus session) to store the provider
  credential. Without one, credential commands report the store unavailable
  and there is deliberately no file/environment fallback.
- **Network access** to your chosen AI provider when using AI proposals
  (manual CLI proposals work offline).
- Rust **1.98.1** (pinned in `rust-toolchain.toml`) only if you build from
  source.

## Installation

There is **no published release download yet** — v0.5.0 Early Access is a
release candidate. Use one of these routes:

### Option A — build the release archive from source (recommended)

```bash
git clone https://github.com/Ratherrayees/OpenRayNux.git
cd OpenRayNux
./scripts/build-release-archive.sh
# produces target/dist/openraynux-0.5.0-x86_64-unknown-linux-gnu.tar.gz
```

The builder is deterministic (fixed timestamps/order) and prints the
archive's SHA-256. Verify a downloaded archive the same way:

```bash
tar -xzf openraynux-0.5.0-x86_64-unknown-linux-gnu.tar.gz
sha256sum -c openraynux/SHA256SUMS   # run from the directory containing openraynux/
cd openraynux
./install.sh            # installs to ~/.local/bin by default
# or: ./install.sh --prefix "$HOME/.local"
```

`install.sh` refuses to overwrite existing binaries (use `--force` only if
you intend to replace them) and records what it installed in
`$PREFIX/lib/openraynux/installed-manifest`. It does **not** modify your
`PATH` or shell profile: either add `$HOME/.local/bin` to `PATH`, or invoke
the binaries by full path (all examples below assume `orxnud`/`orxnuctl`
are on `PATH`; substitute the full prefix path otherwise).

The archive contains five executables — `orxnud`, `orxnuctl`, `orxnu-tui`,
and the sandbox helpers `orxnud-fsread` / `orxnud-fswrite` (the daemon
resolves helpers next to itself; copying it alone will make Tier-1
operations refuse, fail-closed).

### Option B — build from source directly

```bash
cargo build --release --workspace   # binaries land in target/release/
```

Note the helpers must sit next to `orxnud` for sandbox operations to be
available.

### Verify the installation

```bash
orxnud --version
orxnud --doctor --state-root ~/.local/state/orxnud
bwrap --version
```

`orxnud --doctor` prints the state-root paths and whether this host can
establish the Tier-1 sandbox guarantees. The demo below uses the default
state root (`$XDG_STATE_HOME/orxnud`, or `~/.local/state/orxnud`).

## Quick start

### 1. Check prerequisites

```bash
bwrap --version
orxnuctl provider credential status   # expect: present (after step 2), or absent/unavailable
```

### 2. Store your provider credential (safe input)

Create an API key with your provider, write it to a private temp file, and
feed it via stdin — never as a command argument, environment variable, or
chat message:

```bash
printf '%s' 'YOUR_API_KEY' > /tmp/opencode/key.txt   # or your editor; then:
chmod 600 /tmp/opencode/key.txt
orxnuctl provider credential set < /tmp/opencode/key.txt
orxnuctl provider credential status    # expect: present
rm /tmp/opencode/key.txt               # delete your copy
```

To remove it later: `orxnuctl provider credential delete`.

### 3. Start the daemon

Provider and model are chosen with startup flags (both must be given
together; HTTPS is required to carry a credential). There is no persistent
provider configuration file and no in-product switching yet — restart the
daemon to change provider/model. Rotating the stored credential needs no
restart.

```bash
orxnud --provider-base-url https://openrouter.ai/api/v1 \
       --provider-model meta/muse-ember-1.1:free
```

`meta/muse-ember-1.1:free` on OpenRouter was live-qualified during
development with three successful exercised flows (proposal, reviewed
read, verified write). That is **limited qualification**, not a guarantee
of availability or of compatibility with every OpenAI-compatible endpoint;
free tiers have rate limits. With neither flag, the daemon runs but
`task ai-propose` answers `provider-not-configured`. For offline testing
without any credential, `--provider-scripted` substitutes a fixed scripted
proposal (a test double, not an AI).

The daemon is a foreground process; stop it with Ctrl+C. It serves a Unix
socket at `<state-root>/orxnud.sock`; clients find the default root
automatically. If you start the daemon with a non-default `--state-root
DIR`, pass `--endpoint DIR/orxnud.sock` to the client commands.

### 4. Perform a governed write (CLI — recommended for reviewing writes)

```bash
orxnuctl task create --id demo-1 "write a greeting file"
TASK_CLAIM=$(orxnuctl task claim --id demo-1 --worker demo)
# copy claim_generation from the output, e.g. 2:
orxnuctl task propose --task demo-1 --worker demo --claim-generation 2 \
  --capability filesystem/write-text --target hello.txt \
  --params '{"path":"hello.txt","contents":"hello from OpenRayNux"}'
# proposal output shows the exact id/capability/params — inspect it, then:
orxnuctl capability approve --proposal <PROPOSAL_ID> --ttl-ms 60000
orxnuctl task execute --proposal <PROPOSAL_ID> --worker demo
# expect: verified: true
cat ~/.local/state/orxnud/workspace/hello.txt
orxnuctl task list
```

For an AI proposal instead of step “propose”, claim the task the same way
and run `orxnuctl task ai-propose --task demo-1 --worker demo
--claim-generation <N>`. For AI-proposed **reads**, approval is interactive:
the CLI/TUI shows a disclosure review (file, recipient, byte ceilings) and
asks before minting the approval — read it, then answer `y` only if you
accept the disclosure.

Cancel work with `orxnuctl task cancel --id demo-1`. Approvals expire
(`--ttl-ms`); expired or altered parameters are refused before anything runs.

### 5. Or use the terminal interface

```bash
orxnu-tui   # no arguments; connects to the default daemon endpoint
```

Type an intent in ordinary language and press Enter. `?` shows help,
`Alt+s` shows read-only provider settings, `Ctrl+D` toggles advanced mode
(ids and raw errors), `Alt+c` twice cancels, `Alt+i` inspects tasks, and
Esc exits (clearing composer/settings/help first). Remember the write-
preview limitation above: review write contents in the CLI proposal output.

### 6. Inspecting execution history (audit)

With the daemon running, inspect the durable journal read-only:

```bash
orxnuctl audit list                    # newest first (default limit 20)
orxnuctl audit list --limit 50         # 1..=100; invalid limits are an argument error
orxnuctl audit list --task demo-1      # one task's history, chronological
orxnuctl audit list --task demo-1 --limit 50
```

- For a task with more events than the limit, the most recent segment is
  shown and the CLI says older events were omitted — it is not the complete
  history. Likewise the unfiltered list says when older records exist beyond
  the limit. There is no pagination beyond `--limit` (max 100).
- An empty journal prints `No audit events found.`; an unknown task prints
  `No audit events found for this task.` A stopped daemon is a connection
  error instead — those states are never conflated.
- Each row shows only: sequence, UTC timestamp, task (when present),
  capability, actor *category* (e.g. `ai`, `human`), and recorded outcome
  (`authorised`, `completed`, `failed`, `denied`, `uncertain`, `cancelled`).
  `authorised` means authorization was recorded; `completed` means a
  completed outcome was recorded — it is not, by itself, a claim that file
  contents were independently verified.
- Deliberately **excluded**: target paths, secret references, approval
  digests, free-text detail, file/write contents, provider payloads, and raw
  event JSON. The exclusion is intentional.
- Every query runs the existing hash-chain verifier over the complete chain
  and reports e.g. `Audit chain integrity: VERIFIED (checked N records)`. A
  successful check establishes only that the recorded hash/link structure
  verified at query time. It does **not** establish that every host action
  was recorded, that the host is uncompromised, that history is complete, or
  that the journal is absolutely immutable. Verification is O(chain length)
  per query, so very long histories make `audit list` slower — an accepted
  Early Access behaviour, stated here rather than hidden.
- The viewer is CLI-only: no TUI audit browser, export, advanced search, or
  date-range filtering in v0.5.0. Querying creates no audit records and
  changes no state.

## Provider configuration

- **Selection:** `--provider-base-url` + `--provider-model` at daemon
  startup, both required together. No config file exists yet.
- **Credential:** OS keyring only (`provider credential set|status|delete`),
  resolved per request, sent as `Authorization: Bearer …` over TLS only.
- **Discovering the active provider:** TUI header/settings (`Alt+s`), or
  `orxnuctl doctor` for build/sandbox state. There is no model catalogue or
  connectivity-test command; the first `ai-propose` is the test.
- **Failures are classified**, not hidden: e.g. `provider-not-configured`,
  `provider-credential-absent`, `provider-credential-store-unavailable`,
  `provider-authentication-failed` (401/403), `provider-rate-limited` (429),
  `provider-timeout`, `provider-response-malformed`. There are no retries
  and no silent fallback to another provider or model.

## Security model in brief

- **Proposals are not authority.** Model output is validated (registered
  capability, parameter schema, workspace target) before it can become a
  durable proposal, and execution additionally requires your single-use,
  digest-bound approval.
- **Sandbox boundary:** Tier-1 helpers run under `bubblewrap` with the
  workspace as the only writable grant, no network, and helper-side checks
  (absolute normalized paths, final-component symlink refusal, regular-file
  and hard-link restrictions). A host that cannot establish these
  guarantees **refuses** — there is no unsandboxed fallback.
- **Payloads never travel in argv or environment.** File contents move as
  framed stdin; the child environment is cleared plus an explicit allowlist.
- **What leaves your machine:** when you approve a model-initiated read (or
  submit an AI proposal), the task text / approved read observation may be
  sent to the configured provider. Nothing is disclosed before approval.
- **Audit:** a durable hash-chained journal records who proposed/approved/
  executed and the recorded outcome — without file contents or credentials.
  Inspect it read-only with `orxnuctl audit list`; each query also runs the
  existing chain verifier and reports its result. Verification detects some
  tampering with the journal itself; it is not a guarantee against a
  compromised host, that every action was recorded, or that history is
  complete.
- **Writes are not atomic** (see above). Interruption can leave a partial
  file; the system will report it undetermined, not successful.

Full threat model and decisions: [`docs/04-security-threat-model.md`](docs/04-security-threat-model.md),
[`docs/07-extension-capability-model.md`](docs/07-extension-capability-model.md),
[`docs/09-decisions.md`](docs/09-decisions.md).

## Current limitations (Early Access — please read)

- **Single-shot Atlas.** One intent → one proposal per task step. No
  multi-turn conversation, clarification dialogue, or autonomous planning.
- **No unattended automation.** `orxnuctl schedule add --id <ID> --cron
  "<EXPR>" [--timezone <TZ>]` / `schedule list` register schedules that
  *generate pending tasks* when due; they do not execute approved actions
  by themselves, and there is no schedule delete/disable in v0.5.0.
- **Audit inspection is CLI-only and bounded:** `orxnuctl audit list` shows a
  safe summary projection (no paths, digests, secret references, detail text
  or contents), newest-first or per-task chronological, max 100 rows. No TUI
  audit viewer, export, search, or pagination beyond `--limit`.
- **TUI is partial:** no task browser/multi-step continue in shipped keys;
  writes too large to fit the terminal are blocked from approval in the TUI
  (use the CLI); provider settings are read-only.
- **Provider configuration is startup flags only** — no persistence,
  switching, or model discovery in-product.
- **Limited live qualification:** only `meta/muse-ember-1.1:free` (OpenRouter)
  was exercised live (three requests). `nvidia/nemotron-3.5-lightning:free`
  is **deferred beyond v0.5.0** (its endpoint rejects the adapter’s
  `response_format` field). Do not assume arbitrary OpenAI-compatible
  endpoints work.
- **Platform scope:** Linux x86_64 only for this release. Windows builds
  in CI are compile/portability checks; there is no Windows sandbox
  backend and Windows is not a supported release platform.
- **No native packages yet:** no RPM/.deb/AppImage/Flatpak/COPR — the
  source-built tarball above is the installation route.

## Uninstallation and your data

```bash
./uninstall.sh --prefix "$HOME/.local"   # removes exactly the 5 installed binaries + manifest
```

Uninstall **never touches your state**: the database, audit journal,
workspace files (`~/.local/state/orxnud/workspace/`), and your keyring
credential all remain. To fully remove OpenRayNux's data afterwards, stop
the daemon, run `orxnuctl provider credential delete`, and delete the
state directory yourself once you no longer need its tasks/workspace.
Downgrading to an older binary against a newer state database is not
supported — back up the state directory (daemon stopped) before experimenting.

## Troubleshooting

| Symptom | Likely cause / check |
|---|---|
| `cannot reach the OpenRayNux daemon` | Daemon not running, wrong `--state-root`/`--endpoint`, or socket stale. Start `orxnud`; check `orxnud --doctor`. |
| Tier-1 refused / “sandbox” errors | `bwrap` missing, or user namespaces blocked (e.g. Ubuntu 24.04 default). Run `bwrap --version` and `orxnud --doctor`; on restricted hosts sandboxed operations refuse by design. |
| `provider-credential-absent` | No key stored: `orxnuctl provider credential set < key.txt`. |
| `provider-credential-store-unavailable` | No Secret Service reachable from this session (headless SSH without a keyring may need `gnome-keyring-daemon` / a D-Bus session). |
| `provider-authentication-failed` | Wrong/expired key for that endpoint. |
| `provider-not-configured` | Daemon started without `--provider-base-url`/`--provider-model` (both required), or `orxnud --doctor` config check. |
| `provider-rate-limited` / `provider-timeout` | Provider-side limits/latency, especially on free tiers. Wait and retry manually; there is no auto-retry. |
| Approval expired / digest mismatch | Approval TTL passed or parameters changed after approval. Re-inspect the proposal and approve again. |
| `needs-verification` task state | Outcome could not be established (e.g. interruption). It is neither success nor failure and is never auto-retried — inspect before acting. |
| Missing helper refusals | `orxnud` was copied without its sibling `orxnud-fsread`/`orxnud-fswrite`. Reinstall the full archive. |

Build/host diagnostics: `orxnuctl doctor` (build + reachable-daemon
capability/sandbox report) and `orxnud --doctor` (state-root paths, lock,
sandbox guarantees for a given root).

## Documentation

- [`docs/README.md`](docs/README.md) — project map: architecture, security
  guarantees, evidence register pointers, and what is intentionally not wired.
- [`docs/06-deployment-platform-model.md`](docs/06-deployment-platform-model.md) —
  platform/sandbox host requirements in depth.
- [`docs/21-release-evidence.md`](docs/21-release-evidence.md) — dated
  qualification evidence (what was actually run, where, and its limits).

## License

Apache-2.0 — see [`LICENSE`](LICENSE). Third-party notices:
[`THIRD-PARTY-LICENSES`](THIRD-PARTY-LICENSES).

---

*OpenRayNux v0.5.0 is Early Access software from an independent developer.
The security boundaries above describe implemented behavior and its tested
limits — please report anything that appears to contradict them.*
