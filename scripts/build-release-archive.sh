#!/usr/bin/env bash
# Build a reproducible Linux user-local distribution archive.
#
# This is NOT an RPM, DEB, AppImage or Flatpak. docs/06 §5 names those formats as
# future packaging targets, but this repository has no recipe or builder for any of
# them, and this host has no rpmbuild/dpkg-deb. The archive below is the smallest
# deliverable that can actually be built, installed and removed from the qualified
# source tree, with no root privilege and no changes to user state.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:$PATH"

VERSION="$(awk -F'"' '/^version = / {print $2; exit}' Cargo.toml)"
TARGET="$(rustc -vV | awk '/^host:/ {print $2}')"
HEAD="$(git rev-parse HEAD)"
OUT="target/dist/openraynux-${VERSION}-${TARGET}.tar.gz"
STAGE="$(mktemp -d /tmp/opencode/orxnux-dist.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/openraynux/bin" "$(dirname "$OUT")"
cargo build --release --workspace >/dev/null
# Stage from the directory Cargo actually wrote to: with CARGO_TARGET_DIR set
# (isolated verification envs, some CI caches) the binaries land there, not in
# ./target -- copying from ./target would silently package stale binaries.
RELEASE_DIR="${CARGO_TARGET_DIR:-target}/release"
# All five application executables. The two sandbox helpers are not optional:
# the installed daemon resolves them as siblings of itself
# (`sibling_executable` in orxnud-platform-fs), and Tier-1 read/write
# capabilities refuse without them. Fail here, named, rather than ship an
# archive whose governed capabilities cannot run (Phase 1 / INV-SBX-001).
for bin in orxnud orxnuctl orxnu-tui orxnud-fsread orxnud-fswrite; do
    if [ ! -x "$RELEASE_DIR/$bin" ]; then
        echo "FATAL: required executable $RELEASE_DIR/$bin was not built" >&2
        exit 1
    fi
    cp "$RELEASE_DIR/$bin" "$STAGE/openraynux/bin/$bin"
    chmod 0755 "$STAGE/openraynux/bin/$bin"
done
# The distributed archive must carry the applicable project license.
cp "$ROOT/LICENSE" "$STAGE/openraynux/LICENSE"
chmod 0644 "$STAGE/openraynux/LICENSE"
# Redistributed Rust dependencies carry their own license and attribution
# obligations, collected from the locked release dependency closure.
cp "$ROOT/THIRD-PARTY-LICENSES" "$STAGE/openraynux/THIRD-PARTY-LICENSES"
chmod 0644 "$STAGE/openraynux/THIRD-PARTY-LICENSES"

cat > "$STAGE/openraynux/VERSION" <<EOF
name=openraynux
crate_version=$VERSION
release_qualified_as=v0.5.0
target=$TARGET
source_head=$HEAD
note=The crate version is the authoritative v0.5.0 Linux MVP / Early Access version.
EOF

cat > "$STAGE/openraynux/README.txt" <<'EOF'
OpenRayNux v0.5.0 — Linux MVP / Early Access (user-local distribution).

OpenRayNux is a locally operated, security-conscious AI task execution layer
for Linux: you describe an intent, OpenRayNux validates the resulting
proposal, nothing executes until you approve that exact operation, and
approved filesystem operations run sandboxed with independent result
verification and durable audit recording. The model proposes; you decide.

Contents (bin/): orxnud (daemon), orxnuctl (CLI), orxnu-tui (terminal
interface), orxnud-fsread and orxnud-fswrite (sandbox helpers the daemon
resolves next to itself — keep all five together).

Requirements (check before first use):
  * Linux x86_64.
  * bubblewrap (bwrap) on PATH, e.g. Fedora:  sudo dnf install bubblewrap
    Debian/Ubuntu: sudo apt install bubblewrap
  * Unprivileged user namespaces allowed for your user; otherwise sandboxed
    (Tier-1) operations are refused, fail-closed. Ubuntu 24.04's default
    AppArmor user-namespace restriction blocks this — see your distro docs.
  * An OS Secret Service / keyring (GNOME Keyring, KWallet, ...) reachable
    from your session, to store the provider credential. No file or
    environment-variable fallback exists, deliberately.
  * Network access to your AI provider when using AI proposals.

Install:
  ./install.sh                              # default prefix: ~/.local
  ./install.sh --prefix "$HOME/.local"      # explicit equivalent
The installer copies the five binaries to <prefix>/bin and records them in
<prefix>/lib/openraynux/installed-manifest. It refuses to overwrite existing
binaries without --force. It does NOT modify your PATH or shell profile:
add <prefix>/bin to PATH yourself, or call the binaries by full path.
Verify a downloaded archive before installing, from the directory that
contains the extracted openraynux/ folder:  sha256sum -c openraynux/SHA256SUMS

First run:
  1. Store a provider credential from stdin (never as an argument):
       printf '%s' 'YOUR_API_KEY' > /tmp/key.txt && chmod 600 /tmp/key.txt
       orxnuctl provider credential set < /tmp/key.txt
       orxnuctl provider credential status        # expect: present
       rm /tmp/key.txt
  2. Start the daemon (provider + model flags must be given together;
     there is no persistent provider configuration yet):
       orxnud --provider-base-url https://openrouter.ai/api/v1 \
              --provider-model meta/muse-ember-1.1:free
     (meta/muse-ember-1.1:free was live-qualified during development in a
     limited three-request test; other endpoints are implemented but not
     live-qualified. With neither flag, task ai-propose answers
     provider-not-configured. --provider-scripted is an offline test double.)
     Stop the daemon with Ctrl+C. State defaults to
     $XDG_STATE_HOME/orxnud (~/.local/state/orxnud); the socket is
     <state-root>/orxnud.sock, created by the daemon at first start.
  3. Check host readiness:  orxnud --doctor --state-root <state-root>
     and:                    orxnuctl doctor
  4. Governed operation (manual write via CLI; inspect params before
     approving — in the TUI, writes pause in a review card showing the exact
     contents; writes too large for the terminal are blocked there):
       orxnuctl task create --id demo-1 "write a greeting file"
       orxnuctl task claim --id demo-1 --worker demo
       # copy claim_generation from the claim output, then propose:
       orxnuctl task propose --task demo-1 --worker demo \
         --claim-generation <N> --capability filesystem/write-text \
         --target hello.txt \
         --params '{"path":"hello.txt","contents":"hello from OpenRayNux"}'
       orxnuctl capability approve --proposal <PROPOSAL_ID> --ttl-ms 60000
       orxnuctl task execute --proposal <PROPOSAL_ID> --worker demo
       # expect: verified: true
     AI proposals: replace "task propose" with "task ai-propose" (same
     claim-generation). AI-proposed file reads show an interactive
     disclosure review (recipient + byte ceilings) before approval.
     Cancel anytime:  orxnuctl task cancel --id demo-1
  5. Terminal interface:  orxnu-tui        (? for help, Alt+s settings)
  6. Inspect execution history (daemon must be running; read-only):
       orxnuctl audit list                    # newest first, default limit 20
       orxnuctl audit list --task <TASK_ID>   # one task, chronological
       orxnuctl audit list --limit 50         # 1..=100; truncation is stated
     Rows show seq, UTC time, task, capability, actor category and recorded
     outcome only — never paths, secret references, digests, detail text or
     file contents. Each query runs the existing hash-chain verifier and
     reports e.g. "Audit chain integrity: VERIFIED (checked N records)";
     that establishes the recorded hash/link structure verified at query
     time, not that every host action was recorded. "completed" is a
     recorded outcome, not by itself a verification claim. CLI viewer only:
     no TUI audit browser, export or advanced search.

Remove:
  ./uninstall.sh --prefix "$HOME/.local"
Uninstall removes exactly the five installed binaries and the manifest.
It never touches your state: database, audit journal, workspace files and
keyring credential all remain. To remove data yourself afterwards: stop the
daemon, run `orxnuctl provider credential delete`, then delete the state
directory when you no longer need its tasks/workspace.

Honest limitations (Early Access): single-shot proposals, not multi-turn
chat; scheduling generates pending tasks, it does not execute actions
autonomously; audit inspection is CLI-only (orxnuctl audit list, bounded
safe projection; no TUI viewer/export/search); TUI task
management is partial (CLI is complete); writes are NOT atomic
(truncate-then-write — interruption may leave a partial file, reported
undetermined, never as success); Linux x86_64 only.

Full documentation: https://github.com/Ratherrayees/OpenRayNux and the
docs/ tree in that repository. Licensing: LICENSE (Apache-2.0) and
THIRD-PARTY-LICENSES (dependency notices) are included in this archive.
EOF

cat > "$STAGE/openraynux/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
PREFIX="${HOME}/.local"
FORCE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2 ;;
        --force) FORCE=1; shift ;;
        *) echo "usage: install.sh [--prefix DIR] [--force]" >&2; exit 2 ;;
    esac
done
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="$PREFIX/bin"
# Check every target *before* touching the manifest: a refused overwrite must not
# erase the record of an earlier successful installation, or uninstall would leave
# those binaries behind.
for bin in orxnud orxnuctl orxnu-tui orxnud-fsread orxnud-fswrite; do
    if [ -e "$DEST/$bin" ] && [ "$FORCE" -eq 0 ]; then
        echo "refusing to overwrite $DEST/$bin (use --force)" >&2
        exit 1
    fi
done
mkdir -p "$DEST" "$PREFIX/lib/openraynux"
: > "$PREFIX/lib/openraynux/installed-manifest"
for bin in orxnud orxnuctl orxnu-tui orxnud-fsread orxnud-fswrite; do
    install -m 0755 "$HERE/bin/$bin" "$DEST/$bin"
    echo "$DEST/$bin" >> "$PREFIX/lib/openraynux/installed-manifest"
done
echo "installed into $DEST"
EOF

cat > "$STAGE/openraynux/uninstall.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
PREFIX="${HOME}/.local"
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2 ;;
        *) echo "usage: uninstall.sh --prefix DIR" >&2; exit 2 ;;
    esac
done
MANIFEST="$PREFIX/lib/openraynux/installed-manifest"
if [ ! -f "$MANIFEST" ]; then
    echo "no OpenRayNux installation manifest at $MANIFEST" >&2
    exit 1
fi
while IFS= read -r path; do
    [ -n "$path" ] && rm -f -- "$path"
done < "$MANIFEST"
rm -f -- "$MANIFEST"
# Only the marker file is removed; state and user data are never touched.
echo "uninstalled from $PREFIX (user state was not touched)"
EOF
chmod 0755 "$STAGE/openraynux/install.sh" "$STAGE/openraynux/uninstall.sh"

(
    cd "$STAGE"
    find openraynux -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > openraynux/SHA256SUMS
)

# Deterministic bytes: fixed mtime, owner, order and no gzip timestamp.
tar --sort=name --mtime='UTC 2020-01-01' --owner=0 --group=0 --numeric-owner \
    -cf - -C "$STAGE" openraynux | gzip -n > "$OUT"
echo "built $OUT"
sha256sum "$OUT"
