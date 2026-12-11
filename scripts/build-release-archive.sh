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
OpenRayNux v0.5.0 Linux MVP / Early Access — user-local distribution.

Install:  ./install.sh --prefix "$HOME/.local"
Remove:   ./uninstall.sh --prefix "$HOME/.local"

The install copies the five binaries below (orxnud, orxnuctl, orxnu-tui and
the orxnud-fsread / orxnud-fswrite sandbox helpers the daemon resolves next
to itself). It never creates, reads or deletes an installation state root,
database, credential or audit artefact.
State remains under $XDG_STATE_HOME/orxnud (default ~/.local/state/orxnud),
and the root-derived daemon.lock is created by the daemon at first start.

Licensing: LICENSE (Apache-2.0) and THIRD-PARTY-LICENSES (dependency notices)
are included.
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
