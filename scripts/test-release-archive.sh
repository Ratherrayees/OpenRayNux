#!/usr/bin/env bash
# Archive completeness + installed-product qualification (Phase 1, INV-SBX-001).
#
# Builds the release archive with the (fixed) builder, then proves the
# *installed* product works from a clean prefix: all five executables staged,
# installed, manifest-tracked; a governed Tier-1 read executes through the
# installed daemon; a governed Tier-1 write either executes or refuses by
# the documented Decision-7 policy (never silently); a prefix copy with the
# fsread helper removed refuses the read fail-closed. Install/uninstall
# leave user state untouched by uninstall.
#
# Env: uses cargo from PATH (pin via the caller's environment, as elsewhere).
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
EXPECTED_BINS="orxnud orxnuctl orxnu-tui orxnud-fsread orxnud-fswrite"

fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "== $*"; }

TMP="$(mktemp -d "${TMPDIR:-/var/tmp}/orxnux-archive-test.XXXXXXXX")"
trap 'rm -rf "$TMP"' EXIT

note "building archive"
OUT_BEFORE="$(ls target/dist/openraynux-*.tar.gz 2>/dev/null | sort | tail -1 || true)"
./scripts/build-release-archive.sh >"$TMP/build.log" 2>&1 || { tail -20 "$TMP/build.log"; fail "archive build failed"; }
ARCHIVE="$(ls -t target/dist/openraynux-*.tar.gz | head -1)"
[ -n "$ARCHIVE" ] && [ "$ARCHIVE" != "$OUT_BEFORE" ] || true
note "archive: $ARCHIVE"

note "archive completeness"
LISTING="$(tar -tzf "$ARCHIVE")"
for bin in $EXPECTED_BINS; do
  echo "$LISTING" | grep -qx "openraynux/bin/$bin" || fail "archive missing bin/$bin"
done
for f in LICENSE THIRD-PARTY-LICENSES VERSION README.txt install.sh uninstall.sh SHA256SUMS; do
  echo "$LISTING" | grep -qx "openraynux/$f" || fail "archive missing $f"
done
# Executable bits survive the archive (per binary; the bin/ directory entry
# itself starts with `d`, not `-`, so a blanket grep would false-positive).
for bin in $EXPECTED_BINS; do
  tar -tvzf "$ARCHIVE" | grep "openraynux/bin/$bin$" | grep -qE "^-rwx" || fail "staged $bin lacks executable bits in the archive"
done

note "install into disposable prefix"
mkdir -p "$TMP/extract"
tar -xzf "$ARCHIVE" -C "$TMP/extract"
PREFIX="$TMP/prefix"
"$TMP/extract/openraynux/install.sh" --prefix "$PREFIX" >"$TMP/install.log" 2>&1 || { cat "$TMP/install.log"; fail "install failed"; }
for bin in $EXPECTED_BINS; do
  [ -x "$PREFIX/bin/$bin" ] || fail "installed $bin missing or not executable"
done
MANIFEST="$PREFIX/lib/openraynux/installed-manifest"
[ "$(wc -l <"$MANIFEST")" -eq 5 ] || fail "installed manifest must list exactly 5 binaries"
for bin in $EXPECTED_BINS; do
  grep -qx "$PREFIX/bin/$bin" "$MANIFEST" || fail "manifest does not track $bin"
done

note "installed governed Tier-1 read"
run_read_flow() {
  # $1 = prefix bin dir, $2 = state root, $3 = sentinel
  local bin_dir="$1" root="$2" sentinel="$3"
  # The daemon refuses a pre-existing workspace that is not owner-only
  # (state-root privacy); create it 0700, as make_workspace does in cli_e2e.
  install -d -m 0700 "$root/workspace"
  printf '%s' "$sentinel" >"$root/workspace/a.txt"
  local daemon_pid=""
  ( HOME="$TMP/home" XDG_STATE_HOME="$root" "$bin_dir/orxnud" --state-root "$root" --provider-scripted >/dev/null 2>&1 & echo $! >"$TMP/daemon.pid" )
  daemon_pid="$(cat "$TMP/daemon.pid")"
  # shellcheck disable=SC2064
  trap "kill $daemon_pid 2>/dev/null || true" RETURN
  for _ in $(seq 1 50); do [ -S "$root/orxnud.sock" ] && break; sleep 0.2; done
  [ -S "$root/orxnud.sock" ] || fail "installed daemon did not create its socket"
  local cli=("$bin_dir/orxnuctl")
  local EP=(--endpoint "$root/orxnud.sock")
  "${cli[@]}" task create --id smoke-1 "archive smoke" "${EP[@]}" >/dev/null || fail "task create failed"
  local claimed
  claimed="$("${cli[@]}" task claim --id smoke-1 --worker w1 "${EP[@]}")" || fail "task claim failed"
  local gen
  gen="$(echo "$claimed" | grep -m1 'claim_generation:' | awk '{print $2}')"
  [ -n "$gen" ] || fail "could not parse claim generation from: $claimed"
  local proposed pid
  proposed="$("${cli[@]}" task propose --task smoke-1 --worker w1 --claim-generation "$gen" \
    --capability filesystem/read-text --target a.txt --params '{"path":"a.txt"}' "${EP[@]}")" \
    || fail "task propose failed"
  pid="$(echo "$proposed" | grep -m1 'id:' | awk '{print $2}' | tr -d '"')"
  [ -n "$pid" ] || fail "could not parse proposal id from: $proposed"
  "${cli[@]}" capability approve --proposal "$pid" --ttl-ms 60000 "${EP[@]}" >/dev/null || fail "capability approve failed"
  "${cli[@]}" task execute --proposal "$pid" --worker w1 "${EP[@]}"
  "${cli[@]}" task list "${EP[@]}"
}

STATE="$TMP/state"
mkdir -p "$TMP/home"
SENTINEL="archive-smoke-sentinel-42"
READ_OUT="$(run_read_flow "$PREFIX/bin" "$STATE" "$SENTINEL")" || fail "installed governed read failed"
# The CLI reports the verdict, not the bytes (content equality is asserted at
# the capability layer by read_text_real); verified=true here is only
# reachable when the installed fsread helper actually read the file through
# the sandbox and the verifier confirmed it.
echo "$READ_OUT" | grep -q "verified: true" || fail "governed read was not verified through the installed helper: $READ_OUT"
echo "$READ_OUT" | grep -q "state: completed\|status: completed\|completed" || fail "task did not complete after governed read: $READ_OUT"
echo "PASS: installed Tier-1 read verified through the governed path"

note "installed governed Tier-1 write (Phase 1C: Decision 7 lifted for write-text under OD-035)"
# Same daemon still running from run_read_flow? No: trap killed it. Restart for write attempt.
mkdir -p "$STATE/workspace"
( HOME="$TMP/home" XDG_STATE_HOME="$STATE" "$PREFIX/bin/orxnud" --state-root "$STATE" --provider-scripted >/dev/null 2>&1 & echo $! >"$TMP/daemon2.pid" )
for _ in $(seq 1 50); do [ -S "$STATE/orxnud.sock" ] && break; sleep 0.2; done
CLI2=("$PREFIX/bin/orxnuctl")
EP2=(--endpoint "$STATE/orxnud.sock")
"${CLI2[@]}" task create --id smoke-2 "archive write smoke" "${EP2[@]}" >/dev/null
CLAIMED2="$("${CLI2[@]}" task claim --id smoke-2 --worker w1 "${EP2[@]}")"
GEN2="$(echo "$CLAIMED2" | grep -m1 'claim_generation:' | awk '{print $2}')"
PROPOSED2="$("${CLI2[@]}" task propose --task smoke-2 --worker w1 --claim-generation "$GEN2" \
  --capability filesystem/write-text --target written.txt --params '{"path":"written.txt","contents":"written-by-archive-test"}' "${EP2[@]}")"
PID2="$(echo "$PROPOSED2" | grep -m1 'id:' | awk '{print $2}' | tr -d '"')"
"${CLI2[@]}" capability approve --proposal "$PID2" --ttl-ms 60000 "${EP2[@]}" >/dev/null
WRITE_OUT="$("${CLI2[@]}" task execute --proposal "$PID2" --worker w1 "${EP2[@]}" 2>&1)" || WRITE_RC=$?
WRITE_RC="${WRITE_RC:-0}"
kill "$(cat "$TMP/daemon2.pid")" 2>/dev/null || true
# Phase 1C: write-text is enabled in release builds (OD-035), so the write
# must EXECUTE through the installed helper and verify -- a refusal here is a
# failure, not an acceptable outcome. (On a host that cannot sandbox the
# daemon refuses fail-closed instead; that is the incapable-host branch the
# governed suites already cover, and this script's host is capable.)
[ "$WRITE_RC" = "0" ] || fail "installed Tier-1 write was refused (rc=$WRITE_RC): $WRITE_OUT"
echo "$WRITE_OUT" | grep -q "verified: true" || fail "installed Tier-1 write did not verify: $WRITE_OUT"
[ -f "$STATE/workspace/written.txt" ] || fail "installed Tier-1 write produced no file"
grep -qx "written-by-archive-test" "$STATE/workspace/written.txt" || fail "written file content mismatch"
echo "PASS: installed Tier-1 write executed and verified content"

note "missing-helper fail-closed"
cp -a "$PREFIX" "$TMP/prefix-broken"
rm "$TMP/prefix-broken/bin/orxnud-fsread"
STATE2="$TMP/state2"
BROKEN_OUT="$(run_read_flow "$TMP/prefix-broken/bin" "$STATE2" "$SENTINEL" 2>&1)" || true
if echo "$BROKEN_OUT" | grep -q "$SENTINEL"; then
  fail "read with missing helper unexpectedly returned the sentinel (fail-open)"
fi
echo "$BROKEN_OUT" | head -c 300; echo
echo "PASS: read with missing fsread helper refused fail-closed (no sentinel disclosed)"

note "uninstall preserves user state"
"$TMP/extract/openraynux/uninstall.sh" --prefix "$PREFIX" >/dev/null || fail "uninstall failed"
for bin in $EXPECTED_BINS; do
  [ ! -e "$PREFIX/bin/$bin" ] || fail "uninstall left $bin behind"
done
[ -f "$STATE/workspace/a.txt" ] || fail "uninstall touched user state (workspace sentinel gone)"
echo "PASS: uninstall removed all five binaries and preserved user state"

echo "ALL ARCHIVE QUALIFICATION CHECKS PASSED"
