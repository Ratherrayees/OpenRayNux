#!/usr/bin/env bash
# Generate THIRD-PARTY-LICENSES from the locked, target-filtered release
# dependency closure. Read-only with respect to Cargo metadata; writes only the
# output document. No dependency versions or lockfile entries are changed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:$PATH"
OUT="$ROOT/THIRD-PARTY-LICENSES"
TARGET="x86_64-unknown-linux-gnu"

python3 - "$OUT" "$TARGET" "$ROOT" <<'PY'
import hashlib, json, os, subprocess, sys

out_path, target, root = sys.argv[1], sys.argv[2], sys.argv[3]

# Packages whose published .crate has no license-like file. The corresponding
# texts were fetched from raw.githubusercontent.com at the exact commit in the
# crate's .cargo_vcs_info.json and vendored locally. See
# third-party-licenses/PROVENANCE.md. The generator verifies the local copy's
# SHA-256 and refuses to emit the document if verification fails.
VERIFIED = {
    ("defmt-parser", "1.0.0"): [
        ("defmt-parser-1.0.0-LICENSE-APACHE",
         "8173d5c29b4f956d532781d2b86e4e30f83e6b7878dce18c919451d6ba707c90",
         "https://github.com/knurling-rs/defmt",
         "4a8cdb44891ed57b8ff5a023b6bec7137c48708f",
         "LICENSE-APACHE (workspace root; crate at parser)"),
        ("defmt-parser-1.0.0-LICENSE-MIT",
         "2710a622a896bba67356913d4d0492cab5465f61b2ecce6d880aeb483834fb50",
         "https://github.com/knurling-rs/defmt",
         "4a8cdb44891ed57b8ff5a023b6bec7137c48708f",
         "LICENSE-MIT (workspace root; crate at parser)"),
    ],
    ("ratatui-termina", "0.1.0"): [
        ("ratatui-termina-0.1.0-LICENSE",
         "50eb43e8d742c9c61a9391e42b2184fce54dbd1893a1bb1c85b8c9ee217ab1f5",
         "https://github.com/ratatui/ratatui",
         "e665c36cb14752a61cd777fbd06dbef8474f2add",
         "LICENSE (workspace root, inherited by crate)"),
    ],
    ("vtparse", "0.6.2"): [
        ("vtparse-0.6.2-LICENSE.md",
         "37db33bbbd7348969eda397b89a16f252d56c1ca7481b6ccaf56ccdcbab5dcca",
         "https://github.com/wez/wezterm",
         "edeae72b5fc55c7fa4aa1d08bbefd08c5493f757",
         "LICENSE.md (workspace root; crate at vtparse)"),
    ],
    ("wezterm-input-types", "0.1.0"): [
        ("wezterm-input-types-0.1.0-LICENSE.md",
         "37db33bbbd7348969eda397b89a16f252d56c1ca7481b6ccaf56ccdcbab5dcca",
         "https://github.com/wez/wezterm",
         "d5ca5509b95edc31291ba29bd1fcbf3f0b12c92d",
         "LICENSE.md (workspace root; crate at wezterm-input-types)"),
    ],
}

vendor_dir = os.path.join(root, "third-party-licenses")

meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--filter-platform", target]
))
ws = set(meta["workspace_members"])
packages = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
seen = set()

def walk(pid):
    if pid in seen or pid not in nodes:
        return
    seen.add(pid)
    for dep in nodes[pid]["deps"]:
        kinds = {k.get("kind") for k in dep["dep_kinds"]}
        if not kinds or kinds & {None, "normal", "build"}:
            walk(dep["pkg"])

for member in ws:
    walk(member)

external = sorted(
    (packages[i] for i in seen if i not in ws),
    key=lambda p: (p["name"], p["version"]),
)

header = f"""THIRD-PARTY LICENSE AND ATTRIBUTION MATERIAL
===========================================

Product: OpenRayNux v0.5.0 Linux MVP / Early Access
Target: {target}

This document was generated from `cargo metadata --format-version 1
--filter-platform {target}`, walking normal and build dependencies of the 17
workspace members through the locked Cargo.lock graph. Development-only
dependencies are excluded. It contains the license and attribution files as
they exist in the local crates.io registry source for each bundled Rust
dependency. Four packages whose published crate has no license file use texts
fetched from an exact upstream commit recorded in `.cargo_vcs_info.json` and
vendored under `third-party-licenses/`; their provenance and SHA-256 values are
listed inline and verified on every generation. Workspace crates are
OpenRayNux project-owned code and are licensed under the root Apache-2.0
LICENSE.

Native libraries dynamically provided by the host (libgcc_s, libm, libc and the
dynamic loader) are not redistributed by this archive; their licenses remain
those of the host operating system. External programs invoked at runtime are
not bundled.

Regenerate with scripts/generate-third-party-licenses.sh. This generator fails
if a license file cannot be verified; it never invents license text.
"""

chunks = [header]
unresolved = []
resolved_overrides = 0
for p in external:
    label = f"{p['name']} {p['version']}"
    declared = p.get("license") or "(no SPDX expression in Cargo metadata)"
    key = (p["name"], p["version"])
    chunks.append(f"\n===== {label} =====\nDeclared license: {declared}\n")
    if key in VERIFIED:
        for name, expected, repo, commit, path in VERIFIED[key]:
            src = os.path.join(vendor_dir, name)
            if not os.path.isfile(src):
                raise SystemExit(f"FAIL: missing vendored license {src}")
            digest = hashlib.sha256(open(src, "rb").read()).hexdigest()
            if digest != expected:
                raise SystemExit(
                    f"FAIL: SHA-256 mismatch for {name}: expected {expected}, got {digest}"
                )
            resolved_overrides += 1
            chunks.append(
                f"Source: {repo} @ {commit}, {path}\n"
                f"Vendored file: third-party-licenses/{name}\n"
                f"SHA-256: {digest}\n"
            )
            with open(src, "r", encoding="utf-8", errors="replace") as fh:
                chunks.append(fh.read())
            chunks.append("\n")
        continue

    root = os.path.dirname(p["manifest_path"])
    files = sorted(
        f for f in os.listdir(root)
        if "LICEN" in f.upper() or f.upper().startswith("COPYING")
    )
    chunks.append(f"Registry source: {root}\n")
    if not files:
        unresolved.append((label, declared))
        chunks.append("UNRESOLVED: no license-like file is present in the packaged source.\n")
        continue
    for name in files:
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            continue
        chunks.append(f"--- {name} ---\n")
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            chunks.append(fh.read())
        chunks.append("\n")

if unresolved:
    chunks.append("\nUNRESOLVED ENTRIES\n------------------\n")
    for label, declared in unresolved:
        chunks.append(f"{label}: {declared}\n")

with open(out_path, "w", encoding="utf-8") as fh:
    fh.write("".join(chunks))

if unresolved:
    raise SystemExit(
        f"FAIL: {len(unresolved)} dependency license entries are unresolved; "
        "THIRD-PARTY-LICENSES was written but the license audit is incomplete"
    )
print(
    f"wrote {out_path}: {len(external)} dependencies, "
    f"{resolved_overrides} verified vendored texts, 0 unresolved"
)
PY
