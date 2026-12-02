# Verified upstream license provenance

These files supply license texts for packages whose published `.crate` archives
contain no license-like file. Each was fetched from `raw.githubusercontent.com`
at the immutable commit recorded in the published crate's
`.cargo_vcs_info.json`; no moving branch was used. The local copy makes ordinary
regeneration of `THIRD-PARTY-LICENSES` network-free and deterministic. The
generator verifies the SHA-256 of each local copy before use and fails clearly
on a mismatch.

| File | Package | Locked version | Upstream repository | Exact commit | Upstream path | Local SHA-256 |
|---|---|---|---|---|---|---|
| `defmt-parser-1.0.0-LICENSE-APACHE` | defmt-parser | 1.0.0 | `knurling-rs/defmt` | `4a8cdb44891ed57b8ff5a023b6bec7137c48708f` | `LICENSE-APACHE` (workspace root; crate at `parser`) | `8173d5c29b4f956d532781d2b86e4e30f83e6b7878dce18c919451d6ba707c90` |
| `defmt-parser-1.0.0-LICENSE-MIT` | defmt-parser | 1.0.0 | `knurling-rs/defmt` | `4a8cdb44891ed57b8ff5a023b6bec7137c48708f` | `LICENSE-MIT` (workspace root; crate at `parser`) | `2710a622a896bba67356913d4d0492cab5465f61b2ecce6d880aeb483834fb50` |
| `ratatui-termina-0.1.0-LICENSE` | ratatui-termina | 0.1.0 | `ratatui/ratatui` | `e665c36cb14752a61cd777fbd06dbef8474f2add` | `LICENSE` (workspace root, inherited by crate) | `50eb43e8d742c9c61a9391e42b2184fce54dbd1893a1bb1c85b8c9ee217ab1f5` |
| `vtparse-0.6.2-LICENSE.md` | vtparse | 0.6.2 | `wez/wezterm` | `edeae72b5fc55c7fa4aa1d08bbefd08c5493f757` | `LICENSE.md` (workspace root; crate at `vtparse`) | `37db33bbbd7348969eda397b89a16f252d56c1ca7481b6ccaf56ccdcbab5dcca` |
| `wezterm-input-types-0.1.0-LICENSE.md` | wezterm-input-types | 0.1.0 | `wez/wezterm` | `d5ca5509b95edc31291ba29bd1fcbf3f0b12c92d` | `LICENSE.md` (workspace root; crate at `wezterm-input-types`) | `37db33bbbd7348969eda397b89a16f252d56c1ca7481b6ccaf56ccdcbab5dcca` |

Cargo.lock crate checksums (crates.io):

| Package | Version | Cargo.lock checksum |
|---|---|---|
| defmt-parser | 1.0.0 | `10d60334b3b2e7c9d91ef8150abfb6fa4c1c39ebbcf4a81c2e346aad939fee3e` |
| ratatui-termina | 0.1.0 | `c0bf912d9e66f057a759d92e386a280ea886b352ab757d6ac4d653c7ed2c43c2` |
| vtparse | 0.6.2 | `6d9b2acfb050df409c972a37d3b8e08cdea3bddb0c09db9d53137e504cfabed0` |
| wezterm-input-types | 0.1.0 | `7012add459f951456ec9d6c7e6fc340b1ce15d6fc9629f8c42853412c029e57e` |

Declared SPDX expressions are preserved from Cargo metadata: `MIT OR
Apache-2.0` (defmt-parser), `MIT` (ratatui-termina via workspace inheritance,
`vtparse`, `wezterm-input-types`). The root MIT text for the wezterm workspace
covers both wezterm crates at their respective exact commits.
