# Native SBOM tooling

This standalone Rust CLI uses Rust 1.96 or later and does not depend on the
application workspace. Build and test from the repository root:

```sh
cargo build --locked --manifest-path tools/sbom/Cargo.toml --target-dir target/native-sbom --release
cargo test --locked --manifest-path tools/sbom/Cargo.toml --target-dir target/native-sbom
tool="$PWD/target/native-sbom/release/trustify-native-sbom"
```

Edit [`source-rules.json`](source-rules.json) when the source layout changes.
The CLI embeds this versioned file at build time and validates it before
attribution; it does not read rule overrides at runtime. Rules only name observed source: they do not
declare that anything shipped. `exclude_paths` and `exclude_filenames` prevent
unrecognized nested libraries from being attributed to a parent rule.

`trustify-native-sbom inventory` checks a local `.crate` against the expected
`Cargo.lock` hash, then checks the native source subtree in the build against
the archive. The rules read native headers for AWS-LC, Zstandard, libgit2,
libssh2, XZ/liblzma, PCRE2, and llhttp. For xdiff, psm assembly, ring's
BoringSSL-derived code and Fiat Cryptography, and AWS-LC's s2n-bignum and
jitterentropy subsets, the identity is the crate archive checksum
and source path, not a guessed upstream version. Source identity **does not**
prove inclusion in `trustd`.

`trustify-native-sbom enrich` accepts a version 1 JSON inventory with a `build` object (full
`revision`, `binary_sha256`, `target`, `edition`, and sorted `features`),
`link_map_sha256`, and `components`. Each component records `name`,
`description`, `source_path`, `source_sha256` and non-empty `members` (live
linker members); `version` can be absent for a source-identified snapshot.
`source_qualified` distinguishes copies that share a version but not a source.
The executable and lane options supplied to `enrich` must independently
match the inventory. Use `--cyclonedx INPUT` to compose into an existing
CycloneDX 1.5 document, or `--spdx --source-date-epoch SECONDS` to generate
supplemental SPDX 2.3. Both modes are offline.

## Linux x86-64 release capture

The standalone Linux x86-64 `trustd` and `trustd-pm` release jobs enrich their
existing `.cdx.json` and add a supplemental `.spdx.json`. The other release
targets and `xtask` retain their existing outputs. Only the final SBOMs are
published, not the linker map or build records.

Set `TRUSTD_LINK_MAP_V1` to a fresh absolute path in an existing directory. Run
the standalone standard build once, with the same options as the release job:

```sh
evidence=$(mktemp -d)
export TRUSTD_COMPILE_RECORDER="$tool"
export CC_x86_64_unknown_linux_gnu="$evidence/cc"
cat > "$CC_x86_64_unknown_linux_gnu" <<'SH'
#!/bin/sh
exec "$TRUSTD_COMPILE_RECORDER" record-cc /usr/bin/cc "$@"
SH
chmod +x "$CC_x86_64_unknown_linux_gnu"
TRUSTD_LINK_MAP_V1="$evidence/trustd.map" cargo build \
  --no-default-features --features trustify-trustd/trustify-ui,trustify-trustd/ui-console \
  --release --target=x86_64-unknown-linux-gnu \
  --message-format=json-render-diagnostics > "$evidence/cargo.jsonl"
```

This opt-in only adds map flags to `trustd`. Use a different map path for each
evidence run, even when reusing the Cargo cache. Keep the map, Cargo messages,
source revision, and hash of that run's executable together before moving or
overwriting the executable. Do not rebuild it separately to obtain the map.

The collector reads retained linker inputs in a 64-bit ELF
LLD map and matches these inputs to exact target archive
paths in that run's Cargo messages, including cached artifacts. It returns the
members grouped by owning Cargo package and reports unmatched inputs. A Cargo
owner does not identify the source library within the archive: two different
members named after `http.c` can come from libgit2 and llhttp, for example.

For source-level diagnostics, `trustify-native-sbom record-cc COMPILER
[ARGUMENT ...]` forwards arguments to the compiler and records a sidecar next
to each object from a supported `-c … -o …` invocation. Use it in a target-only
compiler wrapper, pointing at the same compiler as the ordinary build. Keep
the sidecars with the target build output when restoring a cache.
The collector uses `ar` to verify that each retained archive member
matches a recorded object by name **and** byte hash, then checks the recorded
source checksum. It rejects missing or ambiguous evidence. Compiler response
files, header-only attribution, and compilers that bypass the wrapper are not
covered by this capture method.

Assemble these inputs into an inventory:

```sh
"$tool" inventory --binary target/x86_64-unknown-linux-gnu/release/trustd \
  --map "$evidence/trustd.map" --cargo-messages "$evidence/cargo.jsonl" \
  --lock Cargo.lock --registry "${CARGO_HOME:-$HOME/.cargo}/registry" \
  --revision "$(git rev-parse HEAD)" --output "$evidence/inventory.json"
```

Run this before moving the build output: Cargo's exact target build paths and
their compile records must still be available. Unrecognized or unresolved
retained inputs stop inventory generation. Keep rules only for sources observed
in the covered release builds; update the rules and tests when linked sources
change. A rule that isn't used in one build does not fail that build. Do not
create an inventory from Cargo dependency names, headers, or archived source alone.

For an x86-64 `-pm` build, add `--features pm` to the build and `--edition pm`
to the inventory command. The link inventory does not describe the separate
PostgreSQL payload. The collector requires an x86-64 ELF LLD map.
