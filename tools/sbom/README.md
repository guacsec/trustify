# Native SBOM tooling

This standalone Rust CLI uses Rust 1.96 or later and does not depend on the
application workspace. Build and test from the repository root on Linux x86-64
with `clang`, `ar`, and the OpenSSL development package installed (the real-link
test uses the Rust toolchain's LLD and dynamically linked system OpenSSL):

```sh
cargo build --locked --manifest-path tools/sbom/Cargo.toml --target-dir target/native-sbom --release
cargo test --locked --manifest-path tools/sbom/Cargo.toml --target-dir target/native-sbom
tool="$PWD/target/native-sbom/release/trustify-native-sbom"
```

The Linux x86-64 release jobs check this tool separately because the root
`cargo xtask precommit` does not cover its standalone workspace. Run
`cargo fmt --manifest-path tools/sbom/Cargo.toml -- --check`,
`cargo clippy --locked --manifest-path tools/sbom/Cargo.toml --target-dir target/native-sbom --all-targets -- -D warnings`,
and `cargo deny --locked --manifest-path tools/sbom/Cargo.toml check` as well.
Tool compilation can fetch its locked dependencies; `inventory` and `enrich`
cannot fetch anything and use only local build inputs. On macOS, the fixture
uses a stand-in shared library, LLVM `clang` and `llvm-ar` on `PATH`, and the
Rust sysroot's `lib` in `DYLD_LIBRARY_PATH` for its ELF linker.

Edit [`source-rules.json`](source-rules.json) when the source layout changes.
The CLI embeds this versioned file at build time and validates it before
attribution; it does not read rule overrides at runtime. Rules only name observed source: they do not
declare that anything shipped. `exclude_paths` and `exclude_filenames` prevent
unrecognized nested libraries from being attributed to a parent rule.

`trustify-native-sbom inventory` checks a local `.crate` against the expected
`Cargo.lock` hash, then checks the native source subtree in the build against
the archive. The rules read native headers for AWS-LC, Zstandard, libgit2,
libssh2, XZ/liblzma, PCRE2, and llhttp. For xdiff, SHA1DC, psm assembly, ring's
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

Use stable compiler and linker wrapper paths so Cargo can reuse native build
outputs. Set `TRUSTD_LINK_MAP_V1` to a fresh absolute path in an existing
directory for each link. Run the standalone standard build once, with the
same options as the release job:

```sh
capture="$PWD/target/native-sbom/capture-v1"
mkdir -p "$capture"
evidence=$(mktemp -d)
export TRUSTD_COMPILE_RECORDER="$tool"
export CC_x86_64_unknown_linux_gnu="$capture/cc"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$capture/linker"
cat > "$CC_x86_64_unknown_linux_gnu" <<'SH'
#!/bin/sh
exec "$TRUSTD_COMPILE_RECORDER" record-cc /usr/bin/cc "$@"
SH
cat > "$CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER" <<'SH'
#!/bin/sh
exec "$TRUSTD_COMPILE_RECORDER" record-link /usr/bin/cc "$@"
SH
chmod +x "$CC_x86_64_unknown_linux_gnu" "$CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"
TRUSTD_LINK_MAP_V1="$evidence/trustd.map" cargo build \
  --no-default-features --features trustify-trustd/trustify-ui,trustify-trustd/ui-console \
  --release --target=x86_64-unknown-linux-gnu \
  --message-format=json-render-diagnostics > "$evidence/cargo.jsonl"
```

This opt-in only adds map flags to `trustd`. The linker wrapper forwards all
links unchanged. After the selected link succeeds it records both hashes in
`trustd.map.native-v2.json`, together with the revision read from Git at link
time. Collection rejects missing receipts, modified maps, revision mismatches,
and executables whose bytes differ from the linker output. Keep the receipt,
map, Cargo messages, and executable together. The receipt pairs build inputs;
it is not a signed attestation. Do not rebuild the binary separately or strip
it again after capture.

The CycloneDX producer records the executable's SHA-256 on the metadata root
before calling enrichment. `enrich` requires that hash and rejects a mismatch;
it does not add a missing hash to an unverified input.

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
to both the inventory and enrichment commands. The link inventory does not
describe the separate PostgreSQL payload.

Before release enablement, run both editions on the fork. For each edition,
build a second time against the same target directory and wrapper paths, changing
only the evidence directory. Check that Cargo reports the native dependencies
as `fresh`, collect both inventories, and compare their component identities,
versions, and source checksums. Save the staged file listing and the two
inventories with the run. Do not compare raw map hashes from different links.

## Separately built products

Use the product checkout, lockfile and effective features, not the upstream
release SBOM. Build with the same capture wrappers, the opt-in build hook and
explicit `--target=x86_64-unknown-linux-gnu` to separate target and host outputs.
Pass `--edition product` and one `--feature` per **effective** `trustd` feature
to both commands; a no-feature build has no `--feature` options. For a vendored
build, pass `--vendor VENDOR_DIR --registry REGISTRY_DIR` to `inventory` and
keep the original prefetched `.crate` archives under `REGISTRY_DIR/cache/<index>/`.
The tool compares the
actual vendored files to the checksum-locked archives, rather than trusting
the vendor directory name. This does not enable capture in the product pipeline.
