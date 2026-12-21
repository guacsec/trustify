"""Source identity checks using small synthetic Cargo archives."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from native_inventory import (
    RULES,
    _linux_release_features,
    _source_rule,
    cargo_native_candidates,
    live_elf_inputs,
    record_compile,
    resolve_archive_sources,
    resolve_source,
    sha256,
)


class ElfMapTests(unittest.TestCase):
    """Exercise the fixed-width ELF LLD map layout without a release binary."""

    def test_retained_archive_member(self):
        """Return material input rows, not symbols, removed code, or debug data."""
        # Given a live text row and non-inclusion controls
        with tempfile.TemporaryDirectory() as directory:
            link_map = Path(directory) / "trustd.map"
            rows = [
                (0x2000, 0x20, ".text"),
                (0x2000, 0x20, "        lib example.a(kept.o):(.text.kept)"),
                (0x2000, 0x20, "                a.a(fake.o):(.text.symbol)"),
                (0x2020, 0, "        a.a(removed.o):(.text.removed)"),
                (0, 0x10, ".debug_info"),
                (0, 0x10, "        a.a(debug.o):(.debug_info)"),
            ]
            link_map.write_text(
                "VMA LMA Size Align Out In Symbol\n"
                + "".join(
                    f"{vma:16x} {vma:16x} {size:8x} {1:5d} {text}\n"
                    for vma, size, text in rows
                ),
                encoding="utf-8",
            )
            # When the map is read, then only the kept bytes count
            self.assertEqual(live_elf_inputs(link_map), {"lib example.a(kept.o)"})

    def test_rejects_empty_or_unrecognized_map(self):
        """Fail closed for a missing header or a map without material inputs."""
        with tempfile.TemporaryDirectory() as directory:
            link_map = Path(directory) / "trustd.map"
            for text, error in [
                ("", "expected a 64-bit ELF LLD link map"),
                (
                    "VMA LMA Size Align Out In Symbol\n",
                    "no retained ELF LLD input sections",
                ),
            ]:
                with self.subTest(text=text):
                    link_map.write_text(text, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, error):
                        live_elf_inputs(link_map)


class CargoAttributionTests(unittest.TestCase):
    """Verify exact archive matching without hardcoding crate names."""

    def test_cache_hit_and_duplicate_member_names(self):
        """Keep distinct objects from a cached target archive and flag other inputs."""
        # Given a cached target library and a host library with the same basename
        target = "x86_64-unknown-linux-gnu"
        release = f"/work/target/{target}/release"
        archive = f"{release}/deps/libsample-abc.rlib"
        host = "/work/target/release/deps/libsample-abc.rlib"
        events = [
            {
                "reason": "compiler-artifact",
                "target": {"name": "trustd"},
                "executable": f"{release}/trustd",
                "filenames": [f"{release}/trustd"],
            },
            {
                "reason": "compiler-artifact",
                "target": {"name": "sample"},
                "package_id": "target-package",
                "fresh": True,
                "filenames": [archive],
            },
            {
                "reason": "compiler-artifact",
                "target": {"name": "sample"},
                "package_id": "host-package",
                "filenames": [host],
            },
            {"reason": "build-finished", "success": True},
        ]
        first, second = f"{archive}(one-http.o)", f"{archive}(two-http.o)"
        inputs = {
            first,
            second,
            f"{archive}(sample.rcgu.o)",
            f"{host}(http.o)",
            "/lib/new.a(extra.o)",
        }
        # When using the same build's event stream to attribute retained inputs
        with tempfile.TemporaryDirectory() as directory:
            messages = Path(directory) / "cargo.jsonl"
            messages.write_text("\n".join(map(json.dumps, events)), encoding="utf-8")
            owners, unresolved = cargo_native_candidates(inputs, messages, target)
        # Then the crate owns both target members and no unknown input disappears
        self.assertEqual(owners, {"target-package": [first, second]})
        self.assertEqual(unresolved, ["/lib/new.a(extra.o)", f"{host}(http.o)"])

    def test_rejects_incomplete_cargo_capture(self):
        """Reject a stream without a successful final build event."""
        with tempfile.TemporaryDirectory() as directory:
            messages = Path(directory) / "cargo.jsonl"
            messages.write_text(
                '{"reason":"build-finished","success":false}\n', encoding="utf-8"
            )
            with self.assertRaisesRegex(
                ValueError, "expected one successful trustd build"
            ):
                cargo_native_candidates(
                    {"/lib/new.a(extra.o)"}, messages, "x86_64-unknown-linux-gnu"
                )


@unittest.skipUnless(shutil.which("cc") and shutil.which("ar"), "requires cc and ar")
class CompilerEvidenceTests(unittest.TestCase):
    """Exercise source attribution with real objects and a regular archive."""

    def test_distinguishes_two_http_objects(self):
        """Match both http.c sources to retained members and reject changed bytes."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            objects = root / "out"
            objects.mkdir()
            archive = root / "libgit2.a"
            expected = {}
            # Given two source trees with the same filename compiled into one archive
            for name in ("git2", "llhttp"):
                source = root / name / "http.c"
                source.parent.mkdir()
                source.write_text(
                    f"int {name}_http(void) {{ return 1; }}\n", encoding="utf-8"
                )
                obj = objects / f"{name}-http.o"
                self.assertEqual(
                    record_compile("cc", ["-c", str(source), "-o", str(obj)]), 0
                )
                expected[obj.name] = source.resolve()
            subprocess.run(
                [
                    "ar",
                    "rcs",
                    str(archive),
                    *(str(objects / member) for member in expected),
                ],
                check=True,
            )
            # When resolving the two retained members, then exact sources survive the join
            self.assertEqual(
                resolve_archive_sources(archive, set(expected), objects), expected
            )
            # Source drift and missing cache records must not be mistaken for absence.
            expected["git2-http.o"].write_text("/* changed */\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "recorded source changed"):
                resolve_archive_sources(archive, {"git2-http.o"}, objects)
            (objects / "llhttp-http.o.native-v1.json").unlink()
            with self.assertRaisesRegex(
                ValueError, "missing or ambiguous compile evidence"
            ):
                resolve_archive_sources(archive, {"llhttp-http.o"}, objects)


class SourceTests(unittest.TestCase):
    """Validate layout, crate provenance and extracted source integrity."""

    def _fixture(self, rule_id, header):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        rule = RULES[rule_id]
        source = root / f"{rule.crate}-0.0.1"
        path = source / rule.path / (rule.header or "example.c")
        path.parent.mkdir(parents=True)
        path.write_text(header, encoding="utf-8")
        source.joinpath(".cargo_vcs_info.json").write_text(
            '{"git":{"sha1":"1234567890123456789012345678901234567890","dirty":true}}',
            encoding="utf-8",
        )
        archive = root / "test.crate"
        with tarfile.open(archive, "w:gz") as target:
            target.add(source, arcname=source.name)
        return archive, source, path

    def test_nested_library_version(self):
        """Read the PCRE2 header, not the outer libgit2 Cargo crate version."""
        # Given the macro layout of libgit2-sys 0.18.8's nested PCRE2 (synthetic version)
        archive, source, _ = self._fixture(
            "pcre2",
            "#define PCRE2_MAJOR 10\n#define PCRE2_MINOR 99\n#define PCRE2_PRERELEASE\n",
        )
        # When resolving from matching archive and build sources
        component = resolve_source("pcre2", "0.0.1", sha256(archive), archive, source)
        # Then the nested library's version and source path are preserved
        self.assertEqual(component["version"], "10.99")
        self.assertEqual(
            component["source_path"], "libgit2-sys-0.0.1/libgit2/deps/pcre2"
        )

    def test_preserves_development_version_and_archive_identity(self):
        """Avoid treating the libssh2 development snapshot as a released version."""
        # Given a synthetic libssh2 development snapshot
        archive, source, _ = self._fixture(
            "ssh2", '#define LIBSSH2_VERSION "1.11.9_DEV"\n'
        )
        # When resolving its exact source identity
        component = resolve_source("ssh2", "0.0.1", sha256(archive), archive, source)
        # Then the snapshot version and dirty crate revision are both retained
        self.assertEqual(component["version"], "1.11.9_DEV")
        self.assertTrue(component["source_qualified"])
        self.assertEqual(
            component["crate_vcs"],
            {"sha1": "1234567890123456789012345678901234567890", "dirty": True},
        )

    def test_ring_fiat_subset(self):
        """Attribute retained Fiat assembly to ring's exact vendored snapshot."""
        # Given the source path reported by the Linux proof
        source_path = Path("third_party/fiat/asm/fiat_curve25519_adx_mul.S")
        # When resolving that source and verifying its archive
        key = _source_rule("ring", source_path)
        archive, source, _ = self._fixture(key, "/* vendored assembly fixture */\n")
        component = resolve_source(key, "0.0.1", sha256(archive), archive, source)
        # Then report the vendored subset, not a standalone release or AWS-LC's copy
        self.assertEqual(component["name"], "Fiat Cryptography")
        self.assertEqual(component["source_path"], "ring-0.0.1/third_party/fiat")
        self.assertEqual(
            component["description"],
            "Vendored subset from ring-0.0.1/third_party/fiat.",
        )
        self.assertIsNone(component["version"])

    def test_linux_release_features(self):
        """Bind standard and pm to their distinct Cargo feature sets."""
        self.assertEqual(
            _linux_release_features("standard"), ["trustify-ui", "ui-console"]
        )
        self.assertEqual(
            _linux_release_features("pm"),
            ["bundled", "garage-door", "pm", "trustify-ui", "ui-console"],
        )

    def test_does_not_attribute_unknown_subsets_to_parent(self):
        """Reject linked third-party sources that have no reviewed rule."""
        for crate, relative in (
            ("libgit2-sys", "libgit2/deps/zlib/zutil.c"),
            ("aws-lc-sys", "aws-lc/third_party/fiat/example.c"),
            ("zstd-sys", "zstd/lib/common/xxhash.c"),
        ):
            with self.subTest(crate=crate, relative=relative):
                with self.assertRaisesRegex(ValueError, "unrecognized retained source"):
                    _source_rule(crate, Path(relative))

    def test_subset_does_not_invent_release(self):
        """Use a source-qualified identity for xdiff without inventing a version."""
        # Given the vendored xdiff directory
        archive, source, _ = self._fixture("xdiff", "/* sample xdiff source */\n")
        # When resolving its identity
        component = resolve_source("xdiff", "0.0.1", sha256(archive), archive, source)
        # Then it retains a subset name and exact source identity, without a version
        self.assertEqual(component["name"], "xdiff (libgit2 subset)")
        self.assertIsNone(component["version"])
        self.assertEqual(component["source_sha256"], sha256(archive))

    def test_rejects_unrecognized_version_layout(self):
        """An unexpected declaration must not fall back to the Cargo version."""
        # Given a renamed AWS-LC macro in otherwise matching source
        archive, source, _ = self._fixture(
            "aws-lc", '#define AWSLC_OTHER_VERSION "9.0.0"\n'
        )
        # When/Then resolution fails and names the missing declaration
        with self.assertRaisesRegex(
            ValueError, "unrecognized source layout for AWSLC_VERSION_NUMBER_STRING"
        ):
            resolve_source("aws-lc", "0.0.1", sha256(archive), archive, source)

    def test_rejects_archive_checksum_mismatch(self):
        """Reject a local archive that does not match the expected lockfile hash."""
        # Given a valid local archive but a different expected checksum
        archive, source, _ = self._fixture("ssh2", '#define LIBSSH2_VERSION "1.4"\n')
        # When/Then resolution fails before accepting the source version
        with self.assertRaisesRegex(ValueError, "Cargo.lock source checksum mismatch"):
            resolve_source("ssh2", "0.0.1", "f" * 64, archive, source)

    def test_rejects_mismatched_build_source(self):
        """The source actually used must match the verified archive."""
        # Given a valid archive and a locally modified source tree
        archive, source, header = self._fixture(
            "ssh2", '#define LIBSSH2_VERSION "1.4"\n'
        )
        header.write_text('#define LIBSSH2_VERSION "1.5"\n', encoding="utf-8")
        # When/Then resolution reports the divergence rather than accepting either version
        with self.assertRaisesRegex(
            ValueError, "build source differs from verified crate"
        ):
            resolve_source("ssh2", "0.0.1", sha256(archive), archive, source)
