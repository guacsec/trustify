"""Regression coverage for native SBOM composition."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from enrich import _check_inventory, _cyclonedx, _spdx


class EnrichTests(unittest.TestCase):
    """Exercise insertion, artifact linkage and replay protection."""

    def setUp(self):
        self.inventory = {
            "schema_version": 1,
            "build": {
                "revision": "a" * 40,
                "binary_sha256": "b" * 64,
                "features": ["pm"],
                "edition": "pm",
                "target": "x86_64-unknown-linux-gnu",
            },
            "link_map_sha256": "c" * 64,
            "components": [
                {
                    "name": "PCRE2",
                    "version": "10.47",
                    "source_path": "libgit2/deps/pcre2",
                    "source_sha256": "d" * 64,
                    "members": ["pcre2_compile.o"],
                    "description": "Bundled PCRE2",
                }
            ],
        }

    def test_idempotent_insertion_preserves_original_graph(self):
        """Retain the Cargo wrapper and system RPM, adding one native edge."""
        # Given a document with separate wrapper and RPM identities
        base = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": "2026-12-16T00:00:00Z",
                "component": {
                    "name": "trustd",
                    "type": "application",
                    "bom-ref": "trustd",
                    "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
                },
            },
            "components": [
                {
                    "type": "library",
                    "name": "libgit2-sys",
                    "bom-ref": "rs",
                    "purl": "pkg:cargo/libgit2-sys@0.18.8",
                },
                {
                    "type": "library",
                    "name": "pcre2",
                    "bom-ref": "rpm",
                    "purl": "pkg:rpm/redhat/pcre2@10.44",
                },
            ],
            "dependencies": [
                {"ref": "trustd", "dependsOn": ["rs"]},
                {"ref": "rs", "dependsOn": ["rpm"]},
            ],
        }
        # When composing twice
        enriched = _cyclonedx(deepcopy(base), self.inventory, "trustd")
        repeated = _cyclonedx(deepcopy(enriched), self.inventory, "trustd")
        # Then a single new component is connected without discarding the original graph
        self.assertEqual(repeated, enriched)
        self.assertEqual(
            enriched["metadata"]["timestamp"], base["metadata"]["timestamp"]
        )
        self.assertEqual(enriched["components"][:2], base["components"])
        self.assertEqual(
            enriched["metadata"]["component"]["hashes"],
            base["metadata"]["component"]["hashes"],
        )
        native = enriched["components"][2]
        self.assertEqual(native["purl"], "pkg:generic/pcre2@10.47")
        self.assertEqual(
            enriched["dependencies"],
            [
                {"ref": "trustd", "dependsOn": ["rs", native["bom-ref"]]},
                base["dependencies"][1],
            ],
        )

        mismatched = deepcopy(base)
        mismatched["metadata"]["component"]["hashes"][0]["content"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "root SHA-256 does not match"):
            _cyclonedx(mismatched, self.inventory, "trustd")

        changed_evidence = self.inventory | {"link_map_sha256": "f" * 64}
        with self.assertRaisesRegex(
            ValueError, "conflicts with trustify:native:evidence"
        ):
            _cyclonedx(deepcopy(enriched), changed_evidence, "trustd")

    def test_spdx_relationship(self):
        """Produce deterministic package IDs and an importable dependency edge."""
        # Given a fixed creation time
        created = "2026-12-16T00:00:00Z"
        # When serializing the inventory
        document = _spdx(self.inventory, "trustd", created)
        # Then the artifact depends on the matching native package
        self.assertEqual(document, _spdx(self.inventory, "trustd", created))
        self.assertEqual(document["spdxVersion"], "SPDX-2.3")
        package = document["packages"][1]
        self.assertEqual(package["versionInfo"], "10.47")
        self.assertEqual(
            package["externalRefs"][0]["referenceLocator"], "pkg:generic/pcre2@10.47"
        )
        self.assertEqual(
            document["relationships"][1],
            {
                "spdxElementId": "SPDXRef-trustd",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": package["SPDXID"],
                "comment": "Statically linked",
            },
        )

    def test_rejects_other_binary_or_lane(self):
        """Reject replay even when the inventory is otherwise valid."""
        # Given a valid inventory for the PM binary
        build = self.inventory["build"]
        _check_inventory(self.inventory, build)
        # When/Then independently changing the binary or lane fails validation
        with self.assertRaisesRegex(ValueError, "binary_sha256 does not match"):
            _check_inventory(self.inventory, build | {"binary_sha256": "e" * 64})
        with self.assertRaisesRegex(ValueError, "edition does not match"):
            _check_inventory(self.inventory, build | {"edition": "standard"})

    def test_rejects_missing_inclusion_evidence(self):
        """Reject a component record with no linker members."""
        # Given a known component with no inclusion evidence
        self.inventory["components"][0]["members"] = []
        # When/Then validation fails instead of treating missing data as absence
        with self.assertRaisesRegex(ValueError, "no included linker members for PCRE2"):
            _check_inventory(self.inventory, self.inventory["build"])
