#!/usr/bin/env python3
"""Compose a build-bound native inventory into CycloneDX 1.5 or SPDX 2.3."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import quote


from native_inventory import sha256


def _digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _strings(value: object) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, str) and item for item in value
    )


def _check_inventory(inventory: dict, expected: dict) -> None:
    if not isinstance(inventory, dict) or inventory.get("schema_version") != 1:
        raise ValueError(
            "unsupported native inventory schema (expected schema_version 1)"
        )
    build = inventory.get("build")
    if not isinstance(build, dict) or set(build) != set(expected):
        raise ValueError("native inventory has incomplete build binding")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", expected["revision"]):
        raise ValueError("expected a full source revision")
    for key, value in expected.items():
        if build[key] != value:
            raise ValueError(f"inventory {key} does not match the requested build")
    if not _digest(inventory.get("link_map_sha256")):
        raise ValueError("missing or malformed link map SHA-256")
    components = inventory.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("native inventory has no bundled components")
    purls = set()
    for component in components:
        if not isinstance(component, dict) or not all(
            isinstance(component.get(key), str) and component[key]
            for key in ("name", "description", "source_path")
        ):
            raise ValueError(
                "native component is missing name, description or source path"
            )
        if component.get("version") is not None and not (
            isinstance(component["version"], str) and component["version"]
        ):
            raise ValueError(f"invalid version for {component['name']}")
        if not _digest(component.get("source_sha256")):
            raise ValueError(f"invalid source SHA-256 for {component['name']}")
        if not _strings(component.get("members")) or not component["members"]:
            raise ValueError(f"no included linker members for {component['name']}")
        purl = _purl(component)
        if purl in purls:
            raise ValueError(f"duplicate native identity: {purl}")
        purls.add(purl)


def _purl(component: dict) -> str:
    # Retain the source identity for snapshots and subsets for which a version
    # alone would conflate distinct builds or imply an upstream release.
    result = f"pkg:generic/{quote(component['name'].lower(), safe='')}"
    if component.get("version"):
        result += f"@{quote(component['version'], safe='')}"
    if component.get("source_qualified", False) or not component.get("version"):
        result += f"?checksum=sha256:{component['source_sha256']}"
    return result


def _key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _objects(container: dict, key: str) -> list[dict]:
    objects = container.setdefault(key, [])
    if not isinstance(objects, list) or any(
        not isinstance(item, dict) for item in objects
    ):
        raise ValueError(f"{key} is not an array of objects")
    return objects


def _walk_components(components: list[dict]):
    stack = list(components)
    while stack:
        item = stack.pop()
        yield item
        if "components" in item:
            value = item["components"]
            if not isinstance(value, list) or any(
                not isinstance(entry, dict) for entry in value
            ):
                raise ValueError("nested components is not an array of objects")
            stack.extend(value)


def _bind_cyclonedx(root: dict, inventory: dict) -> None:
    binary_hash = inventory["build"]["binary_sha256"]
    for entry in _objects(root, "hashes") if "hashes" in root else ():
        if (
            entry.get("alg") == "SHA-256"
            and str(entry.get("content", "")).lower() != binary_hash
        ):
            raise ValueError(
                "CycloneDX root SHA-256 does not match the build executable"
            )

    properties = _objects(root, "properties")
    bindings = {
        "trustify:native:build": _canonical(inventory["build"]),
        "trustify:native:evidence-sha256": _key(
            _canonical(
                {
                    "link_map_sha256": inventory["link_map_sha256"],
                    "components": sorted(inventory["components"], key=_purl),
                }
            )
        ),
    }
    for name, value in bindings.items():
        recorded = [p.get("value") for p in properties if p.get("name") == name]
        if not recorded:
            properties.append({"name": name, "value": value})
        elif recorded != [value]:
            raise ValueError(f"CycloneDX document conflicts with {name}")


def _cyclonedx(document: dict, inventory: dict, artifact: str) -> dict:
    if not isinstance(document, dict) or (
        document.get("bomFormat"),
        document.get("specVersion"),
    ) != ("CycloneDX", "1.5"):
        raise ValueError("expected a CycloneDX 1.5 JSON document")
    metadata = document.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    if (
        not isinstance(root, dict)
        or root.get("name") != artifact
        or not _strings([root.get("bom-ref")])
    ):
        raise ValueError(
            f"CycloneDX metadata must identify the {artifact} artifact with a bom-ref"
        )

    components = _objects(document, "components")
    by_ref = {}
    by_purl = {}
    for component in _walk_components([root, *components]):
        ref = component.get("bom-ref")
        if ref is not None:
            if not isinstance(ref, str) or not ref or ref in by_ref:
                raise ValueError(f"invalid or duplicate CycloneDX bom-ref: {ref!r}")
            by_ref[ref] = component
        purl = component.get("purl")
        if isinstance(purl, str):
            by_purl.setdefault(purl, []).append(component)

    _bind_cyclonedx(root, inventory)

    dependencies = _objects(document, "dependencies")
    consumers = [dep for dep in dependencies if dep.get("ref") == root["bom-ref"]]
    if len(consumers) > 1:
        raise ValueError("multiple dependency entries for the CycloneDX root")
    if not consumers:
        consumers = [{"ref": root["bom-ref"], "dependsOn": []}]
        dependencies.extend(consumers)
    links = consumers[0].setdefault("dependsOn", [])
    if not _strings(links):
        raise ValueError("CycloneDX root dependsOn is not an array of references")

    for native in sorted(inventory["components"], key=_purl):
        purl = _purl(native)
        ref = f"native:{_key(purl)}"
        existing = by_purl.get(purl, [])
        if len(existing) > 1:
            raise ValueError(f"ambiguous existing CycloneDX component: {purl}")
        if existing:
            component = existing[0]
            if "bom-ref" not in component:
                if ref in by_ref:
                    raise ValueError(f"CycloneDX bom-ref collision: {ref}")
                component["bom-ref"] = ref
                by_ref[ref] = component
            ref = component["bom-ref"]
        else:
            if ref in by_ref:
                raise ValueError(f"CycloneDX bom-ref collision: {ref}")
            component = {
                "type": "library",
                "bom-ref": ref,
                "name": native["name"],
                "purl": purl,
                "description": native["description"],
                "properties": [
                    {
                        "name": "trustify:native:source-path",
                        "value": native["source_path"],
                    },
                    {
                        "name": "trustify:native:source-sha256",
                        "value": native["source_sha256"],
                    },
                ],
            }
            if native.get("version"):
                component["version"] = native["version"]
            components.append(component)
            by_ref[ref] = component
        if ref == root["bom-ref"]:
            raise ValueError(
                f"native component matches the artifact's own identity: {purl}"
            )
        if ref not in links:
            links.append(ref)
    return document


def _spdx(inventory: dict, artifact: str, created: str) -> dict:
    def package(name: str, identifier: str) -> dict:
        return {
            "name": name,
            "SPDXID": identifier,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }

    build = inventory["build"]
    binding = _canonical(build)
    root = "SPDXRef-trustd"
    packages = [
        package(artifact, root)
        | {
            "checksums": [
                {"algorithm": "SHA256", "checksumValue": build["binary_sha256"]}
            ],
            "comment": binding,
        }
    ]
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root,
        }
    ]
    for native in sorted(inventory["components"], key=_purl):
        purl = _purl(native)
        identifier = f"SPDXRef-Native-{_key(purl)}"
        entry = package(native["name"], identifier) | {
            "description": native["description"],
            "sourceInfo": f"{native['source_path']} (source SHA-256: {native['source_sha256']})",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": purl,
                }
            ],
        }
        if native.get("version"):
            entry["versionInfo"] = native["version"]
        packages.append(entry)
        # The downstream image scanner retains DEPENDS_ON but not STATIC_LINK.
        relationships.append(
            {
                "spdxElementId": root,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": identifier,
                "comment": "Statically linked",
            }
        )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{artifact}-native",
        "documentNamespace": f"https://guacsec.github.io/trustify/sbom/native/{_key(binding)}",
        "creationInfo": {
            "created": created,
            "creators": ["Tool: trustify-native-sbom-1"],
        },
        "packages": packages,
        "relationships": relationships,
    }


def main() -> None:
    """Bind an inventory to the supplied build before writing a composed SBOM."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--edition", required=True, choices=("standard", "pm"))
    parser.add_argument("--feature", action="append", default=[])
    parser.add_argument("--output", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--cyclonedx", type=Path, metavar="INPUT")
    source.add_argument("--spdx", action="store_true")
    parser.add_argument(
        "--source-date-epoch", type=int, help="required for reproducible SPDX output"
    )
    args = parser.parse_args()

    try:
        inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
        expected = {
            "binary_sha256": sha256(args.binary),
            "revision": args.revision,
            "target": args.target,
            "edition": args.edition,
            "features": sorted(set(args.feature)),
        }
        _check_inventory(inventory, expected)
        if args.cyclonedx:
            base = json.loads(args.cyclonedx.read_text(encoding="utf-8"))
            output = _cyclonedx(base, inventory, "trustd")
        else:
            if args.source_date_epoch is None or args.source_date_epoch < 0:
                raise ValueError("SPDX requires a nonnegative --source-date-epoch")
            created = datetime.fromtimestamp(
                args.source_date_epoch, timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            output = _spdx(inventory, "trustd", created)
        args.output.write_text(
            json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    except (ValueError, OSError, OverflowError) as exc:
        parser.exit(1, f"native SBOM: {exc}\n")


if __name__ == "__main__":
    main()
