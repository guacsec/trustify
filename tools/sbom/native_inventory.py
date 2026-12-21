"""Resolve reviewed native source identities from verified local Cargo archives."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tomllib


@dataclass(frozen=True)
class SourceRule:
    """Describe a known native source layout, not a claim about linker inclusion."""

    crate: str
    name: str
    path: str
    header: str | None
    macros: tuple[str, ...] = ()
    subset: bool = False
    additional_paths: tuple[str, ...] = ()


RULES = {
    "aws-lc": SourceRule(
        "aws-lc-sys",
        "AWS-LC",
        "aws-lc",
        "include/openssl/base.h",
        ("AWSLC_VERSION_NUMBER_STRING",),
    ),
    "zstd": SourceRule(
        "zstd-sys",
        "Zstandard",
        "zstd",
        "lib/zstd.h",
        ("ZSTD_VERSION_MAJOR", "ZSTD_VERSION_MINOR", "ZSTD_VERSION_RELEASE"),
    ),
    "git2": SourceRule(
        "libgit2-sys",
        "libgit2",
        "libgit2",
        "include/git2/version.h",
        ("LIBGIT2_VERSION",),
    ),
    "ssh2": SourceRule(
        "libssh2-sys", "libssh2", "libssh2", "include/libssh2.h", ("LIBSSH2_VERSION",)
    ),
    "lzma": SourceRule(
        "liblzma-sys",
        "XZ/liblzma",
        "xz",
        "src/liblzma/api/lzma/version.h",
        ("LZMA_VERSION_MAJOR", "LZMA_VERSION_MINOR", "LZMA_VERSION_PATCH"),
    ),
    "pcre2": SourceRule(
        "libgit2-sys",
        "PCRE2",
        "libgit2/deps/pcre2",
        "pcre2.h",
        ("PCRE2_MAJOR", "PCRE2_MINOR"),
    ),
    "llhttp": SourceRule(
        "libgit2-sys",
        "llhttp",
        "libgit2/deps/llhttp",
        "llhttp.h",
        ("LLHTTP_VERSION_MAJOR", "LLHTTP_VERSION_MINOR", "LLHTTP_VERSION_PATCH"),
    ),
    "xdiff": SourceRule(
        "libgit2-sys", "xdiff (libgit2 subset)", "libgit2/deps/xdiff", None, subset=True
    ),
    "ring": SourceRule(
        "ring",
        "ring (BoringSSL-derived native code)",
        "crypto",
        None,
        subset=True,
        additional_paths=("pregenerated",),
    ),
    "psm": SourceRule("psm", "psm (native assembly)", "src/arch", None, subset=True),
    "ring-fiat": SourceRule(
        "ring",
        "Fiat Cryptography",
        "third_party/fiat",
        None,
        subset=True,
    ),
    "s2n-bignum": SourceRule(
        "aws-lc-sys",
        "s2n-bignum (AWS-LC subset)",
        "aws-lc/third_party/s2n-bignum",
        None,
        subset=True,
    ),
    "jitterentropy": SourceRule(
        "aws-lc-sys",
        "jitterentropy (AWS-LC subset)",
        "aws-lc/third_party/jitterentropy",
        None,
        subset=True,
    ),
}


def sha256(path: Path) -> str:
    """Hash a source archive or binary without loading it into memory."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def live_elf_inputs(map_file: Path) -> set[str]:
    """Read objects and archive members with retained bytes in an ELF LLD map."""
    inputs = set()
    output_section = None
    with map_file.open(encoding="utf-8") as stream:
        if stream.readline().split() != "VMA LMA Size Align Out In Symbol".split():
            raise ValueError(f"{map_file}: expected a 64-bit ELF LLD link map")
        for line_number, line in enumerate(stream, start=2):
            # LLD's four numeric columns and following separator occupy 49
            # characters. Input sections then have eight spaces, symbols 16.
            address, size, row = line[:16], line[34:42], line[49:].rstrip("\n")
            if not row or not re.fullmatch(r"[0-9a-f]+", size.strip()):
                raise ValueError(f"{map_file}:{line_number}: malformed ELF LLD row")
            if not row.startswith(" "):
                output_section = row
                continue
            if (
                not row.startswith("        ")
                or row[8:].startswith(" ")
                or not output_section
                or output_section.startswith((".debug", ".zdebug", ".rel", ".eh_frame"))
                or not int(size, 16)
                or not int(address, 16)
            ):
                continue
            match = re.fullmatch(r"(.+):\(\.[^)]+\)", row[8:])
            if match and match[1] != "<internal>":
                inputs.add(match[1])
    if not inputs:
        raise ValueError(f"{map_file}: no retained ELF LLD input sections")
    return inputs


def _cargo_target_archives(messages: Path, target: str) -> dict[str, str]:
    archives = {}
    executables = set()
    finished = False
    with messages.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"{messages}:{line_number}: invalid Cargo JSON"
                ) from exc
            if not isinstance(event, dict) or not isinstance(event.get("reason"), str):
                raise ValueError(f"{messages}:{line_number}: invalid Cargo message")
            if event["reason"] == "build-finished":
                finished = event.get("success") is True
            if event["reason"] != "compiler-artifact":
                continue
            metadata = event.get("target")
            filenames = event.get("filenames")
            executable = event.get("executable")
            if (
                not isinstance(metadata, dict)
                or not isinstance(filenames, list)
                or any(not isinstance(filename, str) for filename in filenames)
                or (executable is not None and not isinstance(executable, str))
            ):
                raise ValueError(f"{messages}:{line_number}: invalid Cargo artifact")
            if metadata.get("name") == "trustd" and executable:
                executables.add(executable)
            for filename in filenames:
                if filename.endswith(".rlib"):
                    owner = event.get("package_id")
                    if (
                        not isinstance(owner, str)
                        or not owner
                        or archives.setdefault(filename, owner) != owner
                    ):
                        raise ValueError(
                            f"{messages}: missing or ambiguous Cargo owner for {filename}"
                        )
    if not finished or len(executables) != 1:
        raise ValueError(f"{messages}: expected one successful trustd build")
    executable_dir = next(iter(executables)).rsplit("/", 1)[0]
    if not executable_dir.endswith(f"/{target}/release"):
        raise ValueError(f"{messages}: trustd was not built for {target}/release")
    return {
        filename: owner
        for filename, owner in archives.items()
        if filename.rsplit("/", 1)[0] == f"{executable_dir}/deps"
    }


def cargo_native_candidates(
    retained_inputs: set[str], messages: Path, target: str
) -> tuple[dict[str, list[str]], list[str]]:
    """Group retained non-Rust objects by target Cargo archive, reporting unmatched inputs.

    This is ELF investigation evidence, not native library identity. It assumes
    the map and Cargo messages came from the same build. Rust codegen units are
    excluded; other inputs without a Cargo owner (including CRT) are reported
    rather than assumed to be safe to omit.
    """
    if not retained_inputs:
        raise ValueError("no retained linker inputs to attribute")
    archives = _cargo_target_archives(messages, target)
    candidates = {}
    unmatched = []
    for item in sorted(retained_inputs):
        member = re.fullmatch(r"(.+\.rlib)\((.+)\)", item)
        if (member[2] if member else item).endswith(".rcgu.o"):
            continue
        owner = archives.get(member[1]) if member else None
        if owner is None:
            unmatched.append(item)
        else:
            candidates.setdefault(owner, []).append(item)
    return candidates, unmatched


def record_compile(compiler: str, arguments: list[str]) -> int:
    """Run a compiler unchanged and record source and output for simple compile commands."""
    result = subprocess.run([compiler, *arguments], check=False)
    if result.returncode or "-c" not in arguments or "-o" not in arguments:
        return result.returncode
    output_index = arguments.index("-o") + 1
    if output_index == len(arguments):
        return result.returncode
    output = Path(arguments[output_index]).resolve()
    sources = [
        Path(arg).resolve()
        for index, arg in enumerate(arguments)
        if index != output_index
        and not arg.startswith("-")
        and Path(arg).suffix in {".c", ".cc", ".cpp", ".cxx", ".s", ".S"}
        and Path(arg).is_file()
    ]
    if output.suffix == ".o" and len(sources) == 1:
        source = sources[0]
        record = {
            "schema_version": 1,
            "source": str(source),
            "source_sha256": sha256(source),
            "object_sha256": sha256(output),
        }
        output.with_suffix(".o.native-v1.json").write_text(
            json.dumps(record, sort_keys=True) + "\n", encoding="utf-8"
        )
    return result.returncode


def resolve_archive_sources(
    archive: Path, members: set[str], objects: Path, *, ar: str = "ar"
) -> dict[str, Path]:
    """Bind retained members to compile records by object name and byte hash.

    `objects` must be the selected target build's output directory. Missing,
    duplicate, or changed evidence is an error, not a guess from the member name.
    """
    if not members:
        raise ValueError(f"{archive}: no retained archive members to verify")
    archive = archive.resolve(strict=True)
    with archive.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise ValueError(f"{archive}: expected a regular archive")
    archived = subprocess.check_output([ar, "t", str(archive)], text=True).splitlines()
    paths_by_member = {}
    for path in objects.rglob("*.o.native-v1.json"):
        key = path.name.removesuffix(".native-v1.json")
        if key in members:
            paths_by_member.setdefault(key, []).append(path)
    resolved = {}
    for member in sorted(members):
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*\.o", member):
            raise ValueError(f"{archive}: unsupported member name {member!r}")
        if archived.count(member) != 1:
            raise ValueError(f"{archive}: expected exactly one archive member {member}")
        data = subprocess.check_output([ar, "p", str(archive), member])
        digest = hashlib.sha256(data).hexdigest()
        matches = set()
        for path in paths_by_member.get(member, []):
            record = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(record, dict) or record.get("schema_version") != 1:
                raise ValueError(f"{path}: unsupported compile evidence")
            if record.get("object_sha256") != digest:
                continue
            source = record.get("source")
            if not isinstance(source, str) or not Path(source).is_absolute():
                raise ValueError(f"{path}: missing or invalid compiler source path")
            source = Path(source)
            if sha256(source) != record.get("source_sha256"):
                raise ValueError(f"{path}: recorded source changed: {source}")
            matches.add(source)
        if len(matches) != 1:
            raise ValueError(
                f"{archive}({member}): missing or ambiguous compile evidence"
            )
        resolved[member] = matches.pop()
    return resolved


def _macro(text: str, name: str, pattern: str) -> str:
    lines = re.findall(
        rf"^\s*#[ \t]*define[ \t]+{name}(?=[ \t]|$)([^\n]*)$", text, re.MULTILINE
    )
    if len(lines) == 1:
        candidate = lines[0].split("/*", 1)[0].split("//", 1)[0].strip()
        match = re.fullmatch(pattern, candidate)
        if match:
            return match.group(1)
    raise ValueError(
        f"unrecognized source layout for {name}: expected exactly one supported definition"
    )


def _version(key: str, rule: SourceRule, header: str) -> tuple[str, bool]:
    if len(rule.macros) == 1:
        version = _macro(
            header, rule.macros[0], r'"(\d+(?:\.\d+){1,3}(?:[-_+][0-9A-Za-z.-]+)?)"'
        )
    else:
        version = ".".join(_macro(header, name, r"([0-9]+)") for name in rule.macros)
    if key == "lzma":
        stability = _macro(
            header,
            "LZMA_VERSION_STABILITY",
            r"LZMA_VERSION_STABILITY_(ALPHA|BETA|STABLE)",
        )
        if stability != "STABLE":
            version += f"-{stability.lower()}"
    elif key == "git2":
        tag = _macro(header, "LIBGIT2_VERSION_PRERELEASE", r'(NULL|"[0-9A-Za-z.-]+")')
        if tag != "NULL" and not re.search(r"[-_+]", version):
            version += f"-{tag.strip(chr(34))}"
    elif key == "pcre2":
        tag = _macro(header, "PCRE2_PRERELEASE", r"(-?[0-9A-Za-z.-]*)")
        if tag:
            version += f"-{tag.lstrip('-')}"
    return version, bool(re.search(r"[-_+]", version))


def resolve_source(
    rule_id: str, crate_version: str, checksum: str, archive: Path, source: Path
) -> dict:
    """Resolve a rule against the checksum-verified crate and byte-matched local source.

    The caller must obtain the expected checksum from the build's Cargo.lock
    and independently prove that target linker members actually use this source.
    """
    rule = RULES.get(rule_id)
    if rule is None:
        raise ValueError(f"unknown native source rule: {rule_id}")
    if (
        not isinstance(checksum, str)
        or not re.fullmatch(r"[0-9a-f]{64}", checksum)
        or sha256(archive) != checksum
    ):
        raise ValueError(f"Cargo.lock source checksum mismatch for {archive}")
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", crate_version):
        raise ValueError(f"invalid Cargo package version for {rule.crate}")
    crate = f"{rule.crate}-{crate_version}"
    prefix = f"{crate}/{rule.path}/"
    prefixes = (prefix, *(f"{crate}/{path}/" for path in rule.additional_paths))
    header_path = f"{prefix}{rule.header}"
    matched = set()
    header = None
    vcs = {}
    with tarfile.open(archive, "r:gz") as package:
        for member in package:
            if member.name == f"{crate}/.cargo_vcs_info.json":
                if not member.isfile():
                    raise ValueError(f"invalid crate revision entry in {archive}")
                with package.extractfile(member) as stream:
                    vcs = json.load(stream)
                continue
            if not member.name.startswith(prefixes) or member.isdir():
                continue
            path = Path(member.name.removeprefix(f"{crate}/"))
            if (
                not member.isfile()
                or path.is_absolute()
                or ".." in path.parts
                or path in matched
                or "\\" in member.name
            ):
                raise ValueError(f"unsupported source archive entry: {member.name}")
            local = source / path
            if (
                not local.resolve().is_relative_to(source.resolve())
                or not local.is_file()
            ):
                raise ValueError(f"missing or invalid build source file: {local}")
            with package.extractfile(member) as stream:
                if member.name == header_path:
                    data = stream.read()
                    header = data.decode("utf-8")
                    published = hashlib.sha256(data).hexdigest()
                else:
                    published = hashlib.file_digest(stream, "sha256").hexdigest()
            if sha256(local) != published:
                raise ValueError(f"build source differs from verified crate: {local}")
            matched.add(path)
    if not matched or (rule.header and header is None):
        raise ValueError(
            f"unsupported {rule_id} source layout in {archive}: expected {rule.path}/{rule.header or ''}"
        )
    if not isinstance(vcs, dict) or not isinstance(vcs.get("git", {}), dict):
        raise ValueError(f"malformed crate revision information in {archive}")
    local_files = {
        path.relative_to(source)
        for subtree in (rule.path, *rule.additional_paths)
        for path in (source / subtree).rglob("*")
        if path.is_file()
    }
    if local_files != matched:
        raise ValueError(
            f"unexpected build source files for {rule_id}: {sorted(local_files - matched)}"
        )
    version, snapshot = (
        _version(rule_id, rule, header) if rule.header else (None, False)
    )
    description = (
        f"Vendored subset from {crate}/{rule.path}."
        if rule.subset
        else f"Bundled native code from {crate}/{rule.path}."
    )
    return {
        "name": rule.name,
        "version": version,
        "source_path": f"{crate}/{rule.path}",
        "source_sha256": checksum,
        "source_qualified": rule.subset or snapshot,
        "crate_vcs": vcs.get("git", {}),
        "description": description,
    }


def _target_outputs(events: list[dict], release: Path) -> dict[str, Path]:
    result = {}
    for event in events:
        if event.get("reason") != "build-script-executed":
            continue
        output = Path(event["out_dir"])
        if output.is_relative_to(release / "build"):
            owner = event["package_id"]
            if result.setdefault(owner, output) != output:
                raise ValueError(f"ambiguous target build output for {owner}")
    return result


def _linux_toolchain_input(item: str) -> bool:
    # Narrow exemptions for the Ubuntu x86-64 GNU release proof. Other static
    # archive members, including system OpenSSL .a files, are not exempt.
    return bool(
        re.fullmatch(
            r"/usr/lib/(?:x86_64-linux-gnu/(?:Scrt1\.o|crti\.o|crtn\.o|"
            r"libc_nonshared\.a\((?:atexit|pthread_atfork)\.oS\))|"
            r"gcc/x86_64-linux-gnu/[0-9]+/crt(?:begin|end)S\.o)",
            os.path.normpath(item),
        )
    )


def _source_rule(crate: str, relative: Path) -> str:
    matches = [
        (len(Path(path).parts), key)
        for key, rule in RULES.items()
        for path in (rule.path, *rule.additional_paths)
        if rule.crate == crate and relative.is_relative_to(path)
    ]
    if not matches:
        raise ValueError(f"unrecognized retained source: {crate}/{relative}")
    depth, selected = max(matches)
    if sum(other == depth for other, _ in matches) != 1:
        raise ValueError(f"ambiguous retained source: {crate}/{relative}")
    # Do not silently credit a newly linked nested library to its parent.
    if (
        (selected == "git2" and relative.is_relative_to("libgit2/deps"))
        or (selected == "aws-lc" and relative.is_relative_to("aws-lc/third_party"))
        or (selected == "zstd" and relative.name == "xxhash.c")
    ):
        raise ValueError(f"unrecognized retained source: {crate}/{relative}")
    return selected


def _registry_components(
    owner: str, items: list[str], output: Path, packages: list[dict], registry: Path
) -> list[dict]:
    package_id = re.fullmatch(
        r"registry\+https://github\.com/rust-lang/crates\.io-index#([^@]+)@(.+)", owner
    )
    if not package_id:
        raise ValueError(f"unsupported Cargo source: {owner}")
    crate, version = package_id.groups()
    packages = [
        p
        for p in packages
        if (p["name"], p["version"], p.get("source"))
        == (crate, version, owner.rsplit("#", 1)[0])
    ]
    roots = list((registry / "src").glob(f"*/{crate}-{version}"))
    if len(packages) != 1 or len(roots) != 1 or not packages[0].get("checksum"):
        raise ValueError(f"expected one checksum-locked unpacked source for {owner}")
    root = roots[0].resolve()
    archive_path = registry / "cache" / root.parent.name / f"{root.name}.crate"
    archives = {}
    for item in items:
        archive, member = item.removesuffix(")").rsplit("(", 1)
        archives.setdefault(archive, {})[member] = item
    groups = {}
    for archive, members in archives.items():
        for member, source in resolve_archive_sources(
            Path(archive), set(members), output
        ).items():
            if not source.is_relative_to(root):
                raise ValueError(f"compiled source outside the locked crate: {source}")
            relative = source.relative_to(root)
            rule = _source_rule(crate, relative)
            groups.setdefault(rule, []).append(members[member])
    return [
        resolve_source(rule, version, packages[0]["checksum"], archive_path, root)
        | {"members": sorted(members)}
        for rule, members in sorted(groups.items())
    ]


def _linux_release_features(edition: str) -> list[str]:
    features = ["trustify-ui", "ui-console"]
    if edition == "pm":
        return ["bundled", "garage-door", "pm", *features]
    if edition == "standard":
        return features
    raise ValueError(f"unsupported Linux release edition: {edition}")


def collect_linux_inventory(
    binary: Path,
    map_file: Path,
    messages: Path,
    lock: Path,
    registry: Path,
    revision: str,
    edition: str = "standard",
) -> dict:
    """Collect linked native components from one Linux x86-64 release build or fail."""
    target = "x86_64-unknown-linux-gnu"
    expected_features = _linux_release_features(edition)
    owners, unmatched = cargo_native_candidates(
        live_elf_inputs(map_file), messages, target
    )
    with messages.open(encoding="utf-8") as stream:
        events = [json.loads(line) for line in stream]
    (artifact,) = [
        event
        for event in events
        if event.get("reason") == "compiler-artifact"
        and event.get("executable")
        and event["target"]["name"] == "trustd"
    ]
    features = sorted(artifact["features"])
    digest = sha256(binary)
    executable = Path(artifact["executable"])
    if features != expected_features or sha256(executable) != digest:
        raise ValueError(
            f"expected the executable from the Linux {edition} release build with {expected_features}"
        )
    outputs = _target_outputs(events, executable.parent)
    with lock.open("rb") as stream:
        packages = tomllib.load(stream)["package"]
    components = []
    issues = [
        f"unclassified retained input: {item}"
        for item in unmatched
        if not _linux_toolchain_input(item)
    ]
    for owner, members in sorted(owners.items()):
        if owner not in outputs:
            issues.append(f"missing target build output for {owner}")
            continue
        try:
            components.extend(
                _registry_components(owner, members, outputs[owner], packages, registry)
            )
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            issues.append(f"{owner}: {exc}")
    if issues or not components:
        raise ValueError(
            "unverified native attribution:\n" + "\n".join(issues or ["no components"])
        )
    return {
        "schema_version": 1,
        "build": {
            "binary_sha256": digest,
            "revision": revision,
            "target": target,
            "edition": edition,
            "features": features,
        },
        "link_map_sha256": sha256(map_file),
        "components": components,
    }


def main() -> None:
    """Record compiler objects or derive a Linux proof inventory offline."""
    if len(sys.argv) >= 3 and sys.argv[1] == "--record-cc":
        sys.exit(record_compile(sys.argv[2], sys.argv[3:]))
    parser = argparse.ArgumentParser(description=main.__doc__)
    for name in ("binary", "map", "cargo-messages", "lock", "registry", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--edition", choices=("standard", "pm"), default="standard")
    args = parser.parse_args()
    try:
        inventory = collect_linux_inventory(
            args.binary,
            args.map,
            args.cargo_messages,
            args.lock,
            args.registry,
            args.revision,
            args.edition,
        )
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"native inventory: {exc}\n")
    args.output.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
