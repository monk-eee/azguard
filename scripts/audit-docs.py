# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Audit local Markdown links, anchors and architecture decision records, that the
Azguard versions docs name are the latest published release (the newest ``vX.Y.Z``
Git tag before ``HEAD``) or the release ``Cargo.toml`` prepares, and that ``=X.Y.Z``
Azuniverse pins match ``Cargo.toml``.
A line keeps an older version on purpose with ``<!-- keep-version X.Y.Z: why -->``.

Adapted from Azuifer's scripts/audit-docs.py at revision 1cfb1c0.
Copyright (c) 2026 Azuifer contributors and Azuniverse contributors.
Licensed under MIT OR Apache-2.0.
Modified for platform-only docs: no storage manifests, counts or wire ledger.
"""

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Callable, Sequence
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
CODE_SPAN_RE = re.compile(r"`[^`\n]*`")
INLINE_LINK_RE = re.compile(r'\]\(\s*(<[^>\n]+>|[^)\s]+)(?:\s+"[^"]*")?\s*\)')
REFERENCE_LINK_RE = re.compile(r"^\s{0,3}\[[^\]\n]+\]:\s+(<[^>\n]+>|\S+)")
HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
ADR_FILE_RE = re.compile(r"^\d{4}-.+\.md$")
ADR_ROW_RE = re.compile(
    r"^\|\s*\[.*\]\((?P<target>[^)\s]+)\)\s*\|\s*(?P<status>.*?)\s*\|\s*$"
)
ADR_STATUS_RE = re.compile(r"^- \*\*Status:\*\*[ \t]*(?P<status>.*?)[ \t]*$", re.M)
ADR_STATUS_VALUE_RE = re.compile(
    r"^(?:Proposed|Accepted|Rejected|Deprecated|Superseded by ADR-\d{4})$"
)
ADR_SUPERSEDED_RE = re.compile(r"^Superseded by ADR-(?P<number>\d{4})$")


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def markdown_files(root: Path) -> list[Path]:
    files = set(root.glob("*.md"))
    for folder in ("docs", ".github"):
        files.update((root / folder).glob("**/*.md"))
    return sorted(files)


def prose_lines(text: str) -> list[tuple[int, str]]:
    lines: list[tuple[int, str]] = []
    fence = ""
    for number, line in enumerate(text.splitlines(), start=1):
        match = FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            if not fence:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence):
                fence = ""
            continue
        if not fence:
            lines.append((number, line))
    return lines


def anchors(text: str) -> set[str]:
    seen: dict[str, int] = {}
    found: set[str] = set()
    for _, line in prose_lines(text):
        match = HEADING_RE.match(line)
        if not match:
            continue
        heading = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", match.group(2))
        heading = re.sub(r"[`*_~]", "", heading).strip().lower()
        slug = re.sub(r"[^\w\- ]", "", heading).replace(" ", "-")
        count = seen.get(slug, 0)
        anchor = slug if count == 0 else f"{slug}-{count}"
        while anchor in found:
            count += 1
            anchor = f"{slug}-{count}"
        seen[slug] = count + 1
        found.add(anchor)
    return found


def link_targets(text: str) -> list[tuple[int, str]]:
    targets: list[tuple[int, str]] = []
    for number, line in prose_lines(text):
        stripped = CODE_SPAN_RE.sub("", line)
        found = [match.group(1) for match in INLINE_LINK_RE.finditer(stripped)]
        reference = REFERENCE_LINK_RE.match(stripped)
        if reference:
            found.append(reference.group(1))
        targets.extend((number, target.strip("<>")) for target in found)
    return targets


def exists_exact(root: Path, path: Path) -> bool:
    try:
        relative = path.relative_to(root)
    except ValueError:
        return False
    current = root
    for part in relative.parts:
        if not current.is_dir() or part not in {child.name for child in current.iterdir()}:
            return False
        current = current / part
    return True


def check_links(root: Path) -> list[str]:
    errors: list[str] = []
    anchor_cache: dict[Path, set[str]] = {}
    for source in markdown_files(root):
        label = source.relative_to(root).as_posix()
        for number, target in link_targets(read_text(source)):
            parsed = urlsplit(target)
            if parsed.scheme or parsed.netloc:
                continue
            raw_path = unquote(parsed.path)
            base = root if raw_path.startswith("/") else source.parent
            normalized = (
                Path(os.path.normpath(base / raw_path.lstrip("/")))
                if raw_path
                else source
            )
            if not exists_exact(root, normalized):
                errors.append(f"{label}:{number}: broken link {target}")
                continue
            if parsed.fragment and normalized.suffix == ".md" and normalized.is_file():
                if normalized not in anchor_cache:
                    anchor_cache[normalized] = anchors(read_text(normalized))
                if unquote(parsed.fragment).lower() not in anchor_cache[normalized]:
                    errors.append(f"{label}:{number}: missing anchor {target}")
    return errors


def check_adrs(root: Path) -> list[str]:
    folder = root / "docs" / "adr.d"
    index = folder / "README.md"
    if not index.is_file():
        return ["docs/adr.d/README.md: missing ADR index"]
    records = [path for path in sorted(folder.glob("*.md")) if ADR_FILE_RE.match(path.name)]
    rows: dict[str, list[str]] = {}
    for line in read_text(index).splitlines():
        match = ADR_ROW_RE.match(line)
        if match:
            name = Path(unquote(match["target"].partition("#")[0])).name
            rows.setdefault(name, []).append(match["status"])
    errors: list[str] = []
    numbers = Counter(int(path.name[:4]) for path in records)
    for number, count in sorted(numbers.items()):
        if count > 1:
            errors.append(f"docs/adr.d: duplicate ADR number {number:04d}")
    for number in range(1, max(numbers, default=0) + 1):
        if number not in numbers:
            errors.append(f"docs/adr.d: ADR number {number:04d} is missing")
    for record in records:
        label = record.relative_to(root).as_posix()
        if record.name not in rows:
            errors.append(f"{label}: not indexed with a status")
        elif len(rows[record.name]) != 1:
            errors.append(f"{label}: duplicate index rows")
        statuses = ADR_STATUS_RE.findall(read_text(record))
        if len(statuses) != 1:
            errors.append(f"{label}: expected exactly one '- **Status:**' line")
            continue
        status = statuses[0]
        if not ADR_STATUS_VALUE_RE.fullmatch(status):
            errors.append(f"{label}: unknown status '{status}'")
        superseded = ADR_SUPERSEDED_RE.fullmatch(status)
        if superseded:
            number = int(superseded["number"])
            if number not in numbers or number == int(record.name[:4]):
                errors.append(f"{label}: invalid superseding ADR-{number:04d}")
        if record.name in rows and rows[record.name] != [status]:
            errors.append(f"{label}: index status does not match '{status}'")
    return errors


SEMVER = r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"
RELEASE_TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+)$")
KEEP_VERSION_RE = re.compile(r"<!--\s*keep-version\s+v?" + SEMVER + r"\s*:\s*(.*?)\s*-->")
WORKSPACE_VERSION_RE = re.compile(
    r"^\[workspace\.package\][^\[]*?^version\s*=\s*\"(\d+\.\d+\.\d+)\"", re.M | re.S
)
NO_RELEASE_TAG = "no vX.Y.Z release tag is reachable from HEAD; fetch the tags (fetch-depth: 0 in CI)"
PLATFORM_PIN_RE = re.compile(
    r"^azuniverse-[\w-]+\s*=\s*(?:\{[^}\n]*?\bversion\s*=\s*)?\"=([^\"]+)\"", re.M
)
PRODUCT_VERSION_RES = (
    re.compile(r"ghcr\.io/monk-eee/azguard:" + SEMVER),
    re.compile(r"monk-eee/azguard/releases/tag/v" + SEMVER),
    re.compile(r"monk-eee/azguard/releases/download/v" + SEMVER),
    re.compile(r"\bazguard-" + SEMVER + r"-[a-z0-9_]"),
)
PLATFORM_PIN_DOC_RE = re.compile(r"(?<![\w.=-])=\"?" + SEMVER)


def history_file(label: str) -> bool:
    """Release history and decision records keep the versions they were written for."""
    return label == "CHANGELOG.md" or bool(
        label.startswith("docs/adr.d/") and ADR_FILE_RE.match(label.rsplit("/", 1)[-1])
    )


def parse_version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def git_tags(root: Path, *selection: str) -> set[str] | None:
    """The ``X.Y.Z`` of each ``vX.Y.Z`` tag ``git tag`` selects, or None without Git history."""
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "tag", "--list", "v*", *selection],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if result.returncode != 0:
        return None
    return {match.group(1) for match in map(RELEASE_TAG_RE.match, result.stdout.split()) if match}


def latest_release(root: Path) -> str | None:
    """The newest release tag reachable from HEAD, not counting a tag on HEAD itself.

    A tagged build runs before its docs can name it, so it is checked against the
    release before it. Works offline, but needs the tags: ``fetch-depth: 0`` in CI.
    """
    merged = git_tags(root, "--merged", "HEAD")
    on_head = git_tags(root, "--points-at", "HEAD")
    if merged is None or on_head is None:
        return None
    return max(merged - on_head, key=parse_version, default=None)


class VersionRule(NamedTuple):
    """Versions ``patterns`` find on a line that ``applies`` must be one of ``allowed``, which
    ``source`` explains."""

    subject: str
    patterns: tuple[re.Pattern[str], ...]
    allowed: tuple[str, ...]
    source: str
    applies: Callable[[str], bool] = lambda line: True


def check_version_mentions(
    label: str, text: str, rules: Sequence[VersionRule]
) -> tuple[list[str], set[tuple[str, str]]]:
    """Errors for versions in ``text`` that differ from their rule, and each (subject, version) named.

    A line may keep an older version on purpose, such as the release a test ran against or
    the one something first shipped in, with ``<!-- keep-version X.Y.Z: why -->``. The
    marker must give a reason, and it is an error once the line stops naming that version.
    """
    errors: list[str] = []
    named: set[tuple[str, str]] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        kept: set[str] = set()
        for marker in KEEP_VERSION_RE.finditer(line):
            kept.add(marker.group(1))
            if not marker.group(2):
                errors.append(f"{label}:{number}: keep-version {marker.group(1)} needs a reason after the colon")
        line = KEEP_VERSION_RE.sub("", line)
        found: set[str] = set()
        for rule in rules:
            if not rule.applies(line):
                continue
            for pattern in rule.patterns:
                for match in pattern.finditer(line):
                    version = match.group(1)
                    found.add(version)
                    if version in kept:
                        continue
                    named.add((rule.subject, version))
                    if version not in rule.allowed:
                        errors.append(f"{label}:{number}: names {rule.subject} {version}; {rule.source}")
        for version in sorted(kept - found):
            errors.append(
                f"{label}:{number}: keep-version {version}, but the line no longer names it; remove the marker"
            )
    return errors, named


def release_rule(subject: str, released: str | None, prepared: str | None) -> VersionRule:
    """Docs may name the latest release, or the one the workspace prepares: a release PR moves
    ``Cargo.toml`` and the docs together, and the tag is pushed on that commit."""
    allowed = tuple(dict.fromkeys(v for v in (released, prepared) if v))
    reasons = [f"the latest release is v{released}"] if released else []
    if prepared and prepared != released:
        reasons.append(f"Cargo.toml prepares {prepared}")
    source = " and ".join(reasons) or "there is no release to name"
    return VersionRule(subject, PRODUCT_VERSION_RES, allowed, source)


def check_release_versions(root: Path) -> list[str]:
    """Azguard versions in docs name the latest published release (a Git tag) or the release
    ``Cargo.toml`` prepares, and ``=X.Y.Z`` Azuniverse pins match ``Cargo.toml``."""
    errors: list[str] = []
    released = latest_release(root)
    if released is None:
        errors.append(NO_RELEASE_TAG)
    manifest = root / "Cargo.toml"
    text = read_text(manifest) if manifest.is_file() else ""
    prepared = WORKSPACE_VERSION_RE.search(text)
    rules = [release_rule("Azguard", released, prepared[1] if prepared else None)]
    pins = set(PLATFORM_PIN_RE.findall(text))
    if len(pins) > 1:
        errors.append(f"Cargo.toml: azuniverse-* pins differ ({', '.join(sorted(pins))})")
    elif pins:
        pin = next(iter(pins))
        rules.append(
            VersionRule(
                "Azuniverse",
                (PLATFORM_PIN_DOC_RE,),
                (pin,),
                f"Cargo.toml pins ={pin}",
                lambda line: "azuniverse" in line.lower(),
            )
        )
    for source in markdown_files(root):
        label = source.relative_to(root).as_posix()
        if not history_file(label):
            errors += check_version_mentions(label, read_text(source), rules)[0]
    return errors


def audit(root: Path) -> list[str]:
    root = root.resolve()
    return check_links(root) + check_adrs(root) + check_release_versions(root)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    try:
        errors = audit(args.root)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"docs audit failed: {error}", file=sys.stderr)
        return 1
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("docs ok: local links, anchors, ADR index/status, release versions and platform pins")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
