# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Mandatory sanitization and structural diff engine for live Entra ID vs Azguard reports."""

from __future__ import annotations

import json
import re
from typing import Any

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b"
)
ENTRA_HOST_RE = re.compile(r"https://login\.microsoftonline\.com", re.IGNORECASE)
LOCAL_HOST_RE = re.compile(r"https?://(?:127\.0\.0\.1|localhost):\d+", re.IGNORECASE)

# Forbidden raw secret or real-tenant patterns that must never survive sanitization.
FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("raw JWT token", JWT_RE),
    ("real Entra tenant host", ENTRA_HOST_RE),
    ("raw client_secret parameter", re.compile(r"client_secret=(?!<redacted>)[^&\s\"']+", re.I)),
    ("raw UUID", UUID_RE),
)


def sanitize_str(value: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    """Replaces authorities, JWTs, UUIDs, timestamps, and any explicit secrets with placeholders."""
    out = value
    for secret in extra_secrets:
        if secret:
            out = out.replace(secret, "<redacted>")
    out = JWT_RE.sub("<jwt>", out)
    out = ENTRA_HOST_RE.sub("<authority>", out)
    out = LOCAL_HOST_RE.sub("<authority>", out)
    out = ISO_TS_RE.sub("<timestamp>", out)
    out = UUID_RE.sub("<uuid>", out)
    return out


def sanitize_value(obj: Any, *, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Recursively sanitizes a JSON-compatible value before writing to disk."""
    if isinstance(obj, str):
        return sanitize_str(obj, extra_secrets=extra_secrets)
    if isinstance(obj, dict):
        return {
            k: sanitize_value(v, extra_secrets=extra_secrets)
            for k, v in sorted(obj.items())
        }
    if isinstance(obj, list):
        return [sanitize_value(item, extra_secrets=extra_secrets) for item in obj]
    return obj


def assert_sanitized(payload: Any, *, extra_secrets: tuple[str, ...] = ()) -> None:
    """Raises ValueError if any secret, JWT, UUID, or live Entra hostname survived sanitization."""
    rendered = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    for secret in extra_secrets:
        if secret and secret in rendered:
            raise ValueError("unsanitized explicit secret detected; refusing to emit artifact")
    for label, pattern in FORBIDDEN_PATTERNS:
        if pattern.search(rendered):
            raise ValueError(f"unsanitized {label} detected; refusing to emit artifact")


def diff_values(entra: Any, azguard: Any, path: str = "$") -> list[dict[str, Any]]:
    """Computes field-level structural differences between sanitized Entra and Azguard values."""
    if type(entra) is not type(azguard):
        return [{"path": path, "entra": entra, "azguard": azguard}]
    if isinstance(entra, dict):
        diffs: list[dict[str, Any]] = []
        for k in sorted(set(entra) | set(azguard)):
            if k not in entra:
                diffs.append({"path": f"{path}.{k}", "entra": "<missing>", "azguard": azguard[k]})
            elif k not in azguard:
                diffs.append({"path": f"{path}.{k}", "entra": entra[k], "azguard": "<missing>"})
            else:
                diffs.extend(diff_values(entra[k], azguard[k], f"{path}.{k}"))
        return diffs
    if isinstance(entra, list):
        diffs = []
        if len(entra) != len(azguard):
            diffs.append({"path": f"{path}.length", "entra": len(entra), "azguard": len(azguard)})
        for idx, (a, b) in enumerate(zip(entra, azguard)):
            diffs.extend(diff_values(a, b, f"{path}[{idx}]"))
        return diffs
    if entra != azguard:
        return [{"path": path, "entra": entra, "azguard": azguard}]
    return []


def diff_reports(
    entra_report: dict[str, Any],
    azguard_report: dict[str, Any],
    *,
    extra_secrets: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Compares sanitized live-Entra and local-Azguard reports scenario by scenario."""
    en_clean = sanitize_value(entra_report, extra_secrets=extra_secrets)
    ag_clean = sanitize_value(azguard_report, extra_secrets=extra_secrets)
    assert_sanitized(en_clean, extra_secrets=extra_secrets)
    assert_sanitized(ag_clean, extra_secrets=extra_secrets)

    en_scenarios = en_clean.get("scenarios", {})
    ag_scenarios = ag_clean.get("scenarios", {})
    results: dict[str, Any] = {}
    matched = 0
    mismatched = 0

    for name in sorted(set(en_scenarios) | set(ag_scenarios)):
        if name not in en_scenarios:
            results[name] = {
                "verdict": "mismatch",
                "diffs": [{"path": "$", "entra": "<missing>", "azguard": ag_scenarios[name]}],
            }
            mismatched += 1
        elif name not in ag_scenarios:
            results[name] = {
                "verdict": "mismatch",
                "diffs": [{"path": "$", "entra": en_scenarios[name], "azguard": "<missing>"}],
            }
            mismatched += 1
        else:
            diffs = diff_values(en_scenarios[name], ag_scenarios[name])
            verdict = "exact" if not diffs else "mismatch"
            if verdict == "exact":
                matched += 1
            else:
                mismatched += 1
            results[name] = {"verdict": verdict, "diffs": diffs}

    return {
        "schema_version": "1.0",
        "summary": {
            "total": matched + mismatched,
            "exact": matched,
            "mismatch": mismatched,
        },
        "scenarios": results,
    }


def render_markdown(diff_report: dict[str, Any]) -> str:
    """Renders a sanitized differential report as a Markdown summary table."""
    summary = diff_report["summary"]
    lines = [
        "# Azguard vs Live Microsoft Entra ID Differential Report",
        "",
        f"Summary: **{summary['exact']}/{summary['total']} exact**, **{summary['mismatch']} mismatch**.",
        "",
        "| Scenario | Verdict | Differences |",
        "| --- | --- | --- |",
    ]
    for name, entry in diff_report["scenarios"].items():
        diffs = entry["diffs"]
        detail = "none" if not diffs else "; ".join(
            f"`{d['path']}`: entra=`{d['entra']}` vs azguard=`{d['azguard']}`" for d in diffs[:5]
        )
        lines.append(f"| `{name}` | `{entry['verdict']}` | {detail} |")
    return "\n".join(lines) + "\n"
