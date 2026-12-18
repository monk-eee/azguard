# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Offline-first differential conformance runner comparing Azguard against live Microsoft Entra ID."""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any
from urllib.error import HTTPError, URLError
import urllib.parse
import urllib.request

DIFF_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(DIFF_DIR))

from sanitize import assert_sanitized, diff_reports, render_markdown, sanitize_value  # noqa: E402

LOCAL_TENANT_ID = "6f1c2a7e-0d5b-4c1e-9a3f-2b8d4e6f7a10"
LOCAL_CLIENT_ID = "0e7d4c2a-5b1f-4a8e-9c3d-1f2a3b4c5d6e"
LOCAL_CLIENT_SECRET = "local-diff-secret-not-for-prod"
UNKNOWN_CLIENT_ID = "99999999-9999-4999-8999-999999999999"

SEED_TOML = f"""\
[[tenants]]
id = "{LOCAL_TENANT_ID}"
name = "diff-local"
domain = "diff.local"
access_token_ttl = "PT1H"

[[apps]]
tenant = "diff-local"
client_id = "00000003-0000-0000-c000-000000000000"
display_name = "Microsoft Graph (local)"
identifier_uris = ["https://graph.microsoft.com"]
access_token_version = 2

[[apps]]
tenant = "diff-local"
client_id = "{LOCAL_CLIENT_ID}"
display_name = "diff-probe"
client_secret = "{LOCAL_CLIENT_SECRET}"
"""

REQUIRED_V2_DISCOVERY_KEYS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "device_authorization_endpoint",
    "jwks_uri",
    "end_session_endpoint",
    "userinfo_endpoint",
    "token_endpoint_auth_methods_supported",
    "response_modes_supported",
    "response_types_supported",
    "subject_types_supported",
    "id_token_signing_alg_values_supported",
    "scopes_supported",
    "claims_supported",
    "tenant_region_scope",
    "cloud_instance_name",
    "cloud_graph_host_name",
    "msgraph_host",
)

REQUIRED_V1_DISCOVERY_KEYS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "end_session_endpoint",
    "response_modes_supported",
    "response_types_supported",
    "id_token_signing_alg_values_supported",
)

REQUIRED_JWKS_KEY_FIELDS = ("kty", "use", "kid", "x5t", "n", "e")
REQUIRED_ERROR_FIELDS = ("error", "error_description", "error_codes", "timestamp", "trace_id", "correlation_id")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_ready(admin_port: int, proc: subprocess.Popen[str], timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = f"http://127.0.0.1:{admin_port}/readyz"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"azguard exited early with code {proc.returncode}: {stderr}")
        try:
            with opener.open(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except (OSError, URLError):
            pass
        time.sleep(0.1)
    raise RuntimeError(f"azguard did not become ready at {url}")


def http_json(
    method: str,
    url: str,
    *,
    form: dict[str, str] | None = None,
    bypass_proxy: bool = False,
) -> tuple[int, str, dict[str, Any]]:
    body = urllib.parse.urlencode(form).encode("utf-8") if form is not None else None
    headers = {"Accept": "application/json"}
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if bypass_proxy
        else urllib.request.build_opener()
    )
    try:
        with opener.open(req, timeout=20) as resp:
            status = resp.status
            ct = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            payload = json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        status = err.code
        ct = (err.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        payload = json.loads(err.read().decode("utf-8"))
    return status, ct, payload


def decode_jwt_parts(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("token is not a 3-segment compact JWT")

    def b64json(seg: str) -> dict[str, Any]:
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)).decode("utf-8"))

    return b64json(parts[0]), b64json(parts[1])


def probe_authority(
    base_url: str,
    tenant_id: str,
    *,
    client_id: str | None = None,
    client_secret: str | None = None,
    bypass_proxy: bool = False,
) -> dict[str, Any]:
    base = base_url.rstrip("/")
    scenarios: dict[str, Any] = {}

    # 1. OIDC v2.0 discovery
    st, ct, doc = http_json(
        "GET", f"{base}/{tenant_id}/v2.0/.well-known/openid-configuration", bypass_proxy=bypass_proxy
    )
    scenarios["oidc_v2_discovery"] = {
        "status": st,
        "content_type": ct,
        "issuer_suffix": doc.get("issuer", "").endswith(f"/{tenant_id}/v2.0"),
        "has_required_keys": sorted(k for k in REQUIRED_V2_DISCOVERY_KEYS if k in doc),
        "missing_required_keys": sorted(k for k in REQUIRED_V2_DISCOVERY_KEYS if k not in doc),
        "rs256_supported": "RS256" in doc.get("id_token_signing_alg_values_supported", []),
        "client_secret_post_supported": "client_secret_post"
        in doc.get("token_endpoint_auth_methods_supported", []),
        "private_key_jwt_supported": "private_key_jwt"
        in doc.get("token_endpoint_auth_methods_supported", []),
    }

    # 2. OIDC v1.0 discovery
    st, ct, doc = http_json(
        "GET", f"{base}/{tenant_id}/.well-known/openid-configuration", bypass_proxy=bypass_proxy
    )
    scenarios["oidc_v1_discovery"] = {
        "status": st,
        "content_type": ct,
        "issuer_has_tenant": tenant_id.lower() in doc.get("issuer", "").lower(),
        "has_required_keys": sorted(k for k in REQUIRED_V1_DISCOVERY_KEYS if k in doc),
        "missing_required_keys": sorted(k for k in REQUIRED_V1_DISCOVERY_KEYS if k not in doc),
        "rs256_supported": "RS256" in doc.get("id_token_signing_alg_values_supported", []),
    }

    # 3. JWKS v2.0 keys
    st, ct, jwks = http_json(
        "GET", f"{base}/{tenant_id}/discovery/v2.0/keys", bypass_proxy=bypass_proxy
    )
    keys = jwks.get("keys", [])
    first = keys[0] if keys else {}
    scenarios["jwks_v2_keys"] = {
        "status": st,
        "content_type": ct,
        "non_empty": len(keys) > 0,
        "first_kty": first.get("kty"),
        "first_use": first.get("use"),
        "has_required_fields": sorted(k for k in REQUIRED_JWKS_KEY_FIELDS if k in first),
        "missing_required_fields": sorted(k for k in REQUIRED_JWKS_KEY_FIELDS if k not in first),
        "has_x5c": isinstance(first.get("x5c"), list) and len(first.get("x5c", [])) > 0,
        "has_tenant_issuer": isinstance(first.get("issuer"), str)
        and first.get("issuer", "").rstrip("/").endswith(f"/{tenant_id}/v2.0"),
    }

    # 4. Instance discovery
    auth_ep = urllib.parse.quote(f"{base}/{tenant_id}/oauth2/v2.0/authorize", safe="")
    st, ct, inst = http_json(
        "GET",
        f"{base}/common/discovery/instance?api-version=1.1&authorization_endpoint={auth_ep}",
        bypass_proxy=bypass_proxy,
    )
    md = inst.get("metadata", [])
    first_md = md[0] if md else {}
    scenarios["instance_discovery"] = {
        "status": st,
        "content_type": ct,
        "api_version": inst.get("api-version"),
        "has_tenant_discovery_endpoint": isinstance(inst.get("tenant_discovery_endpoint"), str),
        "has_metadata": len(md) > 0,
        "metadata_fields": sorted(
            k for k in ("preferred_network", "preferred_cache", "aliases") if k in first_md
        ),
    }

    # 5. Error: missing grant_type
    token_url = f"{base}/{tenant_id}/oauth2/v2.0/token"
    st, ct, err = http_json("POST", token_url, form={}, bypass_proxy=bypass_proxy)
    scenarios["error_missing_grant_type"] = {
        "status": st,
        "content_type": ct,
        "error": err.get("error"),
        "first_error_code": (err.get("error_codes") or [None])[0],
        "has_envelope_fields": sorted(k for k in REQUIRED_ERROR_FIELDS if k in err),
        "missing_envelope_fields": sorted(k for k in REQUIRED_ERROR_FIELDS if k not in err),
    }

    # 6. Error: missing scope on v2 client_credentials
    st, ct, err = http_json(
        "POST",
        token_url,
        form={"grant_type": "client_credentials", "client_id": UNKNOWN_CLIENT_ID},
        bypass_proxy=bypass_proxy,
    )
    scenarios["error_missing_scope"] = {
        "status": st,
        "content_type": ct,
        "error": err.get("error"),
        "first_error_code": (err.get("error_codes") or [None])[0],
        "has_envelope_fields": sorted(k for k in REQUIRED_ERROR_FIELDS if k in err),
    }

    # 7. Error: unknown client_id
    st, ct, err = http_json(
        "POST",
        token_url,
        form={
            "grant_type": "client_credentials",
            "client_id": UNKNOWN_CLIENT_ID,
            "client_secret": "synthetic-wrong-secret",
            "scope": "https://graph.microsoft.com/.default",
        },
        bypass_proxy=bypass_proxy,
    )
    scenarios["error_unknown_client"] = {
        "status": st,
        "content_type": ct,
        "error": err.get("error"),
        "first_error_code": (err.get("error_codes") or [None])[0],
        "has_envelope_fields": sorted(k for k in REQUIRED_ERROR_FIELDS if k in err),
    }

    # 8. Optional: real client_credentials token shape (header + claims schema only, never token value)
    if client_id and client_secret:
        st, ct, tok = http_json(
            "POST",
            token_url,
            form={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": "https://graph.microsoft.com/.default",
            },
            bypass_proxy=bypass_proxy,
        )
        access_token = tok.get("access_token", "")
        hdr, claims = decode_jwt_parts(access_token) if access_token else ({}, {})
        core_claims = ("aud", "iss", "iat", "nbf", "exp", "tid", "oid", "sub", "idtyp", "ver")
        scenarios["client_credentials_token_shape"] = {
            "status": st,
            "content_type": ct,
            "token_type": tok.get("token_type"),
            "has_expires_in": isinstance(tok.get("expires_in"), int) and tok["expires_in"] > 0,
            "jwt_alg": hdr.get("alg"),
            "jwt_typ": hdr.get("typ"),
            "has_kid": isinstance(hdr.get("kid"), str) and len(hdr["kid"]) > 0,
            "has_x5t": isinstance(hdr.get("x5t"), str) and len(hdr["x5t"]) > 0,
            "core_claims_present": sorted(k for k in core_claims if k in claims),
            "core_claims_missing": sorted(k for k in core_claims if k not in claims),
            "has_appid_or_azp": ("appid" in claims) or ("azp" in claims),
            "idtyp": claims.get("idtyp"),
        }

    return {"scenarios": scenarios}


def run_against_local_azguard(azguard_bin: Path, *, include_token: bool) -> dict[str, Any]:
    port = free_port()
    admin_port = free_port()
    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False, encoding="utf-8") as seed:
        seed.write(SEED_TOML)
        seed_path = Path(seed.name)

    proc = subprocess.Popen(
        [
            str(azguard_bin),
            "serve",
            "--in-memory",
            "--seed",
            str(seed_path),
            "--port",
            str(port),
            "--admin-port",
            str(admin_port),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_ready(admin_port, proc)
        return probe_authority(
            f"http://127.0.0.1:{port}",
            LOCAL_TENANT_ID,
            client_id=LOCAL_CLIENT_ID if include_token else None,
            client_secret=LOCAL_CLIENT_SECRET if include_token else None,
            bypass_proxy=True,
        )
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        seed_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Azguard vs live Microsoft Entra ID differential suite")
    parser.add_argument("--mode", choices=["local", "compare"], default="local")
    parser.add_argument("--azguard", type=Path, required=True, help="Path to compiled azguard binary")
    parser.add_argument("--tenant", default=os.environ.get("AZGUARD_LIVE_TENANT", ""), help="Live Entra tenant ID")
    parser.add_argument("--live-client-id", default=os.environ.get("AZGUARD_LIVE_CLIENT_ID", ""))
    parser.add_argument("--live-secret-env", default="AZGUARD_LIVE_CLIENT_SECRET")
    parser.add_argument("--out", type=Path, help="Optional directory to write sanitized report JSON/MD")
    args = parser.parse_args()

    live_secret = os.environ.get(args.live_secret_env, "").strip()
    include_token = args.mode == "local" or bool(args.live_client_id and live_secret)
    extra_secrets = tuple(s for s in (LOCAL_CLIENT_SECRET, live_secret, args.tenant, args.live_client_id) if s)

    azguard_raw = run_against_local_azguard(args.azguard, include_token=include_token)
    azguard_clean = sanitize_value(azguard_raw, extra_secrets=extra_secrets)
    assert_sanitized(azguard_clean, extra_secrets=extra_secrets)

    if args.mode == "local":
        if args.out:
            args.out.mkdir(parents=True, exist_ok=True)
            (args.out / "azguard-local.json").write_text(
                json.dumps(azguard_clean, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        print(f"DIFF_LOCAL_OK: {len(azguard_clean['scenarios'])} scenarios ran and sanitized cleanly")
        return 0

    if not args.tenant:
        print("error: --mode compare requires --tenant (or AZGUARD_LIVE_TENANT)", file=sys.stderr)
        return 2

    entra_raw = probe_authority(
        "https://login.microsoftonline.com",
        args.tenant,
        client_id=args.live_client_id or None,
        client_secret=live_secret or None,
        bypass_proxy=False,
    )
    report = diff_reports(entra_raw, azguard_raw, extra_secrets=extra_secrets)
    assert_sanitized(report, extra_secrets=extra_secrets)
    md = render_markdown(report)

    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "differential-report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (args.out / "differential-report.md").write_text(md, encoding="utf-8")

    print(md)
    return 0 if report["summary"]["mismatch"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
