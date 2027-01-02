# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Stdlib-only driver for Azguard's 5-SDK DefaultAzureCredential RS256 matrix.

Starts `azguard serve --in-memory` on ephemeral loopback ports, runs an unmodified
official Azure Identity SDK probe (`dotnet`, `python`, `js`, `java`, `go`) in a
scrubbed environment with ONLY `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`, and
verifies the returned RS256 JWT header, `kid` against live JWKS, and the Entra v1.0 claims
Entra gives Azure Storage, a first-party resource, from every endpoint.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any
from urllib.request import ProxyHandler, Request, build_opener

MATRIX_DIR = Path(__file__).resolve().parent
SDKS = ("dotnet", "python", "js", "java", "go")
DEFAULT_SCOPE = "https://storage.azure.com/.default"
DEFAULT_TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
MANAGED_IDENTITY_PATH = "/metadata/identity/oauth2/token"

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}")

SAFE_HOST_ENV_KEYS = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "OS",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "COMMONPROGRAMFILES",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LD_LIBRARY_PATH",
        "DYLD_LIBRARY_PATH",
        "DOTNET_ROOT",
        "DOTNET_MULTILEVEL_LOOKUP",
        "JAVA_HOME",
        "GOROOT",
    }
)

FORBIDDEN_ENV_PREFIXES = (
    "AZURE_",
    "MSI_",
    "IMDS_",
    "ARM_",
    "VSCODE_",
    "MSAL_",
    "ADAL_",
    "AZ_",
)


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def build_scrubbed_env(
    host_env: dict[str, str],
    identity_endpoint: str,
    identity_header: str,
    home_dir: Path,
    scope: str = DEFAULT_SCOPE,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in SAFE_HOST_ENV_KEYS:
        if key in host_env:
            env[key] = host_env[key]
    for key in list(env):
        if any(key.upper().startswith(p) for p in FORBIDDEN_ENV_PREFIXES):
            env.pop(key, None)
    home_str = str(home_dir)
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["XDG_CACHE_HOME"] = str(home_dir / ".cache")
    env["IDENTITY_ENDPOINT"] = identity_endpoint
    env["IDENTITY_HEADER"] = identity_header
    env["AZUNIVERSE_SCOPE"] = scope
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    if extra:
        env.update(extra)
    return env


def verify_probe_output(
    raw_stdout: str,
    expected_sdk: str,
    expected_issuer: str,
    expected_kids: set[str],
    expected_aud: str = "https://storage.azure.com",
    expected_tid: str = DEFAULT_TENANT,
    expected_ver: str = "1.0",
) -> list[str]:
    failures: list[str] = []
    if JWT_RE.search(raw_stdout):
        failures.append("raw JWT segment leaked in probe stdout")

    lines = [line.strip() for line in raw_stdout.splitlines() if line.strip()]
    if not lines:
        return ["probe produced empty stdout"]
    try:
        payload = json.loads(lines[-1])
    except json.JSONDecodeError as err:
        return [f"probe stdout last line is not valid JSON: {err}"]

    if not payload.get("ok"):
        return [f"probe reported ok=false: {payload.get('error_type')}: {payload.get('error')}"]
    if payload.get("sdk") != expected_sdk:
        failures.append(f"sdk mismatch: expected {expected_sdk!r}, got {payload.get('sdk')!r}")
    token_hash = payload.get("token_sha256", "")
    if not isinstance(token_hash, str) or not SHA256_HEX_RE.fullmatch(token_hash):
        failures.append(f"invalid token_sha256: {token_hash!r}")

    header = payload.get("header") or {}
    if header.get("alg") != "RS256":
        failures.append(f"expected RS256 header.alg, got {header.get('alg')!r}")
    if header.get("kid") not in expected_kids:
        failures.append(f"header.kid {header.get('kid')!r} not in live JWKS {sorted(expected_kids)}")

    claims = payload.get("claims") or {}
    if claims.get("iss") != expected_issuer:
        failures.append(f"iss mismatch: expected {expected_issuer!r}, got {claims.get('iss')!r}")
    if claims.get("tid") != expected_tid:
        failures.append(f"tid mismatch: expected {expected_tid!r}, got {claims.get('tid')!r}")
    if claims.get("aud") != expected_aud:
        failures.append(f"aud mismatch: expected {expected_aud!r}, got {claims.get('aud')!r}")
    if claims.get("ver") != expected_ver:
        failures.append(f"ver mismatch: expected {expected_ver!r}, got {claims.get('ver')!r}")
    if claims.get("idtyp") != "app":
        failures.append(f"expected idtyp='app', got {claims.get('idtyp')!r}")
    if not claims.get("oid"):
        failures.append("missing mandatory oid claim")
    return failures


def http_json(url: str) -> dict[str, Any]:
    opener = build_opener(ProxyHandler({}))
    with opener.open(Request(url, method="GET"), timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_ready(admin_url: str, timeout_secs: float = 15.0) -> None:
    opener = build_opener(ProxyHandler({}))
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            with opener.open(Request(f"{admin_url}/readyz", method="GET"), timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"Azguard did not become ready at {admin_url}/readyz within {timeout_secs}s")


def prepare_sdk(sdk: str, work_dir: Path, venv_dir: Path) -> Path:
    sdk_work = work_dir / sdk
    if sdk_work.exists():
        shutil.rmtree(sdk_work)
    shutil.copytree(MATRIX_DIR / sdk, sdk_work)

    if sdk == "python":
        subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
        pip = venv_dir / ("Scripts/pip.exe" if os.name == "nt" else "bin/pip")
        subprocess.run([str(pip), "install", "-q", "-r", str(sdk_work / "requirements.txt")], check=True)
    elif sdk == "dotnet":
        subprocess.run(["dotnet", "build", str(sdk_work / "Probe.csproj"), "-c", "Release"], check=True)
    elif sdk == "js":
        subprocess.run(["npm", "install", "--no-audit", "--no-fund"], cwd=sdk_work, check=True)
    elif sdk == "java":
        subprocess.run(
            ["mvn", "-B", "-q", "test-compile", "dependency:build-classpath", "-Dmdep.outputFile=cp.txt"],
            cwd=sdk_work,
            check=True,
        )
    elif sdk == "go":
        subprocess.run(["go", "mod", "tidy"], cwd=sdk_work, check=True)
        subprocess.run(
            ["go", "build", "-o", str(sdk_work / ("probe.exe" if os.name == "nt" else "probe")), "."],
            cwd=sdk_work,
            check=True,
        )
    return sdk_work


def sdk_command(sdk: str, sdk_work: Path, venv_dir: Path) -> tuple[list[str], Path, dict[str, str]]:
    if sdk == "python":
        py = venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        return ([str(py), str(sdk_work / "probe.py")], sdk_work, {})
    if sdk == "dotnet":
        dll = sdk_work / "bin" / "Release" / "net8.0" / "Probe.dll"
        return (["dotnet", str(dll)], sdk_work, {"DOTNET_CLI_HOME": str(sdk_work / ".dotnet")})
    if sdk == "js":
        return (["node", str(sdk_work / "probe.mjs")], sdk_work, {})
    if sdk == "java":
        cp = (sdk_work / "cp.txt").read_text(encoding="utf-8").strip()
        sep = ";" if os.name == "nt" else ":"
        classpath = f"{sdk_work / 'target' / 'classes'}{sep}{cp}"
        return (["java", "-cp", classpath, "SpikeProbe"], sdk_work, {})
    if sdk == "go":
        binary = sdk_work / ("probe.exe" if os.name == "nt" else "probe")
        return ([str(binary)], sdk_work, {})
    raise ValueError(f"unsupported sdk: {sdk}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", choices=SDKS, required=True)
    parser.add_argument("--azguard", type=Path)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--venv", type=Path, required=True)
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args(argv)

    args.work_dir.mkdir(parents=True, exist_ok=True)
    if args.prepare_only:
        prepare_sdk(args.sdk, args.work_dir, args.venv)
        print(f"prepared {args.sdk} probe in {args.work_dir / args.sdk}")
        return 0

    if args.azguard is None:
        parser.error("--azguard is required unless --prepare-only is set")

    sdk_work = args.work_dir / args.sdk
    if not sdk_work.exists():
        prepare_sdk(args.sdk, args.work_dir, args.venv)

    entra_port = free_loopback_port()
    admin_port = free_loopback_port()
    secret = secrets.token_hex(24)

    proc = subprocess.Popen(
        [
            str(args.azguard),
            "serve",
            "--in-memory",
            "--port",
            str(entra_port),
            "--admin-port",
            str(admin_port),
            "--managed-identity-secret",
            secret,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_ready(f"http://127.0.0.1:{admin_port}")
        jwks = http_json(f"http://127.0.0.1:{entra_port}/{DEFAULT_TENANT}/discovery/v2.0/keys")
        kids = {k["kid"] for k in jwks.get("keys", []) if isinstance(k, dict) and "kid" in k}
        if not kids:
            raise RuntimeError("Azguard JWKS returned zero signing keys")

        cmd, cwd, extra = sdk_command(args.sdk, sdk_work, args.venv)
        with tempfile.TemporaryDirectory() as home_tmp:
            env = build_scrubbed_env(
                dict(os.environ),
                f"http://127.0.0.1:{entra_port}{MANAGED_IDENTITY_PATH}",
                secret,
                Path(home_tmp),
                extra=extra,
            )
            result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=60, check=False)

        expected_issuer = f"http://127.0.0.1:{entra_port}/{DEFAULT_TENANT}/"
        failures = verify_probe_output(result.stdout, args.sdk, expected_issuer, kids)
        if result.returncode != 0:
            failures.insert(0, f"probe exited with code {result.returncode}: {result.stderr.strip()}")
        if failures:
            for item in failures:
                print(f"FAIL [{args.sdk}]: {item}", file=sys.stderr)
            return 1
        print(f"PASS [{args.sdk}]: DefaultAzureCredential acquired verified RS256 Entra token from Azguard (kids={sorted(kids)})")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
