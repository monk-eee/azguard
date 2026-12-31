# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Sign real MSAL clients in to Azguard with a certificate and with a workload identity.

Starts `azguard serve` over HTTPS with a new certificate for the app, then runs one client.
Needs `openssl` on the PATH.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
WEB = "5a1e0000-0000-4000-8000-000000000001"
WORKLOAD = "5a1e0000-0000-4000-8000-000000000002"
SUBJECT = "system:serviceaccount:prod:web"
ISSUER = "https://oidc.aks.local/cluster-1"


def seed(certificate: str) -> str:
    return f'''
[[tenants]]
id = "{TENANT}"
name = "contoso-local"
domain = "contoso.local"

[[apps]]
tenant = "contoso-local"
client_id = "{WEB}"
display_name = "web"
identifier_uris = ["api://web"]
certificates = ["""
{certificate}"""]

[[apps]]
tenant = "contoso-local"
client_id = "{WORKLOAD}"
display_name = "workload"
identifier_uris = ["api://workload"]
federated_subjects = ["{SUBJECT}"]
federated_issuers = ["{ISSUER}"]

[[apps]]
tenant = "contoso-local"
client_id = "5a1e0000-0000-4000-8000-000000000003"
display_name = "orders"
identifier_uris = ["api://orders"]

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"
'''


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_ready(admin: str, server: subprocess.Popen[bytes]) -> None:
    for _ in range(100):
        if server.poll() is not None:
            break
        try:
            with urlopen(f"{admin}/readyz", timeout=2):
                return
        except OSError:
            time.sleep(0.2)
    raise SystemExit("azguard did not become ready")


def workload_assertion(admin: str, admin_token: str) -> str:
    body = {"audience": "api://AzureADTokenExchange", "sub": SUBJECT, "issuer": ISSUER}
    request = Request(
        f"{admin}/admin/tokens/mint",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {admin_token}"},
    )
    with urlopen(request, timeout=10) as reply:
        return json.load(reply)["access_token"]


def client_command(sdk: str, work: Path) -> list[str]:
    if sdk == "python":
        venv = work / "venv"
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
        python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        requirements = HERE / "requirements.txt"
        subprocess.run([str(python), "-m", "pip", "install", "-q", "-r", str(requirements)], check=True)
        return [str(python), str(HERE / "client.py")]
    output = work / "dotnet"
    project = HERE / "dotnet" / "Client.csproj"
    subprocess.run(["dotnet", "publish", str(project), "-c", "Release", "-o", str(output)], check=True)
    return ["dotnet", str(output / "Client.dll")]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--azguard", type=Path, required=True)
    parser.add_argument("--sdk", choices=("python", "dotnet"), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="azguard-msal-") as folder:
        work = Path(folder).resolve()
        command = client_command(args.sdk, work)
        key, certificate = work / "key.pem", work / "cert.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", "/CN=azguard-msal-check", "-keyout", str(key), "-out", str(certificate)],
            check=True, stderr=subprocess.DEVNULL,
        )
        (work / "seed.toml").write_text(seed(certificate.read_text()), encoding="utf-8")
        port, admin_port = free_port(), free_port()
        admin = f"http://127.0.0.1:{admin_port}"
        data = work / "data"
        server = subprocess.Popen(
            [str(args.azguard.resolve()), "serve", "--location", str(data), "--tls-generate",
             "--seed", str(work / "seed.toml"), "--port", str(port), "--admin-port", str(admin_port)],
        )
        try:
            wait_ready(admin, server)
            env = dict(
                os.environ,
                AUTHORITY=f"https://localhost:{port}",
                TENANT=TENANT,
                WEB=WEB,
                WORKLOAD=WORKLOAD,
                KEY=str(key),
                CERTIFICATE=str(certificate),
                CA=str(data / "azguard-ca.pem"),
                # `serve` generated the admin token into its data folder.
                WORKLOAD_ASSERTION=workload_assertion(
                    admin, (data / "admin-token").read_text(encoding="ascii").strip()
                ),
                SSL_CERT_FILE=str(data / "azguard-ca.pem"),
                NO_PROXY="localhost,127.0.0.1",
            )
            return subprocess.run(command, env=env, timeout=300).returncode
        finally:
            server.terminate()
            server.wait(30)


if __name__ == "__main__":
    raise SystemExit(main())
