# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Runs Microsoft's Azure SQL Database container against an Azguard image and checks sign-in.

Everything runs in Podman on a private network with no published ports. Certificates and the
`sa` password are made for each run. The script removes what it created, even after a failure.
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tarfile
import time
from typing import Any
import uuid

SQL_IMAGE = (
    "mcr.microsoft.com/mssql/azure-sql-db-server"
    "@sha256:a3591ad6a6b0e47e768de141cd211c0bef2bf0b739cec0ff21b777894d6b411a"
)
DOTNET_IMAGE = (
    "mcr.microsoft.com/dotnet/sdk"
    "@sha256:8e275ae10c1e25bad09a33afd15ae38a96fb8c7b7183b3a158a35d58e4dd46da"
)

IDP = "identity.example.internal"
SQL_HOST = "sql.example.internal"
SQL_AZURE_HOST = "lab.database.windows.net"
SQL_AUDIENCE = "https://database.windows.net/"
MI_HEADER = "lab-identity-header"

TENANT = "6f1c2a7e-0d5b-4c1e-9a3f-2b8d4e6f7a10"
ENGINE = "5a1e0000-0000-4000-8000-0000000000e1"
WRITER = "5a1e0000-0000-4000-8000-0000000000a1"
READER = "5a1e0000-0000-4000-8000-0000000000b1"
STRANGER = "5a1e0000-0000-4000-8000-0000000000c1"
WRITER_SECRET = "lab-writer-secret"
GROUP = "5a1e0000-0000-4000-8000-0000000000f1"
DBA = {
    "oid": "5a1e0000-0000-4000-8000-0000000000d2",
    "upn": "dba@lab.local",
    "client_id": WRITER,
    "scp": "user_impersonation",
}
ANALYST = {**DBA, "oid": "5a1e0000-0000-4000-8000-0000000000d3", "upn": "analyst@lab.local"}

# Runs as root in the SQL image, which has openssl. The volumes are thrown away after the run.
SETUP = f"""
set -eu
cd /pki
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=azguard-sql-lab CA" \\
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \\
  -keyout ca.key -out ca.crt
leaf() {{
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$1.key" -out "$1.csr"
  printf 'subjectAltName=DNS:%s,DNS:%s\\nextendedKeyUsage=serverAuth\\n' "$2" "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \\
    -extfile "$1.ext" -out "$1.crt"
}}
leaf idp {IDP} login.windows.net
leaf sql {SQL_HOST} {SQL_AZURE_HOST}
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=sql-engine" \\
  -keyout engine.key -out engine.crt
openssl pkcs12 -export -inkey engine.key -in engine.crt -out engine.pfx -passout pass:
# Azguard's admin API token, shared only with the tools container that mints tokens.
printf 'azadm_%s' "$(openssl rand -hex 32)" > admin-token
chmod a+r ./*

data=/var/opt/mssql
mkdir -p $data/security/ca-certificates $data/lab
cp ca.crt $data/security/ca-certificates/lab-ca.crt
cp engine.pfx sql.crt sql.key $data/lab/
printf '[network]\\ntlscert = %s/lab/sql.crt\\ntlskey = %s/lab/sql.key\\n' $data $data > $data/mssql.conf
chown -R mssql:mssql $data/security $data/lab $data/mssql.conf
chmod 600 $data/lab/*
"""


def seed(engine_certificate: str) -> str:
    """Azguard's directory. Azure SQL and Microsoft Graph are left unregistered on purpose."""
    apps = "".join(
        f"""
[[apps]]
tenant = "lab"
client_id = "{client_id}"
display_name = "{name}"
managed_identity = true
client_secret = "{secret}"
"""
        for client_id, name, secret in (
            (WRITER, "app-writer", WRITER_SECRET),
            (READER, "app-reader", "lab-reader-secret"),
            (STRANGER, "app-stranger", "lab-stranger-secret"),
        )
    )
    return f"""
[[tenants]]
id = "{TENANT}"
name = "lab"
domain = "lab.local"

[[apps]]
tenant = "lab"
client_id = "{ENGINE}"
display_name = "sql-engine"
certificates = ['''
{engine_certificate.strip()}
''']
{apps}
[[users]]
tenant = "lab"
oid = "{DBA["oid"]}"
upn = "{DBA["upn"]}"
name = "Lab DBA"

[[users]]
tenant = "lab"
oid = "{ANALYST["oid"]}"
upn = "{ANALYST["upn"]}"
name = "Lab Analyst"
groups = ["{GROUP}"]
"""


def forge(token: str, **changes: str) -> str:
    """Changes a token's claims and keeps its old signature."""
    header, payload, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    changed = json.dumps({**claims, **changes}).encode()
    return f"{header}.{base64.urlsafe_b64encode(changed).decode().rstrip('=')}.{signature}"


class Lab:
    def __init__(self, podman: str, azguard_image: str, name: str) -> None:
        self.podman = podman
        self.azguard_image = azguard_image
        self.name = name
        self.password = "Aa1" + secrets.token_hex(16)
        self.checks = 0
        self.failures = 0

    def run(
        self,
        *args: str,
        stdin: str | bytes | None = None,
        env: dict[str, str] | None = None,
        check: bool = True,
        timeout: int = 300,
    ) -> str:
        """Runs Podman and returns its output. `env` fills `-e NAME` flags, which keeps secrets
        off the command line."""
        result = subprocess.run(
            [self.podman, *args],
            input=stdin.encode() if isinstance(stdin, str) else stdin,
            capture_output=True,
            env={**os.environ, **(env or {})},
            timeout=timeout,
            check=False,
        )
        output = result.stdout.decode("utf-8", "replace")
        errors = result.stderr.decode("utf-8", "replace")
        if check and result.returncode != 0:
            raise RuntimeError(f"podman {args[0]} failed: {(output + errors).strip()[-2000:]}")
        return output if check else output + errors

    def execute(self, container: str, *command: str, env: dict[str, str] | None = None) -> str:
        flags = [flag for name in env or {} for flag in ("-e", name)]
        target = f"{self.name}-{container}"
        return self.run("exec", *flags, target, *command, env=env, check=False).strip()

    def up(self) -> None:
        name = self.name
        pki, data, client = f"{name}-pki", f"{name}-data", f"{name}-client"
        self.run("network", "create", "--internal", name)
        for volume in (pki, data, client):
            self.run("volume", "create", volume)

        print("building the SQL client", flush=True)
        source = io.BytesIO()
        with tarfile.open(fileobj=source, mode="w") as archive:
            for file in ("Client.csproj", "Program.cs"):
                archive.add(Path(__file__).resolve().parent / "client" / file, arcname=file)
        build = "mkdir /src && cd /src && tar -x && dotnet publish -c Release -o /client"
        self.run(
            "run", "--rm", "-i", "--name", f"{name}-build", "-v", f"{client}:/client",
            DOTNET_IMAGE, "bash", "-c", build, stdin=source.getvalue(), timeout=900,
        )

        root = ["run", "--rm", "-i", "--name", f"{name}-setup", "-u", "0", "--network", "none"]
        root += ["-v", f"{pki}:/pki", "-v", f"{data}:/var/opt/mssql", "--entrypoint", "/bin/bash"]
        self.run(*root, SQL_IMAGE, "-s", stdin=SETUP)
        certificate = self.run(*root, SQL_IMAGE, "-c", "cat /pki/engine.crt")
        self.run(*root, SQL_IMAGE, "-c", "cat > /pki/seed.toml", stdin=seed(certificate))

        self.run(
            "run", "-d", "--name", f"{name}-tools", "--network", name,
            "-v", f"{pki}:/pki:ro", "-v", f"{client}:/client:ro",
            DOTNET_IMAGE, "sleep", "infinity",
        )
        # The engine signs in at login.windows.net when it looks up a new user.
        self.run(
            "run", "-d", "--name", f"{name}-azguard",
            "--network", f"{name}:alias={IDP},alias=login.windows.net",
            "--sysctl", "net.ipv4.ip_unprivileged_port_start=0", "-v", f"{pki}:/pki:ro",
            self.azguard_image, "serve", "--bind", "0.0.0.0", "--port", "443",
            "--admin-port", "10051", "--admin-bind", "same", "--admin-token-file", "/pki/admin-token",
            "--location", "/data", "--seed", "/pki/seed.toml",
            "--tls-cert", "/pki/idp.crt", "--tls-key", "/pki/idp.key", "--graph-shim",
            "--managed-identity-secret", MI_HEADER, "--allow-remote-admin-mint",
        )
        self.wait_for_azguard()

        settings = {
            "ACCEPT_EULA": "Y",
            "MSSQL_SA_PASSWORD": self.password,
            "MSSQL_AAD_CLIENT_ID": ENGINE,
            "MSSQL_AAD_PRIMARY_TENANT": TENANT,
            "MSSQL_AAD_CERTIFICATE_FILE_PATH": "/var/opt/mssql/lab/engine.pfx",
            "MSSQL_AAD_SERVER_ADMIN_NAME": DBA["upn"],
            "MSSQL_AAD_SERVER_ADMIN_SID": DBA["oid"],
            "MSSQL_AAD_SERVER_ADMIN_TYPE": "0",
            "MSSQL_AAD_FEDERATION_METADATA_ENDPOINT": IDP,
            "MSSQL_AAD_AUTHENTICATION_ENDPOINT": IDP,
            "MSSQL_AAD_MS_GRAPH_END_POINT": IDP,
            "MSSQL_AAD_ISSUER_URL": f"https://{IDP}/",
            "MSSQL_AAD_STS_URL": f"https://{IDP}/",
        }
        self.run(
            "run", "-d", "--name", f"{name}-sql",
            "--network", f"{name}:alias={SQL_HOST},alias={SQL_AZURE_HOST}", "--memory", "4g",
            *[flag for key in settings for flag in ("-e", key)],
            "-v", f"{data}:/var/opt/mssql", SQL_IMAGE, env=settings,
        )
        self.wait("SQL", lambda: self.sa("SELECT 'ready'") == "ready", 600)

    def down(self) -> None:
        """Removes only what this run named."""
        for part in ("sql", "azguard", "tools", "setup", "build"):
            self.run("rm", "-f", "-i", "-t", "5", f"{self.name}-{part}", check=False)
        for part in ("pki", "data", "client"):
            self.run("volume", "rm", "-f", f"{self.name}-{part}", check=False)
        self.run("network", "rm", "-f", self.name, check=False)

    def wait(self, what: str, ready: Callable[[], bool], seconds: int) -> None:
        print(f"waiting for {what}", flush=True)
        deadline = time.monotonic() + seconds
        while not ready():
            if time.monotonic() > deadline:
                raise RuntimeError(f"{what} did not start within {seconds} seconds")
            time.sleep(3)

    def wait_for_azguard(self) -> None:
        url = f"https://{IDP}/common/FederationMetadata/2007-06/FederationMetadata.xml"
        self.wait("Azguard", lambda: self.http(url)[0] == 200, 90)

    def http(
        self, url: str, body: dict[str, Any] | None = None, token: str = ""
    ) -> tuple[int, str]:
        command = ["curl", "-sS", "--cacert", "/pki/ca.crt", "-w", "\n%{http_code}", url]
        if body is not None:
            command += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
        if token:
            command = ["sh", "-c", 'exec "$@" -H "Authorization: Bearer $TOKEN"', "sh", *command]
        text, _, status = self.execute("tools", *command, env={"TOKEN": token}).rpartition("\n")
        return (int(status) if status.isdigit() else 0), text

    def mint(self, **claims: Any) -> str:
        body = {"tenant": TENANT, "audience": SQL_AUDIENCE, **claims}
        admin_token = self.execute("tools", "cat", "/pki/admin-token")
        status, text = self.http(f"http://{IDP}:10051/admin/tokens/mint", body, admin_token)
        if status != 200:
            raise RuntimeError(f"mint returned {status}: {text}")
        return str(json.loads(text)["access_token"])

    def sa(self, query: str, database: str = "master") -> str:
        """Runs T-SQL as `sa`, for setup only."""
        script = (
            "SQLCMDPASSWORD=$MSSQL_SA_PASSWORD exec /opt/mssql-tools18/bin/sqlcmd"
            ' -S localhost -U sa -C -b -h -1 -W -d "$1" -Q "$2"'
        )
        text = f"SET NOCOUNT ON; {query}"
        return self.execute("sql", "bash", "-c", script, "bash", database, text)

    def query(
        self,
        query: str,
        *,
        token: str = "",
        login: str = "",
        host: str = SQL_HOST,
        env: dict[str, str] | None = None,
    ) -> str:
        """Runs T-SQL through Microsoft.Data.SqlClient."""
        connection = f"Server=tcp:{host},1433;Database=app;Encrypt=True;Connect Timeout=30;{login}"
        settings = {"SSL_CERT_FILE": "/pki/ca.crt", "ACCESS_TOKEN": token, **(env or {})}
        command = ("dotnet", "/client/Client.dll", connection, query)
        return self.execute("tools", *command, env=settings)

    def check(self, name: str, output: str, *wanted: str) -> None:
        passed = all(text in output for text in wanted)
        self.checks += 1
        self.failures += not passed
        print(f"{'PASS' if passed else 'FAIL'} {name}", flush=True)
        if not passed:
            print(f"     wanted {wanted}, got: {output[:600]}", flush=True)

    def print_versions(self) -> None:
        image = self.run("image", "inspect", self.azguard_image, "--format", "{{.Id}}").strip()
        label = '{{index .Config.Labels "com.microsoft.version"}}'
        sql = self.run("image", "inspect", SQL_IMAGE, "--format", label).strip()
        client = "grep -o 'Microsoft.Data.SqlClient/[0-9.]*' /client/Client.deps.json | head -1"
        server = self.run("version", "--format", "{{.Server.Version}} {{.Server.OsArch}}").strip()
        print("Azguard:", self.execute("azguard", "/usr/local/bin/azguard", "--version"), image)
        print("SQL image:", sql, SQL_IMAGE)
        print("SQL:", " ".join(self.sa("SELECT @@VERSION").split()))
        print("Client:", self.execute("tools", "sh", "-c", client))
        print(".NET SDK:", self.execute("tools", "dotnet", "--version"))
        print("Podman:", server, flush=True)

    def test(self) -> None:
        # Outlives any clock difference the engine allows before the last check uses it.
        short_lived, minted_at = self.mint(**DBA, ttl_secs=1), time.monotonic()
        # No `version`: the default has to suit the engine.
        dba = self.mint(**DBA)
        self.sa("CREATE DATABASE app")
        self.sa("CREATE TABLE dbo.items(name nvarchar(50)); INSERT dbo.items VALUES (N'one')", "app")

        group = f"group-{GROUP}"
        for user in ("app-writer", "app-reader", group):
            out = self.query(f"CREATE USER [{user}] FROM EXTERNAL PROVIDER", token=dba)
            self.check(f"CREATE USER {user}", out, "OK")
        out = self.query("CREATE USER [no-such-app] FROM EXTERNAL PROVIDER", token=dba)
        self.check("CREATE USER for an unknown name is refused", out, "SQL ERROR", "no-such-app")
        out = self.query(
            "ALTER ROLE db_datareader ADD MEMBER [app-writer];"
            "ALTER ROLE db_datawriter ADD MEMBER [app-writer];"
            "ALTER ROLE db_datareader ADD MEMBER [app-reader];"
            f"ALTER ROLE db_datareader ADD MEMBER [{group}]",
            token=dba,
        )
        self.check("the server administrator grants roles", out, "OK")

        self.test_sign_in(dba)
        self.test_refusals(dba)
        self.test_graph(dba)

        self.run("restart", "-t", "5", f"{self.name}-azguard")
        self.wait_for_azguard()
        out = self.read_as(WRITER)
        self.check("sign-in works after Azguard restarts", out, "me=app-writer", "OK")

        remaining = 400 - (time.monotonic() - minted_at)
        if remaining > 0:
            print(f"waiting {remaining:.0f} seconds for a token to expire", flush=True)
            time.sleep(remaining)
        self.check("SQL refuses an expired token", self.read(short_lived), "SQL ERROR 18456:")
        self.check("SQL takes a fresh token", self.read(self.mint(**DBA)), "OK")

    READ = "SELECT USER_NAME() AS me, count(*) AS n FROM dbo.items"
    WRITE = "INSERT dbo.items VALUES (N'x'); SELECT USER_NAME() AS me"
    IDENTITY = {
        "IDENTITY_ENDPOINT": f"https://{IDP}/metadata/identity/oauth2/token",
        "IDENTITY_HEADER": MI_HEADER,
    }

    def read(self, token: str) -> str:
        return self.query(self.READ, token=token)

    def read_as(self, client_id: str, query: str = READ, host: str = SQL_HOST) -> str:
        """Runs a query as an app with a managed identity."""
        login = f"Authentication=Active Directory Managed Identity;User Id={client_id}"
        return self.query(query, login=login, host=host, env=self.IDENTITY)

    def test_sign_in(self, dba: str) -> None:
        self.check("managed identity: writer reads", self.read_as(WRITER), "me=app-writer", "OK")
        out = self.read_as(WRITER, self.WRITE)
        self.check("managed identity: writer writes", out, "me=app-writer", "OK")
        self.check("managed identity: reader reads", self.read_as(READER), "me=app-reader", "OK")
        out = self.read_as(READER, self.WRITE)
        self.check("managed identity: reader can't write", out, "SQL ERROR 229:")
        out = self.query(
            self.READ,
            login="Authentication=Active Directory Default",
            env={**self.IDENTITY, "AZURE_CLIENT_ID": WRITER},
        )
        self.check("Active Directory Default", out, "me=app-writer", "OK")
        login = "Authentication=Active Directory Service Principal"
        out = self.query(self.READ, login=f"{login};User Id={WRITER};Password={WRITER_SECRET}")
        self.check("client ID and secret", out, "me=app-writer", "OK")
        out = self.read_as(WRITER, host=SQL_AZURE_HOST)
        self.check("a *.database.windows.net server name", out, "me=app-writer", "OK")

        out = self.read_as(STRANGER)
        self.check("an app with no database user is refused", out, "SQL ERROR 18456:")
        sid = "0x" + uuid.UUID(STRANGER).bytes_le.hex()
        out = self.query(
            f"CREATE USER [app-stranger] WITH SID = {sid}, TYPE = E;"
            "GRANT SELECT ON dbo.items TO [app-stranger]",
            token=dba,
        )
        self.check("CREATE USER by SID", out, "OK")
        out = self.read_as(STRANGER)
        self.check("the user created by SID signs in", out, "me=app-stranger", "OK")
        self.check("DROP USER", self.query("DROP USER [app-stranger]", token=dba), "OK")
        # 916: the engine knows who this is, but the database has no such user.
        self.check("the dropped user is refused", self.read_as(STRANGER), "SQL ERROR 916:")

        member = self.mint(**ANALYST, groups=[GROUP])
        self.check("a group member reads through the group", self.read(member), "OK")
        out = self.read(self.mint(**ANALYST))
        self.check("the same person without the group is refused", out, "SQL ERROR 18456:")

    def test_refusals(self, dba: str) -> None:
        for name, token in (
            ("a Key Vault token", self.mint(**DBA, audience="https://vault.azure.net", version=1)),
            ("a v2.0 token", self.mint(**DBA, version=2)),
            ("another issuer", self.mint(**DBA, issuer=f"https://other.example/{TENANT}/")),
            ("a changed token", forge(dba, oid=ANALYST["oid"])),
        ):
            self.check(f"SQL refuses {name}", self.read(token), "SQL ERROR 18456:")
        roots = {"SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt"}
        out = self.query(self.READ, token=dba, env=roots)
        # 0x80090325, SEC_E_UNTRUSTED_ROOT.
        self.check("the client refuses an untrusted SQL certificate", out, "SQL ERROR -2146893019:")

    def test_graph(self, dba: str) -> None:
        users = f"https://{IDP}/v1.0/users"
        vault = self.mint(**DBA, audience="https://vault.azure.net", version=1)
        for name, token in (("a Key Vault", vault), ("an Azure SQL", dba)):
            status, body = self.http(users, token=token)
            self.check(f"Graph refuses {name} token", f"{status} {body}", "401", "Invalid audience")
        status, body = self.http(users, token=self.mint(**DBA, audience="https://graph.microsoft.com"))
        self.check("Graph takes a Graph token", f"{status} {body}", "200", DBA["upn"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Azguard image to test")
    parser.add_argument("--podman", default=shutil.which("podman"), help="path to Podman")
    parser.add_argument("--keep", action="store_true", help="leave the containers running")
    args = parser.parse_args()
    if not args.podman:
        parser.error("Podman was not found; pass --podman PATH")

    lab = Lab(args.podman, args.image, f"azguard-sql-lab-{secrets.token_hex(4)}")
    print("run:", lab.name, flush=True)
    try:
        lab.up()
        lab.print_versions()
        lab.test()
    finally:
        if args.keep:
            print("kept everything named", lab.name)
        else:
            lab.down()
    print(f"{lab.checks - lab.failures} of {lab.checks} checks passed")
    return 1 if lab.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
