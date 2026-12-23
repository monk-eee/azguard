"""Sign in with MSAL for Python and Azure Identity. Started by run.py."""

import base64
import hashlib
import json
import os
from urllib.parse import parse_qsl, urlsplit

from azure.identity import CertificateCredential
import msal
import requests

env = os.environ
AUTHORITY = f"{env['AUTHORITY']}/{env['TENANT']}"
REDIRECT = "http://localhost:3000/callback"
session = requests.Session()
session.verify = env["CA"]


def claims(token: str) -> dict:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def expect(name: str, result: dict, app: str) -> dict:
    assert "access_token" in result, f"{name}: {result.get('error')}: {result.get('error_description')}"
    found = claims(result["access_token"])
    assert found["azp"] == app or found["appid"] == app, f"{name}: {found}"
    print(f"ok   MSAL for Python {msal.__version__}: {name}")
    return found


def check(kind: str, app_id: str, api: str, credential: object) -> None:
    app = msal.ConfidentialClientApplication(
        app_id,
        authority=AUTHORITY,
        client_credential=credential,
        instance_discovery=False,
        http_client=session,
    )
    scopes = [f"{api}/access"]
    flow = app.initiate_auth_code_flow(
        scopes, redirect_uri=REDIRECT, prompt="none", login_hint="alice@contoso.local"
    )
    reply = session.get(flow["auth_uri"], allow_redirects=False)
    assert reply.status_code in (302, 303), reply.text
    answer = dict(parse_qsl(urlsplit(reply.headers["Location"]).query))
    first = app.acquire_token_by_auth_code_flow(flow, answer)
    user = expect(f"{kind}, authorization code", first, app_id)

    [account] = app.get_accounts()
    renewed = app.acquire_token_silent(scopes, account, force_refresh=True)
    assert renewed and renewed["access_token"] != first["access_token"], renewed
    assert expect(f"{kind}, refresh token", renewed, app_id)["oid"] == user["oid"]

    on_behalf = app.acquire_token_on_behalf_of(renewed["access_token"], ["api://orders/read"])
    assert expect(f"{kind}, on behalf of", on_behalf, app_id)["oid"] == user["oid"]
    expect(f"{kind}, client credentials", app.acquire_token_for_client(["api://orders/.default"]), app_id)


with open(env["KEY"], encoding="ascii") as key, open(env["CERTIFICATE"], encoding="ascii") as cert:
    private_key, certificate = key.read(), cert.read()
der = base64.b64decode("".join(certificate.splitlines()[1:-1]))
check(
    "certificate by thumbprint",
    env["WEB"],
    "api://web",
    {"private_key": private_key, "thumbprint": hashlib.sha1(der).hexdigest()},
)
check(
    "certificate",
    env["WEB"],
    "api://web",
    {"private_key": private_key, "public_certificate": certificate},
)
check("workload identity", env["WORKLOAD"], "api://workload", {"client_assertion": env["WORKLOAD_ASSERTION"]})

token = CertificateCredential(
    env["TENANT"],
    env["WEB"],
    certificate_data=(private_key + certificate).encode(),
    authority=env["AUTHORITY"],
    disable_instance_discovery=True,
    connection_verify=env["CA"],
).get_token("api://orders/.default")
assert claims(token.token)["azp"] == env["WEB"]
print("ok   Azure Identity for Python: CertificateCredential")
