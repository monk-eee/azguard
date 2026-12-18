"""Official azure-identity DefaultAzureCredential spike probe."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from typing import Any

from azure.identity import DefaultAzureCredential

DEFAULT_SCOPE = "https://storage.azure.com/.default"


def _decode_jwt_part(segment: str) -> dict[str, Any]:
    padding = "=" * (-len(segment) % 4)
    decoded = base64.urlsafe_b64decode(segment + padding)
    parsed = json.loads(decoded.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JWT segment did not decode to a JSON object")
    return parsed


def _sanitize(text: str) -> str:
    secret = os.environ.get("IDENTITY_HEADER", "")
    if secret:
        text = text.replace(secret, "<redacted>")
    return text


def main() -> int:
    scope = os.environ.get("AZUNIVERSE_SCOPE") or DEFAULT_SCOPE
    try:
        credential = DefaultAzureCredential()
        access_token = credential.get_token(scope)
        parts = access_token.token.split(".")
        if len(parts) != 3:
            raise ValueError(f"Expected 3-segment JWT, got {len(parts)} segment(s)")
        header = _decode_jwt_part(parts[0])
        claims = _decode_jwt_part(parts[1])
        token_sha256 = hashlib.sha256(access_token.token.encode("utf-8")).hexdigest()
        print(
            json.dumps(
                {
                    "ok": True,
                    "sdk": "python",
                    "scope": scope,
                    "token_sha256": token_sha256,
                    "header": header,
                    "claims": claims,
                    "expires_on": access_token.expires_on,
                },
                sort_keys=True,
            )
        )
        return 0
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps(
                {
                    "ok": False,
                    "sdk": "python",
                    "scope": scope,
                    "error_type": type(exc).__name__,
                    "error": _sanitize(str(exc)),
                },
                sort_keys=True,
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
