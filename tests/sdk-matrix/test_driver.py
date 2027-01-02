"""Offline unit tests for Azguard's 5-SDK matrix driver."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_matrix


class MatrixDriverTests(unittest.TestCase):
    def test_scrubbed_env_strips_azure_ambient_vars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = run_matrix.build_scrubbed_env(
                {
                    "PATH": "/usr/bin",
                    "AZURE_CLIENT_ID": "should-not-leak",
                    "MSI_ENDPOINT": "should-not-leak",
                    "AZ_ACCESS_TOKEN": "should-not-leak",
                },
                "http://127.0.0.1:10050/metadata/identity/oauth2/token",
                "ephemeral-secret",
                Path(tmp),
            )
            self.assertNotIn("AZURE_CLIENT_ID", env)
            self.assertNotIn("MSI_ENDPOINT", env)
            self.assertNotIn("AZ_ACCESS_TOKEN", env)
            self.assertEqual(
                env["IDENTITY_ENDPOINT"],
                "http://127.0.0.1:10050/metadata/identity/oauth2/token",
            )
            self.assertEqual(env["IDENTITY_HEADER"], "ephemeral-secret")

    def test_verify_probe_output_enforces_rs256_kid_and_claims(self) -> None:
        valid = json.dumps(
            {
                "ok": True,
                "sdk": "python",
                "token_sha256": "a" * 64,
                "header": {"alg": "RS256", "kid": "azg-1"},
                "claims": {
                    "iss": f"http://127.0.0.1:10050/{run_matrix.DEFAULT_TENANT}/",
                    "tid": run_matrix.DEFAULT_TENANT,
                    "aud": "https://storage.azure.com",
                    "idtyp": "app",
                    "oid": "00000000-0000-4000-8000-000000000002",
                    "ver": "1.0",
                },
            }
        )
        self.assertEqual(
            run_matrix.verify_probe_output(
                valid,
                "python",
                f"http://127.0.0.1:10050/{run_matrix.DEFAULT_TENANT}/",
                {"azg-1"},
            ),
            [],
        )

        # Reject wrong algorithm (ES256 instead of RS256) and missing oid.
        bad = json.dumps(
            {
                "ok": True,
                "sdk": "python",
                "token_sha256": "a" * 64,
                "header": {"alg": "ES256", "kid": "unknown"},
                "claims": {
                    "iss": f"http://127.0.0.1:10050/{run_matrix.DEFAULT_TENANT}/",
                    "tid": run_matrix.DEFAULT_TENANT,
                    "aud": "https://storage.azure.com",
                    "idtyp": "app",
                },
            }
        )
        failures = run_matrix.verify_probe_output(
            bad,
            "python",
            f"http://127.0.0.1:10050/{run_matrix.DEFAULT_TENANT}/",
            {"azg-1"},
        )
        self.assertTrue(any("RS256" in f for f in failures))
        self.assertTrue(any("kid" in f for f in failures))
        self.assertTrue(any("oid" in f for f in failures))
        self.assertTrue(any("ver" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
