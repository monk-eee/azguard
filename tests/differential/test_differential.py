"""Offline unit tests for Azguard's live-Entra differential sanitizer and diff engine."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sanitize import assert_sanitized, diff_reports, render_markdown, sanitize_value  # noqa: E402


class DifferentialSanitizeTests(unittest.TestCase):
    def test_sanitizes_hosts_jwts_uuids_and_explicit_secrets(self) -> None:
        raw = {
            "authority": "https://login.microsoftonline.com/d43c177c-b088-432a-85bc-091d9809954f/v2.0",
            "local": "http://127.0.0.1:10050/6f1c2a7e-0d5b-4c1e-9a3f-2b8d4e6f7a10/v2.0",
            "token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIzNA",
            "note": "secret=my-temp-secret-value",
        }
        clean = sanitize_value(raw, extra_secrets=("my-temp-secret-value",))
        assert_sanitized(clean, extra_secrets=("my-temp-secret-value",))
        self.assertEqual(clean["authority"], "<authority>/<uuid>/v2.0")
        self.assertEqual(clean["local"], "<authority>/<uuid>/v2.0")
        self.assertEqual(clean["token"], "<jwt>")
        self.assertEqual(clean["note"], "secret=<redacted>")

    def test_assert_sanitized_rejects_leaked_secrets(self) -> None:
        with self.assertRaises(ValueError):
            assert_sanitized({"host": "https://login.microsoftonline.com/common"})
        with self.assertRaises(ValueError):
            assert_sanitized({"tid": "d43c177c-b088-432a-85bc-091d9809954f"})

    def test_diff_reports_and_markdown(self) -> None:
        entra = {"scenarios": {"a": {"status": 200}, "b": {"status": 400, "code": 900144}}}
        azg = {"scenarios": {"a": {"status": 200}, "b": {"status": 401, "code": 900144}}}
        rep = diff_reports(entra, azg)
        self.assertEqual(rep["summary"], {"total": 2, "exact": 1, "mismatch": 1})
        md = render_markdown(rep)
        self.assertIn("1/2 exact", md)
        self.assertIn("`b`", md)


if __name__ == "__main__":
    unittest.main()
