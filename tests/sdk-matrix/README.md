# Azguard 5-SDK DefaultAzureCredential Matrix

Verifies that unmodified official Azure Identity SDKs across **`.NET`**,
**`Python`**, **`JavaScript`**, **`Java`**, and **`Go`** acquire valid
**RS256** Entra tokens from `azguard serve --in-memory` in a scrubbed
environment using only `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`. The probes ask for
Azure Storage, so the driver expects the v1.0 token Entra issues for it: `ver` `1.0`
and the `/<tenant>/` issuer
([ADR-0007](../../docs/adr.d/0007-v1-tokens-for-first-party-azure-resources.md)).

Run offline driver tests:

```sh
python -m unittest discover -s tests/sdk-matrix -p "test_*.py"
```

Run one SDK probe locally (example: Python):

```sh
python tests/sdk-matrix/run_matrix.py --azguard target/debug/azguard --sdk python --work-dir /tmp/azguard-sdk --venv /tmp/azguard-venv
```
