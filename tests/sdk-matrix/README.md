# Azguard 5-SDK DefaultAzureCredential Matrix

Verifies that unmodified official Azure Identity SDKs across **`.NET`**,
**`Python`**, **`JavaScript`**, **`Java`**, and **`Go`** acquire valid
**RS256** Entra v2.0 tokens from `azguard serve --in-memory` in a scrubbed
environment using only `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`.

Run offline driver tests:

```sh
python -m unittest discover -s tests/sdk-matrix -p "test_*.py"
```

Run one SDK probe locally (example: Python):

```sh
python tests/sdk-matrix/run_matrix.py --azguard target/debug/azguard --sdk python --work-dir /tmp/azguard-sdk --venv /tmp/azguard-venv
```
