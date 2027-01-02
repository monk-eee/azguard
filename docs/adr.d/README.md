# Architecture decision records

The [specification](../specs/azguard.md) describes the target.
An ADR records a bounded choice, alternatives, consequences and falsifiable
verification criteria. Start with the [template](template.md).

## Status

A decision remains **Proposed** until reviewed and its implementing change
merges, then becomes **Accepted**. A later replacement marks the earlier
record **Superseded by ADR-NNNN**. **Rejected** and **Deprecated** retain
decisions and their history. Status is not proof that all verification
criteria have been met; record missing evidence explicitly.

Number records consecutively from 0001, with no gaps or duplicate numbers.
Keep each status identical here and in the record. The
[docs audit](../../scripts/audit-docs.py) checks this relationship.

| Record | Status |
| --- | --- |
| [ADR-0001: Two-crate workspace, pure-Rust RSA-2048 + `ring` RS256, and `v0.1.0` Entra contract](0001-workspace-rs256-and-entra-v01-contract.md) | Accepted |
| [ADR-0002: Interactive persona login (Auth Code + PKCE), ID tokens, rotating refresh tokens, and Device Code flow](0002-interactive-pkce-refresh-and-device-code.md) | Accepted |
| [ADR-0003: On-Behalf-Of (`jwt-bearer`), group overage, opt-in Graph shim, and CAE revocation](0003-obo-group-overage-graph-shim-and-cae.md) | Accepted |
| [ADR-0004: Full Entra protocol (UserInfo, IMDS, Workload Identity), expanded Graph shim, Admin Directory, and CLI](0004-full-entra-protocol-directory-admin-and-graph.md) | Accepted |
| [ADR-0005: Azure SQL Database sign-in](0005-azure-sql-sign-in.md) | Accepted |
| [ADR-0006: Serve the shared directory contract](0006-serve-the-shared-directory-contract.md) | Accepted |
| [ADR-0007: v1.0 access tokens for first-party Azure resources](0007-v1-tokens-for-first-party-azure-resources.md) | Accepted |
| [ADR-0008: Order revocations within a second by sequence number](0008-order-revocations-within-a-second.md) | Proposed |
