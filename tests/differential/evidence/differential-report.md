# Azguard vs Live Microsoft Entra ID Differential Report

Summary: **4/8 exact**, **4 mismatch**.

| Scenario | Verdict | Differences |
| --- | --- | --- |
| `client_credentials_token_shape` | `mismatch` | `$.core_claims_missing.length`: entra=`2` vs azguard=`0`; `$.core_claims_present.length`: entra=`8` vs azguard=`10`; `$.core_claims_present[6]`: entra=`tid` vs azguard=`oid`; `$.core_claims_present[7]`: entra=`ver` vs azguard=`sub` |
| `error_missing_grant_type` | `exact` | none |
| `error_missing_scope` | `mismatch` | `$.first_error_code`: entra=`7000216` vs azguard=`700016` |
| `error_unknown_client` | `mismatch` | `$.error`: entra=`unauthorized_client` vs azguard=`invalid_client`; `$.status`: entra=`400` vs azguard=`401` |
| `instance_discovery` | `exact` | none |
| `jwks_v2_keys` | `mismatch` | `$.has_issuer_template`: entra=`False` vs azguard=`True`; `$.has_x5c`: entra=`True` vs azguard=`False` |
| `oidc_v1_discovery` | `exact` | none |
| `oidc_v2_discovery` | `exact` | none |
