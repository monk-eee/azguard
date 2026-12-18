//! Load & latency benchmark suite for Azguard built directly on `azuniverse-bench` (`=0.2.1`).
//!
//! Run with:
//! `cargo run --release --locked -p azguard --example bench`

use azguard_oidc::claims::{
    EntraClaims, IdentityType, TokenVersion, mint_rs256_jwt, verify_rs256_jwt,
};
use azguard_oidc::keys::RsaSigningKey;
use azuniverse_bench::{Operation, RunConfig, process_rss_bytes, run};
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let iterations: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let concurrency: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);

    let boot = BootOptions::new("azguard-bench");
    let report = block_on_with(&boot, |_| async move {
        let key = Arc::new(RsaSigningKey::generate().map_err(|e| e.to_string())?);
        let jwk = Arc::new(key.to_jwk(Some("http://127.0.0.1:10050/{tenantid}/v2.0".to_owned())));
        let base_claims = Arc::new(EntraClaims {
            aud: "4b747966-149a-46f6-9002-10d31530f106".to_owned(),
            iss: "http://127.0.0.1:10050/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0".to_owned(),
            iat: 1_765_000_000,
            nbf: 1_765_000_000,
            exp: 1_765_003_600,
            tid: "72f988bf-86f1-41af-91ab-2d7cd011db47".to_owned(),
            oid: "22222222-2222-4222-8222-222222222222".to_owned(),
            sub: "22222222-2222-4222-8222-222222222222".to_owned(),
            azp: Some("357ce9aa-b161-4be3-9f01-26c9536a5155".to_owned()),
            azpacr: Some("1".to_owned()),
            appid: Some("357ce9aa-b161-4be3-9f01-26c9536a5155".to_owned()),
            idtyp: Some(IdentityType::App.as_claim().to_owned()),
            ver: TokenVersion::V2.as_claim().to_owned(),
            roles: vec!["Admin".to_owned()],
            scp: None,
            upn: None,
            name: None,
            preferred_username: None,
            email: None,
            groups: Vec::new(),
            claim_names: BTreeMap::new(),
            claim_sources: BTreeMap::new(),
            xms_cc: vec!["CP1".to_owned()],
            uti: "bench-uti".to_owned(),
            rh: "0.AZGUARD".to_owned(),
        });

        let sample_jwt = Arc::new(
            mint_rs256_jwt(&key, &base_claims)
                .map_err(|e| e.to_string())?
                .into_string(),
        );

        let cfg = RunConfig {
            concurrency,
            warmup_per_worker: 10,
            max_iterations: iterations,
            max_duration: Duration::from_secs(30),
        };

        let mint_key = Arc::clone(&key);
        let mint_claims = Arc::clone(&base_claims);
        let mint_report = run(cfg, move |_op: Operation| {
            let k = Arc::clone(&mint_key);
            let c = Arc::clone(&mint_claims);
            async move { mint_rs256_jwt(&k, &c).map(|_| ()) }
        })
        .await
        .map_err(|e| e.to_string())?;

        let verify_jwk = Arc::clone(&jwk);
        let verify_tok = Arc::clone(&sample_jwt);
        let verify_report = run(cfg, move |_op: Operation| {
            let j = Arc::clone(&verify_jwk);
            let t = Arc::clone(&verify_tok);
            async move { verify_rs256_jwt(&t, &[j.as_ref()]).map(|_| ()) }
        })
        .await
        .map_err(|e| e.to_string())?;

        let rss_bytes = process_rss_bytes(std::process::id());
        Ok::<_, String>(json!({
            "product": "azguard",
            "concurrency": concurrency,
            "iterations": iterations,
            "rss_bytes": rss_bytes,
            "rs256_mint": mint_report,
            "rs256_verify": verify_report,
        }))
    })
    .map_err(|e| e.to_string())??;

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
