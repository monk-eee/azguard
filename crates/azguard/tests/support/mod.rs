//! The admin API token the in-process test servers require (azuniverse ADR-0031).
// Each test crate uses only some of these.
#![allow(dead_code)]

use azuniverse_runtime::{
    AdminAuth, AdminToken, ProductEnv, RuntimeArgs, RuntimeConfig, RuntimeDefaults,
};

/// The token every in-process test server checks.
pub const ADMIN_TOKEN: &str = "azadm_test_0123456789abcdef0123456789abcdef";

/// Paths on the admin listener that need the token. The sign-in and token listener has none of
/// these, so helpers that serve both listeners can tell them apart by path.
const ADMIN_PREFIXES: [&str; 5] = ["/admin/", "/clock/", "/faults", "/status", "/metrics"];

/// The admin check for [`ADMIN_TOKEN`].
pub fn admin_auth() -> AdminAuth {
    AdminAuth::new("azguard", AdminToken::parse(ADMIN_TOKEN).expect("token"))
}

/// `Bearer <ADMIN_TOKEN>` for an admin path, unless the caller sends its own `Authorization`.
pub fn admin_authorization(path: &str, headers: &[(&str, &str)]) -> Option<String> {
    let own = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("authorization"));
    (!own && ADMIN_PREFIXES.iter().any(|prefix| path.starts_with(prefix)))
        .then(|| format!("Bearer {ADMIN_TOKEN}"))
}

/// Resolves `args` as `azguard` does, without reading this process's variables.
pub fn resolve(args: RuntimeArgs) -> RuntimeConfig {
    args.resolve_in(
        &RuntimeDefaults {
            product: "azguard",
            admin_port: 0,
            location: std::path::PathBuf::from("./data"),
        },
        &ProductEnv::default(),
    )
    .expect("runtime")
}
