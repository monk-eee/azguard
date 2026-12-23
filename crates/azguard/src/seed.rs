//! Declarative idempotent `azguard.toml` seeding built on `azuniverse-seed` (`=0.3.0`).

use crate::store::{
    ApplicationRecord, AssignmentRecord, DEFAULT_ACCESS_TOKEN_TTL_SECS,
    DEFAULT_GROUP_OVERAGE_THRESHOLD, DEFAULT_REFRESH_TOKEN_TTL_SECS, GuardStore, TenantRecord,
    UserRecord,
};
use azguard_oidc::{ClientCertificate, TokenVersion};
use azuniverse_clock::parse_duration;
use azuniverse_seed::{DEFAULT_MAX_SEED_FILE_BYTES, load_seed_file, parse_seed_str};
use ohno::{AppError, IntoAppError as _};
use serde::Deserialize;
use std::path::Path;
use uuid::Uuid;

/// Top-level `azguard.toml` seed document.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedDocument {
    #[serde(default)]
    pub tenants: Vec<TenantSeed>,
    #[serde(default)]
    pub apps: Vec<AppSeed>,
    #[serde(default)]
    pub users: Vec<UserSeed>,
    #[serde(default)]
    pub assignments: Vec<AssignmentSeed>,
}

/// One `[[tenants]]` entry in `azguard.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantSeed {
    pub id: String,
    pub name: String,
    pub domain: String,
    pub access_token_ttl: Option<String>,
    pub refresh_token_ttl: Option<String>,
    pub group_overage_threshold: Option<usize>,
}

/// One `[[apps]]` entry in `azguard.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppSeed {
    pub tenant: String,
    pub client_id: String,
    pub object_id: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub identifier_uris: Vec<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    pub access_token_version: Option<u8>,
    pub client_secret: Option<String>,
    #[serde(default)]
    pub managed_identity: bool,
    #[serde(default)]
    pub app_roles: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub federated_subjects: Vec<String>,
    #[serde(default)]
    pub federated_issuers: Vec<String>,
    /// PEM certificates the app may sign in with instead of a secret.
    #[serde(default)]
    pub certificates: Vec<String>,
}

/// One `[[users]]` entry in `azguard.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserSeed {
    pub tenant: String,
    pub oid: String,
    pub upn: String,
    pub name: String,
    pub email: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

/// One `[[assignments]]` entry in `azguard.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentSeed {
    pub tenant: String,
    pub resource: String,
    pub principal: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Summary of seeded records applied to [`GuardStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedSummary {
    pub tenants: usize,
    pub apps: usize,
    pub users: usize,
    pub assignments: usize,
}

/// Loads an `azguard.toml` seed file from disk and applies it idempotently.
///
/// # Errors
///
/// Returns [`AppError`] on file I/O, TOML validation, or unresolved reference errors.
pub async fn apply_seed_file(store: &GuardStore, path: &Path) -> Result<SeedSummary, AppError> {
    let doc: SeedDocument = load_seed_file(path, DEFAULT_MAX_SEED_FILE_BYTES)
        .into_app_err("failed to load Azguard seed file")?;
    apply_seed_document(store, &doc).await
}

/// Parses an in-memory `azguard.toml` string and applies it idempotently.
///
/// # Errors
///
/// Returns [`AppError`] on TOML validation or unresolved reference errors.
pub async fn apply_seed_str(store: &GuardStore, toml_text: &str) -> Result<SeedSummary, AppError> {
    let doc: SeedDocument =
        parse_seed_str(toml_text).into_app_err("failed to parse Azguard seed TOML")?;
    apply_seed_document(store, &doc).await
}

/// Applies a parsed [`SeedDocument`] idempotently into `store`.
///
/// # Errors
///
/// Returns [`AppError`] if a duration, UUID, tenant, resource, or principal reference is invalid.
pub async fn apply_seed_document(
    store: &GuardStore,
    doc: &SeedDocument,
) -> Result<SeedSummary, AppError> {
    for t in &doc.tenants {
        validate_uuid(&t.id, "tenant.id")?;
        let access_ttl = match &t.access_token_ttl {
            Some(raw) => i64::try_from(
                parse_duration(raw)
                    .into_app_err("invalid tenant.access_token_ttl ISO-8601 duration")?
                    .as_secs(),
            )
            .unwrap_or(DEFAULT_ACCESS_TOKEN_TTL_SECS),
            None => DEFAULT_ACCESS_TOKEN_TTL_SECS,
        };
        let refresh_ttl = match &t.refresh_token_ttl {
            Some(raw) => i64::try_from(
                parse_duration(raw)
                    .into_app_err("invalid tenant.refresh_token_ttl ISO-8601 duration")?
                    .as_secs(),
            )
            .unwrap_or(DEFAULT_REFRESH_TOKEN_TTL_SECS),
            None => DEFAULT_REFRESH_TOKEN_TTL_SECS,
        };
        store
            .upsert_tenant(&TenantRecord {
                tenant_id: t.id.clone(),
                name: t.name.clone(),
                domain: t.domain.clone(),
                access_token_ttl_secs: access_ttl.max(1),
                refresh_token_ttl_secs: refresh_ttl.max(1),
                group_overage_threshold: t
                    .group_overage_threshold
                    .unwrap_or(DEFAULT_GROUP_OVERAGE_THRESHOLD),
            })
            .await
            .into_app_err("failed to persist seeded tenant")?;
    }

    for a in &doc.apps {
        let tenant = resolve_seed_tenant(store, &a.tenant).await?;
        validate_uuid(&a.client_id, "app.client_id")?;
        let object_id = match &a.object_id {
            Some(oid) => {
                validate_uuid(oid, "app.object_id")?;
                oid.clone()
            }
            None => a.client_id.clone(),
        };
        let version = match a.access_token_version.unwrap_or(2) {
            1 => TokenVersion::V1,
            2 => TokenVersion::V2,
            other => {
                return Err(ohno::app_err!(
                    "app '{}' has invalid access_token_version {other} (expected 1 or 2)",
                    a.display_name
                ));
            }
        };
        let certificates = a
            .certificates
            .iter()
            .map(|text| ClientCertificate::parse(text))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| ohno::app_err!("app '{}': {err}", a.display_name))?;
        store
            .upsert_application(&ApplicationRecord {
                tenant_id: tenant.tenant_id,
                client_id: a.client_id.clone(),
                object_id,
                display_name: a.display_name.clone(),
                identifier_uris: a.identifier_uris.clone(),
                redirect_uris: a.redirect_uris.clone(),
                access_token_version: version,
                client_secret: a.client_secret.clone(),
                managed_identity: a.managed_identity,
                app_roles: a.app_roles.clone(),
                scopes: a.scopes.clone(),
                federated_subjects: a.federated_subjects.clone(),
                federated_issuers: a.federated_issuers.clone(),
                certificates,
            })
            .await
            .into_app_err("failed to persist seeded application")?;
    }

    for u in &doc.users {
        let tenant = resolve_seed_tenant(store, &u.tenant).await?;
        validate_uuid(&u.oid, "user.oid")?;
        store
            .upsert_user(&UserRecord {
                tenant_id: tenant.tenant_id,
                oid: u.oid.clone(),
                upn: u.upn.clone(),
                display_name: u.name.clone(),
                email: u.email.clone(),
                groups: u.groups.clone(),
            })
            .await
            .into_app_err("failed to persist seeded user")?;
    }

    for assign in &doc.assignments {
        let tenant = resolve_seed_tenant(store, &assign.tenant).await?;
        let resource = store
            .find_application(&tenant.tenant_id, &assign.resource)
            .await
            .into_app_err("failed to look up assignment resource")?
            .ok_or_else(|| {
                ohno::app_err!(
                    "assignment references unknown resource '{}' in tenant '{}'",
                    assign.resource,
                    tenant.name
                )
            })?;

        let principal_oid = if let Some(user) = store
            .find_user(&tenant.tenant_id, &assign.principal)
            .await
            .into_app_err("failed to look up assignment user")?
        {
            user.oid
        } else if let Some(app) = store
            .find_application(&tenant.tenant_id, &assign.principal)
            .await
            .into_app_err("failed to look up assignment application")?
        {
            app.object_id
        } else {
            return Err(ohno::app_err!(
                "assignment references unknown principal '{}' in tenant '{}'",
                assign.principal,
                tenant.name
            ));
        };

        store
            .upsert_assignment(&AssignmentRecord {
                tenant_id: tenant.tenant_id,
                resource_client_id: resource.client_id,
                principal_oid,
                roles: assign.roles.clone(),
                scopes: assign.scopes.clone(),
            })
            .await
            .into_app_err("failed to persist seeded assignment")?;
    }

    Ok(SeedSummary {
        tenants: doc.tenants.len(),
        apps: doc.apps.len(),
        users: doc.users.len(),
        assignments: doc.assignments.len(),
    })
}

async fn resolve_seed_tenant(store: &GuardStore, selector: &str) -> Result<TenantRecord, AppError> {
    store
        .resolve_tenant(selector)
        .await
        .into_app_err("failed to resolve seeded tenant")?
        .ok_or_else(|| ohno::app_err!("seed references unknown tenant '{selector}'"))
}

fn validate_uuid(raw: &str, field: &str) -> Result<(), AppError> {
    Uuid::parse_str(raw)
        .map(|_| ())
        .map_err(|_| ohno::app_err!("{field} '{raw}' is not a valid UUID"))
}
