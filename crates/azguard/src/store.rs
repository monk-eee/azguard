//! SQLite WAL persistence for Azguard tenants, apps, users, role assignments, and RS256 signing keys.

use azguard_oidc::certificate::ClientCertificate;
use azguard_oidc::{RsaSigningKey, TokenVersion};
use azuniverse_clock::Clock;
use azuniverse_store::anyspawn::Spawner;
use azuniverse_store::rusqlite::{OptionalExtension as _, params};
use azuniverse_store::{Location, Migration, Schema, Store, StoreError, StoreOptions};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::AtomicI64;

/// Default local development tenant GUID (standard Entra GUID shape, local-only).
pub const DEFAULT_TENANT_ID: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
/// Default local tenant display name.
pub const DEFAULT_TENANT_NAME: &str = "contoso-local";
/// Default local tenant domain alias.
pub const DEFAULT_TENANT_DOMAIN: &str = "contoso.local";
/// Default access token lifetime (1 hour).
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: i64 = 3600;
/// Default refresh token lifetime (14 days).
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: i64 = 14 * 86_400;
/// Default Entra JWT group overage threshold (matches Microsoft Entra ID's 200-group JWT cap).
pub const DEFAULT_GROUP_OVERAGE_THRESHOLD: usize = 200;

const MIGRATION_V1: &str = r"
CREATE TABLE signing_keys (
    kid           TEXT PRIMARY KEY,
    state         TEXT NOT NULL,
    pkcs8_der     BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    retired_at_ms INTEGER
);

CREATE TABLE tenants (
    tenant_id              TEXT PRIMARY KEY,
    name                   TEXT NOT NULL UNIQUE,
    domain                 TEXT NOT NULL UNIQUE,
    access_token_ttl_secs  INTEGER NOT NULL,
    refresh_token_ttl_secs INTEGER NOT NULL
);

CREATE TABLE applications (
    tenant_id            TEXT NOT NULL,
    client_id            TEXT NOT NULL,
    object_id            TEXT NOT NULL,
    display_name         TEXT NOT NULL,
    identifier_uris_json TEXT NOT NULL DEFAULT '[]',
    access_token_version INTEGER NOT NULL DEFAULT 2,
    client_secret        TEXT,
    managed_identity     INTEGER NOT NULL DEFAULT 0,
    app_roles_json       TEXT NOT NULL DEFAULT '[]',
    scopes_json          TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (tenant_id, client_id)
);

CREATE TABLE users (
    tenant_id    TEXT NOT NULL,
    oid          TEXT NOT NULL,
    upn          TEXT NOT NULL,
    display_name TEXT NOT NULL,
    email        TEXT,
    groups_json  TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (tenant_id, oid),
    UNIQUE (tenant_id, upn)
);

CREATE TABLE role_assignments (
    tenant_id          TEXT NOT NULL,
    resource_client_id TEXT NOT NULL,
    principal_oid      TEXT NOT NULL,
    roles_json         TEXT NOT NULL DEFAULT '[]',
    scopes_json        TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (tenant_id, resource_client_id, principal_oid)
);
";

const MIGRATION_V2: &str = r"
ALTER TABLE applications ADD COLUMN redirect_uris_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE auth_codes (
    code_hash             TEXT PRIMARY KEY,
    tenant_id             TEXT NOT NULL,
    client_id             TEXT NOT NULL,
    user_oid              TEXT NOT NULL,
    redirect_uri          TEXT NOT NULL,
    scope                 TEXT NOT NULL,
    nonce                 TEXT,
    code_challenge        TEXT,
    code_challenge_method TEXT,
    expires_at_secs       INTEGER NOT NULL,
    consumed_at_secs      INTEGER
);

CREATE TABLE refresh_tokens (
    token_hash      TEXT PRIMARY KEY,
    family_id       TEXT NOT NULL,
    tenant_id       TEXT NOT NULL,
    client_id       TEXT NOT NULL,
    user_oid        TEXT NOT NULL,
    scope           TEXT NOT NULL,
    issued_at_secs  INTEGER NOT NULL,
    expires_at_secs INTEGER NOT NULL,
    revoked_at_secs INTEGER
);

CREATE INDEX idx_refresh_tokens_family ON refresh_tokens (family_id);

CREATE TABLE device_codes (
    device_code_hash TEXT PRIMARY KEY,
    user_code        TEXT NOT NULL UNIQUE,
    tenant_id        TEXT NOT NULL,
    client_id        TEXT NOT NULL,
    scope            TEXT NOT NULL,
    status           TEXT NOT NULL,
    user_oid         TEXT,
    expires_at_secs  INTEGER NOT NULL
);
";

const MIGRATION_V3: &str = r"
ALTER TABLE tenants ADD COLUMN group_overage_threshold INTEGER NOT NULL DEFAULT 200;

CREATE TABLE revocations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id       TEXT NOT NULL,
    subject_kind    TEXT NOT NULL,
    subject_id      TEXT NOT NULL,
    not_before_secs INTEGER NOT NULL,
    reason          TEXT
);

CREATE INDEX idx_revocations_lookup
    ON revocations (tenant_id, subject_kind, subject_id);
";

const MIGRATION_V4: &str = r"
ALTER TABLE applications ADD COLUMN federated_subjects_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE applications ADD COLUMN federated_issuers_json TEXT NOT NULL DEFAULT '[]';
";

const MIGRATION_V5: &str = r"
ALTER TABLE applications ADD COLUMN certificates_json TEXT NOT NULL DEFAULT '[]';
";

const MIGRATIONS: &[Migration] = &[
    Migration::sql(1, MIGRATION_V1),
    Migration::sql(2, MIGRATION_V2),
    Migration::sql(3, MIGRATION_V3),
    Migration::sql(4, MIGRATION_V4),
    Migration::sql(5, MIGRATION_V5),
];

/// Columns of `applications` in the order [`map_app_row`] reads them.
pub(crate) const APP_COLUMNS: &str = "tenant_id, client_id, object_id, display_name, \
    identifier_uris_json, access_token_version, client_secret, managed_identity, app_roles_json, \
    scopes_json, redirect_uris_json, federated_subjects_json, federated_issuers_json, \
    certificates_json";

/// SQLite schema definition for Azguard (`azguard doctor` and `GuardStore::open`).
pub const GUARD_SCHEMA: Schema = Schema {
    product: "Azguard",
    store: "Guard",
    migrations: MIGRATIONS,
};

/// Persisted tenant configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRecord {
    pub tenant_id: String,
    pub name: String,
    pub domain: String,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub group_overage_threshold: usize,
}

/// Persisted application / service principal registration.
#[derive(Clone)]
pub struct ApplicationRecord {
    pub tenant_id: String,
    pub client_id: String,
    pub object_id: String,
    pub display_name: String,
    pub identifier_uris: Vec<String>,
    pub redirect_uris: Vec<String>,
    pub access_token_version: TokenVersion,
    pub client_secret: Option<String>,
    pub managed_identity: bool,
    pub app_roles: Vec<String>,
    pub scopes: Vec<String>,
    pub federated_subjects: Vec<String>,
    pub federated_issuers: Vec<String>,
    /// Certificates the app may sign client assertions with.
    pub certificates: Vec<ClientCertificate>,
}

impl std::fmt::Debug for ApplicationRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplicationRecord")
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id)
            .field("object_id", &self.object_id)
            .field("display_name", &self.display_name)
            .field("managed_identity", &self.managed_identity)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Persisted synthetic user persona.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub tenant_id: String,
    pub oid: String,
    pub upn: String,
    pub display_name: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
}

/// Persisted role and scope assignment granting `principal_oid` access to `resource_client_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentRecord {
    pub tenant_id: String,
    pub resource_client_id: String,
    pub principal_oid: String,
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
}

/// Lifecycle state of a signing key in the SQLite key ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    Active,
    VerifyOnly,
}

/// Loaded signing key entry with its lifecycle state.
#[derive(Debug, Clone)]
pub struct KeyRingEntry {
    pub key: RsaSigningKey,
    pub state: KeyState,
}

/// Handle to Azguard's SQLite WAL store backed by `azuniverse-store`.
#[derive(Clone)]
pub struct GuardStore {
    pub(crate) store: Store,
    pub(crate) clock: Arc<dyn Clock>,
    /// When old codes and refresh tokens were last deleted, in seconds.
    pub(crate) cleaned: Arc<AtomicI64>,
}

impl GuardStore {
    /// Opens or creates the Azguard store, runs migrations, and ensures a default tenant and
    /// active RSA-2048 signing key exist.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite I/O or migration failures.
    pub async fn open(
        location: Location,
        clock: Arc<dyn Clock>,
        spawner: Spawner,
    ) -> Result<Self, StoreError> {
        let store =
            Store::open_with(location, GUARD_SCHEMA, StoreOptions::default(), spawner).await?;
        let guard = Self {
            store,
            clock,
            cleaned: Arc::default(),
        };
        guard.ensure_defaults().await?;
        Ok(guard)
    }

    /// Reference to the shared injectable clock.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    async fn ensure_defaults(&self) -> Result<(), StoreError> {
        let has_tenant = self
            .store
            .read(|tx| -> Result<bool, StoreError> {
                let count: i64 = tx.query_row("SELECT COUNT(*) FROM tenants", [], |r| r.get(0))?;
                Ok(count > 0)
            })
            .await??;
        if !has_tenant {
            self.upsert_tenant(&TenantRecord {
                tenant_id: DEFAULT_TENANT_ID.to_owned(),
                name: DEFAULT_TENANT_NAME.to_owned(),
                domain: DEFAULT_TENANT_DOMAIN.to_owned(),
                access_token_ttl_secs: DEFAULT_ACCESS_TOKEN_TTL_SECS,
                refresh_token_ttl_secs: DEFAULT_REFRESH_TOKEN_TTL_SECS,
                group_overage_threshold: DEFAULT_GROUP_OVERAGE_THRESHOLD,
            })
            .await?;
        }

        let has_active_key = self
            .store
            .read(|tx| -> Result<bool, StoreError> {
                let count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM signing_keys WHERE state = 'active'",
                    [],
                    |r| r.get(0),
                )?;
                Ok(count > 0)
            })
            .await??;
        if !has_active_key {
            let key = azuniverse_runtime::exec::spawn_blocking(RsaSigningKey::generate)
                .await
                .map_err(|_| StoreError::Closed)?
                .map_err(|_| StoreError::Closed)?;
            self.insert_active_key(&key).await?;
        }
        Ok(())
    }

    /// Persists `key` as the active signing key and demotes prior active keys to `verify_only`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if SQLite write fails.
    pub async fn insert_active_key(&self, key: &RsaSigningKey) -> Result<(), StoreError> {
        let kid = key.kid().to_owned();
        let der = key.pkcs8_der().to_vec();
        let now_ms = self.clock.now_millis();
        self.store
            .write(move |tx| -> Result<(), StoreError> {
                tx.execute(
                    "UPDATE signing_keys SET state = 'verify_only' WHERE state = 'active'",
                    [],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO signing_keys (kid, state, pkcs8_der, created_at_ms, retired_at_ms)
                     VALUES (?1, 'active', ?2, ?3, NULL)",
                    params![kid, der, now_ms],
                )?;
                Ok(())
            })
            .await??;
        Ok(())
    }

    /// Generates a new RSA-2048 signing key off the async executor, promotes it to `active`,
    /// and retains prior keys in `verify_only` state for zero-downtime rotation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if keygen or persistence fails.
    pub async fn rotate_signing_key(&self) -> Result<RsaSigningKey, StoreError> {
        let key = azuniverse_runtime::exec::spawn_blocking(RsaSigningKey::generate)
            .await
            .map_err(|_| StoreError::Closed)?
            .map_err(|_| StoreError::Closed)?;
        self.insert_active_key(&key).await?;
        Ok(key)
    }

    /// Loads all active and verify-only RSA keys (active key first).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite read failure.
    pub async fn load_keys(&self) -> Result<Vec<KeyRingEntry>, StoreError> {
        let rows = self
            .store
            .read(|tx| -> Result<Vec<(String, String, Vec<u8>)>, StoreError> {
                let mut stmt = tx.prepare(
                    "SELECT kid, state, pkcs8_der FROM signing_keys
                     WHERE state IN ('active', 'verify_only')
                     ORDER BY CASE state WHEN 'active' THEN 0 ELSE 1 END, created_at_ms DESC",
                )?;
                let mapped = stmt.query_map([], |row| {
                    let kid: String = row.get(0)?;
                    let state: String = row.get(1)?;
                    let der: Vec<u8> = row.get(2)?;
                    Ok((kid, state, der))
                })?;
                let mut out = Vec::new();
                for item in mapped {
                    out.push(item?);
                }
                Ok(out)
            })
            .await??;

        let mut keys = Vec::with_capacity(rows.len());
        for (kid, state, der) in rows {
            if let Ok(key) = RsaSigningKey::from_pkcs8(der, Some(kid)) {
                let key_state = if state == "active" {
                    KeyState::Active
                } else {
                    KeyState::VerifyOnly
                };
                keys.push(KeyRingEntry {
                    key,
                    state: key_state,
                });
            }
        }
        Ok(keys)
    }

    /// Returns the currently active signing key.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn active_signing_key(&self) -> Result<Option<RsaSigningKey>, StoreError> {
        let row = self
            .store
            .read(|tx| -> Result<Option<(String, Vec<u8>)>, StoreError> {
                Ok(tx
                    .query_row(
                        "SELECT kid, pkcs8_der FROM signing_keys
                         WHERE state = 'active' ORDER BY created_at_ms DESC LIMIT 1",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?)
            })
            .await??;
        Ok(row.and_then(|(kid, der)| RsaSigningKey::from_pkcs8(der, Some(kid)).ok()))
    }

    /// Inserts or updates a tenant record idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on write failure.
    pub async fn upsert_tenant(&self, tenant: &TenantRecord) -> Result<(), StoreError> {
        let t = tenant.clone();
        let threshold = i64::try_from(t.group_overage_threshold).unwrap_or(200);
        self.store
            .write(move |tx| -> Result<(), StoreError> {
                tx.execute(
                    "INSERT INTO tenants (
                        tenant_id, name, domain, access_token_ttl_secs, refresh_token_ttl_secs,
                        group_overage_threshold
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(tenant_id) DO UPDATE SET
                       name = excluded.name,
                       domain = excluded.domain,
                       access_token_ttl_secs = excluded.access_token_ttl_secs,
                       refresh_token_ttl_secs = excluded.refresh_token_ttl_secs,
                       group_overage_threshold = excluded.group_overage_threshold",
                    params![
                        t.tenant_id,
                        t.name,
                        t.domain,
                        t.access_token_ttl_secs,
                        t.refresh_token_ttl_secs,
                        threshold,
                    ],
                )?;
                Ok(())
            })
            .await??;
        Ok(())
    }

    /// Resolves a tenant segment (`{tid}`, name, domain, or `common`/`organizations`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn resolve_tenant(&self, selector: &str) -> Result<Option<TenantRecord>, StoreError> {
        let sel = selector.to_owned();
        self.store
            .read(move |tx| -> Result<Option<TenantRecord>, StoreError> {
                let row = if sel.eq_ignore_ascii_case("common")
                    || sel.eq_ignore_ascii_case("organizations")
                {
                    tx.query_row(
                        "SELECT tenant_id, name, domain, access_token_ttl_secs,
                                refresh_token_ttl_secs, group_overage_threshold
                         FROM tenants ORDER BY rowid ASC LIMIT 1",
                        [],
                        map_tenant_row,
                    )
                    .optional()?
                } else {
                    tx.query_row(
                        "SELECT tenant_id, name, domain, access_token_ttl_secs,
                                refresh_token_ttl_secs, group_overage_threshold
                         FROM tenants
                         WHERE lower(tenant_id) = lower(?1) OR lower(name) = lower(?1) OR lower(domain) = lower(?1)
                         LIMIT 1",
                        params![sel],
                        map_tenant_row,
                    )
                    .optional()?
                };
                Ok(row)
            })
            .await?
    }

    /// Lists all configured tenants.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn list_tenants(&self) -> Result<Vec<TenantRecord>, StoreError> {
        self.store
            .read(|tx| -> Result<Vec<TenantRecord>, StoreError> {
                let mut stmt = tx.prepare(
                    "SELECT tenant_id, name, domain, access_token_ttl_secs,
                            refresh_token_ttl_secs, group_overage_threshold
                     FROM tenants ORDER BY rowid ASC",
                )?;
                let mapped = stmt.query_map([], map_tenant_row)?;
                let mut out = Vec::new();
                for row in mapped {
                    out.push(row?);
                }
                Ok(out)
            })
            .await?
    }

    /// Inserts or updates an application / service principal idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on write failure.
    pub async fn upsert_application(&self, app: &ApplicationRecord) -> Result<(), StoreError> {
        let a = app.clone();
        let uris_json = serde_json::to_string(&a.identifier_uris).unwrap_or_else(|_| "[]".into());
        let redirects_json =
            serde_json::to_string(&a.redirect_uris).unwrap_or_else(|_| "[]".into());
        let roles_json = serde_json::to_string(&a.app_roles).unwrap_or_else(|_| "[]".into());
        let scopes_json = serde_json::to_string(&a.scopes).unwrap_or_else(|_| "[]".into());
        let fed_subjects_json =
            serde_json::to_string(&a.federated_subjects).unwrap_or_else(|_| "[]".into());
        let fed_issuers_json =
            serde_json::to_string(&a.federated_issuers).unwrap_or_else(|_| "[]".into());
        let certificates: Vec<String> = a
            .certificates
            .iter()
            .map(ClientCertificate::to_base64)
            .collect();
        let certificates_json =
            serde_json::to_string(&certificates).unwrap_or_else(|_| "[]".into());
        let ver: i64 = match a.access_token_version {
            TokenVersion::V1 => 1,
            TokenVersion::V2 => 2,
        };
        let mi = i64::from(a.managed_identity);
        self.store
            .write(move |tx| -> Result<(), StoreError> {
                tx.execute(
                    &format!(
                        "INSERT INTO applications ({APP_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                     ON CONFLICT(tenant_id, client_id) DO UPDATE SET
                        object_id = excluded.object_id,
                        display_name = excluded.display_name,
                        identifier_uris_json = excluded.identifier_uris_json,
                        access_token_version = excluded.access_token_version,
                        client_secret = excluded.client_secret,
                        managed_identity = excluded.managed_identity,
                        app_roles_json = excluded.app_roles_json,
                        scopes_json = excluded.scopes_json,
                        redirect_uris_json = excluded.redirect_uris_json,
                        federated_subjects_json = excluded.federated_subjects_json,
                        federated_issuers_json = excluded.federated_issuers_json,
                        certificates_json = excluded.certificates_json"
                    ),
                    params![
                        a.tenant_id,
                        a.client_id,
                        a.object_id,
                        a.display_name,
                        uris_json,
                        ver,
                        a.client_secret,
                        mi,
                        roles_json,
                        scopes_json,
                        redirects_json,
                        fed_subjects_json,
                        fed_issuers_json,
                        certificates_json,
                    ],
                )?;
                Ok(())
            })
            .await??;
        Ok(())
    }

    /// Finds an application within `tenant_id` by `client_id`, `display_name`, or `identifier_uri`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn find_application(
        &self,
        tenant_id: &str,
        selector: &str,
    ) -> Result<Option<ApplicationRecord>, StoreError> {
        let tid = tenant_id.to_owned();
        let sel = selector.to_owned();
        let apps = self.list_applications(&tid).await?;
        Ok(apps.into_iter().find(|a| {
            a.client_id.eq_ignore_ascii_case(&sel)
                || a.display_name.eq_ignore_ascii_case(&sel)
                || a.object_id.eq_ignore_ascii_case(&sel)
                || a.identifier_uris.iter().any(|u| {
                    u.trim_end_matches('/')
                        .eq_ignore_ascii_case(sel.trim_end_matches('/'))
                })
        }))
    }

    /// Lists all applications in `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn list_applications(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ApplicationRecord>, StoreError> {
        let tid = tenant_id.to_owned();
        self.store
            .read(move |tx| -> Result<Vec<ApplicationRecord>, StoreError> {
                let mut stmt = tx.prepare(&format!(
                    "SELECT {APP_COLUMNS} FROM applications WHERE tenant_id = ?1 ORDER BY rowid ASC"
                ))?;
                let mapped = stmt.query_map(params![tid], map_app_row)?;
                let mut out = Vec::new();
                for row in mapped {
                    out.push(row?);
                }
                Ok(out)
            })
            .await?
    }

    /// Resolves the managed-identity application matching optional `client_id`, or the first
    /// `managed_identity = true` app across tenants.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn find_managed_identity(
        &self,
        client_id: Option<&str>,
    ) -> Result<Option<ApplicationRecord>, StoreError> {
        let cid = client_id.map(str::to_owned);
        self.store
            .read(move |tx| -> Result<Option<ApplicationRecord>, StoreError> {
                let row = match cid {
                    Some(id) => tx
                        .query_row(
                            &format!("SELECT {APP_COLUMNS} FROM applications
                             WHERE managed_identity = 1 AND (lower(client_id) = lower(?1) OR lower(object_id) = lower(?1))
                             LIMIT 1"),
                            params![id],
                            map_app_row,
                        )
                        .optional()?,
                    None => tx
                        .query_row(
                            &format!("SELECT {APP_COLUMNS} FROM applications WHERE managed_identity = 1 ORDER BY rowid ASC LIMIT 1"),
                            [],
                            map_app_row,
                        )
                        .optional()?,
                };
                Ok(row)
            })
            .await?
    }

    /// Inserts or updates a synthetic user persona idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on write failure.
    pub async fn upsert_user(&self, user: &UserRecord) -> Result<(), StoreError> {
        let u = user.clone();
        let groups_json = serde_json::to_string(&u.groups).unwrap_or_else(|_| "[]".into());
        self.store
            .write(move |tx| -> Result<(), StoreError> {
                tx.execute(
                    "INSERT INTO users (tenant_id, oid, upn, display_name, email, groups_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(tenant_id, oid) DO UPDATE SET
                        upn = excluded.upn,
                        display_name = excluded.display_name,
                        email = excluded.email,
                        groups_json = excluded.groups_json",
                    params![
                        u.tenant_id,
                        u.oid,
                        u.upn,
                        u.display_name,
                        u.email,
                        groups_json
                    ],
                )?;
                Ok(())
            })
            .await??;
        Ok(())
    }

    /// Finds a user within `tenant_id` by `oid` or `upn`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn find_user(
        &self,
        tenant_id: &str,
        selector: &str,
    ) -> Result<Option<UserRecord>, StoreError> {
        let tid = tenant_id.to_owned();
        let sel = selector.to_owned();
        self.store
            .read(move |tx| -> Result<Option<UserRecord>, StoreError> {
                Ok(tx
                    .query_row(
                        "SELECT tenant_id, oid, upn, display_name, email, groups_json
                         FROM users
                         WHERE tenant_id = ?1 AND (lower(oid) = lower(?2) OR lower(upn) = lower(?2))
                         LIMIT 1",
                        params![tid, sel],
                        map_user_row,
                    )
                    .optional()?)
            })
            .await?
    }

    /// Inserts or updates a role/scope assignment idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on write failure.
    pub async fn upsert_assignment(&self, assignment: &AssignmentRecord) -> Result<(), StoreError> {
        let a = assignment.clone();
        let roles_json = serde_json::to_string(&a.roles).unwrap_or_else(|_| "[]".into());
        let scopes_json = serde_json::to_string(&a.scopes).unwrap_or_else(|_| "[]".into());
        self.store
            .write(move |tx| -> Result<(), StoreError> {
                tx.execute(
                    "INSERT INTO role_assignments (tenant_id, resource_client_id, principal_oid, roles_json, scopes_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(tenant_id, resource_client_id, principal_oid) DO UPDATE SET
                        roles_json = excluded.roles_json,
                        scopes_json = excluded.scopes_json",
                    params![a.tenant_id, a.resource_client_id, a.principal_oid, roles_json, scopes_json],
                )?;
                Ok(())
            })
            .await??;
        Ok(())
    }

    /// Returns `(roles, scopes)` assigned to `principal_oid` for `resource_client_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn roles_and_scopes_for(
        &self,
        tenant_id: &str,
        resource_client_id: &str,
        principal_oid: &str,
    ) -> Result<(Vec<String>, Vec<String>), StoreError> {
        let tid = tenant_id.to_owned();
        let res = resource_client_id.to_owned();
        let oid = principal_oid.to_owned();
        let row: Option<(String, String)> = self
            .store
            .read(move |tx| -> Result<Option<(String, String)>, StoreError> {
                Ok(tx
                    .query_row(
                        "SELECT roles_json, scopes_json FROM role_assignments
                         WHERE tenant_id = ?1 AND lower(resource_client_id) = lower(?2) AND lower(principal_oid) = lower(?3)",
                        params![tid, res, oid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?)
            })
            .await??;
        let Some((roles_json, scopes_json)) = row else {
            return Ok((Vec::new(), Vec::new()));
        };
        let roles: Vec<String> = serde_json::from_str(&roles_json).unwrap_or_default();
        let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
        Ok((roles, scopes))
    }
}

fn map_tenant_row(
    row: &azuniverse_store::rusqlite::Row<'_>,
) -> azuniverse_store::rusqlite::Result<TenantRecord> {
    let threshold: i64 = row.get(5)?;
    Ok(TenantRecord {
        tenant_id: row.get(0)?,
        name: row.get(1)?,
        domain: row.get(2)?,
        access_token_ttl_secs: row.get(3)?,
        refresh_token_ttl_secs: row.get(4)?,
        group_overage_threshold: usize::try_from(threshold)
            .unwrap_or(DEFAULT_GROUP_OVERAGE_THRESHOLD),
    })
}

pub(crate) fn map_app_row(
    row: &azuniverse_store::rusqlite::Row<'_>,
) -> azuniverse_store::rusqlite::Result<ApplicationRecord> {
    let uris_json: String = row.get(4)?;
    let ver: i64 = row.get(5)?;
    let mi: i64 = row.get(7)?;
    let roles_json: String = row.get(8)?;
    let scopes_json: String = row.get(9)?;
    let redirects_json: String = row.get(10)?;
    let fed_subjects_json: String = row.get(11)?;
    let fed_issuers_json: String = row.get(12)?;
    let certificates_json: String = row.get(13)?;
    let certificates: Vec<String> = serde_json::from_str(&certificates_json).unwrap_or_default();
    Ok(ApplicationRecord {
        tenant_id: row.get(0)?,
        client_id: row.get(1)?,
        object_id: row.get(2)?,
        display_name: row.get(3)?,
        identifier_uris: serde_json::from_str(&uris_json).unwrap_or_default(),
        redirect_uris: serde_json::from_str(&redirects_json).unwrap_or_default(),
        access_token_version: if ver == 1 {
            TokenVersion::V1
        } else {
            TokenVersion::V2
        },
        client_secret: row.get(6)?,
        managed_identity: mi != 0,
        app_roles: serde_json::from_str(&roles_json).unwrap_or_default(),
        scopes: serde_json::from_str(&scopes_json).unwrap_or_default(),
        federated_subjects: serde_json::from_str(&fed_subjects_json).unwrap_or_default(),
        federated_issuers: serde_json::from_str(&fed_issuers_json).unwrap_or_default(),
        certificates: certificates
            .iter()
            .filter_map(|text| ClientCertificate::parse(text).ok())
            .collect(),
    })
}

pub(crate) fn map_user_row(
    row: &azuniverse_store::rusqlite::Row<'_>,
) -> azuniverse_store::rusqlite::Result<UserRecord> {
    let groups_json: String = row.get(5)?;
    Ok(UserRecord {
        tenant_id: row.get(0)?,
        oid: row.get(1)?,
        upn: row.get(2)?,
        display_name: row.get(3)?,
        email: row.get(4)?,
        groups: serde_json::from_str(&groups_json).unwrap_or_default(),
    })
}
