//! Directory CRUD, signing key management, pending device code queries, and IMDS selectors
//! over Azguard's SQLite WAL store.

use crate::store::{
    ApplicationRecord, AssignmentRecord, GuardStore, UserRecord, map_app_row, map_user_row,
};
use azguard_oidc::RsaSigningKey;
use azuniverse_store::StoreError;
use azuniverse_store::rusqlite::{OptionalExtension as _, params};
use serde::{Deserialize, Serialize};

/// Non-secret metadata view of one signing key in the SQLite key ring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeySummary {
    pub kid: String,
    pub x5t: String,
    pub state: String,
    pub created_at_ms: i64,
}

/// Outcome of attempting to retire/delete a signing key by `kid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteKeyOutcome {
    Deleted,
    ActiveKeyRefused,
    NotFound,
}

/// Redacted view of a pending unexpired device code (never exposes `device_code_hash`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingDeviceCodeView {
    pub user_code: String,
    pub client_id: String,
    pub tenant_id: String,
    pub scope: String,
    pub expires_at_ms: i64,
}

impl GuardStore {
    /// Lists metadata for all active and verify-only signing keys (active key first).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite read failure.
    pub async fn list_key_summaries(&self) -> Result<Vec<KeySummary>, StoreError> {
        type RawKeyRow = (String, String, Vec<u8>, i64);
        let rows = self
            .store
            .read(|tx| -> Result<Vec<RawKeyRow>, StoreError> {
                let mut stmt = tx.prepare(
                    "SELECT kid, state, pkcs8_der, created_at_ms FROM signing_keys
                         WHERE state IN ('active', 'verify_only')
                         ORDER BY CASE state WHEN 'active' THEN 0 ELSE 1 END, created_at_ms DESC",
                )?;
                let mapped = stmt.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?;
                let mut out = Vec::new();
                for item in mapped {
                    out.push(item?);
                }
                Ok(out)
            })
            .await??;

        let mut summaries = Vec::with_capacity(rows.len());
        for (kid, state, der, created_at_ms) in rows {
            if let Ok(key) = RsaSigningKey::from_pkcs8(der, Some(kid.clone())) {
                summaries.push(KeySummary {
                    kid,
                    x5t: key.x5t().to_owned(),
                    state,
                    created_at_ms,
                });
            }
        }
        Ok(summaries)
    }

    /// Deletes a non-active verification key by `kid`. Refuses to delete an active signing key.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite write failure.
    pub async fn delete_key(&self, kid: &str) -> Result<DeleteKeyOutcome, StoreError> {
        let target = kid.to_owned();
        self.store
            .write(move |tx| -> Result<DeleteKeyOutcome, StoreError> {
                let state: Option<String> = tx
                    .query_row(
                        "SELECT state FROM signing_keys WHERE kid = ?1",
                        params![target],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(state) = state else {
                    return Ok(DeleteKeyOutcome::NotFound);
                };
                if state == "active" {
                    return Ok(DeleteKeyOutcome::ActiveKeyRefused);
                }
                tx.execute("DELETE FROM signing_keys WHERE kid = ?1", params![target])?;
                Ok(DeleteKeyOutcome::Deleted)
            })
            .await?
    }

    /// Lists all applications across every tenant.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite read failure.
    pub async fn list_all_applications(&self) -> Result<Vec<ApplicationRecord>, StoreError> {
        self.store
            .read(|tx| -> Result<Vec<ApplicationRecord>, StoreError> {
                let mut stmt = tx.prepare(
                    "SELECT tenant_id, client_id, object_id, display_name, identifier_uris_json,
                            access_token_version, client_secret, managed_identity, app_roles_json,
                            scopes_json, redirect_uris_json, federated_subjects_json,
                            federated_issuers_json
                     FROM applications ORDER BY rowid ASC",
                )?;
                let mapped = stmt.query_map([], map_app_row)?;
                let mut out = Vec::new();
                for row in mapped {
                    out.push(row?);
                }
                Ok(out)
            })
            .await?
    }

    /// Deletes an application by `client_id` (optionally scoped to `tenant_id`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite write failure.
    pub async fn delete_application(
        &self,
        tenant_id: Option<&str>,
        client_id: &str,
    ) -> Result<bool, StoreError> {
        let tid = tenant_id.map(str::to_owned);
        let cid = client_id.to_owned();
        self.store
            .write(move |tx| -> Result<bool, StoreError> {
                let deleted = match tid {
                    Some(t) => tx.execute(
                        "DELETE FROM applications
                         WHERE lower(tenant_id) = lower(?1) AND lower(client_id) = lower(?2)",
                        params![t, cid],
                    )?,
                    None => tx.execute(
                        "DELETE FROM applications WHERE lower(client_id) = lower(?1)",
                        params![cid],
                    )?,
                };
                Ok(deleted > 0)
            })
            .await?
    }

    /// Lists all users across every tenant.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite read failure.
    pub async fn list_all_users(&self) -> Result<Vec<UserRecord>, StoreError> {
        self.store
            .read(|tx| -> Result<Vec<UserRecord>, StoreError> {
                let mut stmt = tx.prepare(
                    "SELECT tenant_id, oid, upn, display_name, email, groups_json
                     FROM users ORDER BY rowid ASC",
                )?;
                let mapped = stmt.query_map([], map_user_row)?;
                let mut out = Vec::new();
                for row in mapped {
                    out.push(row?);
                }
                Ok(out)
            })
            .await?
    }

    /// Deletes a user by `oid` or `upn` (optionally scoped to `tenant_id`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite write failure.
    pub async fn delete_user(
        &self,
        tenant_id: Option<&str>,
        oid_or_upn: &str,
    ) -> Result<bool, StoreError> {
        let tid = tenant_id.map(str::to_owned);
        let sel = oid_or_upn.to_owned();
        self.store
            .write(move |tx| -> Result<bool, StoreError> {
                let deleted = match tid {
                    Some(t) => tx.execute(
                        "DELETE FROM users
                         WHERE lower(tenant_id) = lower(?1)
                           AND (lower(oid) = lower(?2) OR lower(upn) = lower(?2))",
                        params![t, sel],
                    )?,
                    None => tx.execute(
                        "DELETE FROM users WHERE lower(oid) = lower(?1) OR lower(upn) = lower(?1)",
                        params![sel],
                    )?,
                };
                Ok(deleted > 0)
            })
            .await?
    }

    /// Lists all role/scope assignments (optionally filtered to `tenant_id`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite read failure.
    pub async fn list_assignments(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<AssignmentRecord>, StoreError> {
        let tid = tenant_id.map(str::to_owned);
        self.store
            .read(move |tx| -> Result<Vec<AssignmentRecord>, StoreError> {
                let mut out = Vec::new();
                match tid {
                    Some(t) => {
                        let mut stmt = tx.prepare(
                            "SELECT tenant_id, resource_client_id, principal_oid, roles_json, scopes_json
                             FROM role_assignments WHERE lower(tenant_id) = lower(?1) ORDER BY rowid ASC",
                        )?;
                        let mapped = stmt.query_map(params![t], map_assignment_row)?;
                        for row in mapped {
                            out.push(row?);
                        }
                    }
                    None => {
                        let mut stmt = tx.prepare(
                            "SELECT tenant_id, resource_client_id, principal_oid, roles_json, scopes_json
                             FROM role_assignments ORDER BY rowid ASC",
                        )?;
                        let mapped = stmt.query_map([], map_assignment_row)?;
                        for row in mapped {
                            out.push(row?);
                        }
                    }
                }
                Ok(out)
            })
            .await?
    }

    /// Deletes one role/scope assignment.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite write failure.
    pub async fn delete_assignment(
        &self,
        tenant_id: &str,
        resource_client_id: &str,
        principal_oid: &str,
    ) -> Result<bool, StoreError> {
        let tid = tenant_id.to_owned();
        let res = resource_client_id.to_owned();
        let oid = principal_oid.to_owned();
        self.store
            .write(move |tx| -> Result<bool, StoreError> {
                let deleted = tx.execute(
                    "DELETE FROM role_assignments
                     WHERE lower(tenant_id) = lower(?1)
                       AND lower(resource_client_id) = lower(?2)
                       AND lower(principal_oid) = lower(?3)",
                    params![tid, res, oid],
                )?;
                Ok(deleted > 0)
            })
            .await?
    }

    /// Lists all pending, unexpired device codes without exposing `device_code_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite read failure.
    pub async fn list_pending_device_codes(
        &self,
    ) -> Result<Vec<PendingDeviceCodeView>, StoreError> {
        let now_secs = self.clock.now_millis() / 1000;
        self.store
            .read(
                move |tx| -> Result<Vec<PendingDeviceCodeView>, StoreError> {
                    let mut stmt = tx.prepare(
                        "SELECT user_code, client_id, tenant_id, scope, expires_at_secs
                     FROM device_codes
                     WHERE status = 'pending' AND expires_at_secs >= ?1
                     ORDER BY rowid ASC",
                    )?;
                    let mapped = stmt.query_map(params![now_secs], |r| {
                        let exp_secs: i64 = r.get(4)?;
                        Ok(PendingDeviceCodeView {
                            user_code: r.get(0)?,
                            client_id: r.get(1)?,
                            tenant_id: r.get(2)?,
                            scope: r.get(3)?,
                            expires_at_ms: exp_secs.saturating_mul(1000),
                        })
                    })?;
                    let mut out = Vec::new();
                    for row in mapped {
                        out.push(row?);
                    }
                    Ok(out)
                },
            )
            .await?
    }

    /// Resolves a managed-identity application by `client_id`, `object_id`, or ARM `mi_res_id`,
    /// falling back to the first `managed_identity = true` registration when no selector is given.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite read failure.
    pub async fn find_managed_identity_by_selector(
        &self,
        client_id: Option<&str>,
        object_id: Option<&str>,
        mi_res_id: Option<&str>,
    ) -> Result<Option<ApplicationRecord>, StoreError> {
        if let Some(id) = client_id.or(object_id) {
            return self.find_managed_identity(Some(id)).await;
        }
        if let Some(res_id) = mi_res_id.map(str::trim).filter(|s| !s.is_empty()) {
            let apps = self.list_all_applications().await?;
            let tail = res_id
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(res_id);
            let matched = apps.into_iter().filter(|a| a.managed_identity).find(|a| {
                a.client_id.eq_ignore_ascii_case(res_id)
                    || a.client_id.eq_ignore_ascii_case(tail)
                    || a.object_id.eq_ignore_ascii_case(res_id)
                    || a.object_id.eq_ignore_ascii_case(tail)
                    || a.display_name.eq_ignore_ascii_case(res_id)
                    || a.display_name.eq_ignore_ascii_case(tail)
                    || a.identifier_uris.iter().any(|u| {
                        u.trim_end_matches('/')
                            .eq_ignore_ascii_case(res_id.trim_end_matches('/'))
                    })
            });
            return Ok(matched);
        }
        self.find_managed_identity(None).await
    }
}

fn map_assignment_row(
    row: &azuniverse_store::rusqlite::Row<'_>,
) -> azuniverse_store::rusqlite::Result<AssignmentRecord> {
    let roles_json: String = row.get(3)?;
    let scopes_json: String = row.get(4)?;
    Ok(AssignmentRecord {
        tenant_id: row.get(0)?,
        resource_client_id: row.get(1)?,
        principal_oid: row.get(2)?,
        roles: serde_json::from_str(&roles_json).unwrap_or_default(),
        scopes: serde_json::from_str(&scopes_json).unwrap_or_default(),
    })
}
