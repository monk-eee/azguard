//! Interactive OAuth 2.0 grant persistence (`auth_codes`, rotating `refresh_tokens`, `device_codes`).

use crate::store::{GuardStore, UserRecord};
use crate::store_enterprise::{Issued, latest_revocation, revoked_not_before};
use azguard_oidc::sha256_hex;
use azuniverse_store::StoreError;
use azuniverse_store::rusqlite::{OptionalExtension as _, Transaction, params};
use std::sync::atomic::Ordering;
use uuid::Uuid;

/// Default authorization code lifetime (10 minutes, matching Entra ID).
pub const AUTH_CODE_TTL_SECS: i64 = 600;
/// Default device code lifetime (15 minutes, matching Entra ID).
pub const DEVICE_CODE_TTL_SECS: i64 = 900;
/// How long a session's refresh tokens are kept after the last of them has expired (1 day).
///
/// Until then, one of them may still work. If someone uses a token a second time, it may be
/// stolen, and all of that session's tokens must stop working. That needs the used ones too.
/// The extra day allows for corrections of the clock.
pub const REFRESH_TOKEN_KEEP_SECS: i64 = 86_400;
/// How long codes are kept after they have expired, used or not. Until then, the answer says
/// that a code was used or has expired, and the clock can be corrected.
const CODE_KEEP_SECS: i64 = 86_400;
const CLEANUP_INTERVAL_SECS: u64 = 3600;

/// Stored authorization code metadata returned on atomic single-use consumption.
#[derive(Debug, Clone)]
pub struct AuthCodeRecord {
    pub tenant_id: String,
    pub client_id: String,
    pub user_oid: String,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub expires_at_secs: i64,
}

/// Parameters for creating a new authorization code.
#[derive(Debug, Clone)]
pub struct NewAuthCode {
    pub tenant_id: String,
    pub client_id: String,
    pub user_oid: String,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

/// Outcome of atomically consuming an authorization code.
#[derive(Debug, Clone)]
pub enum AuthCodeOutcome {
    Consumed(AuthCodeRecord),
    NotFound,
    AlreadyUsed,
    Expired,
    /// The user or app was revoked after the code was issued. The code is used up.
    Revoked,
}

/// Stored refresh token metadata returned on atomic rotation.
#[derive(Debug, Clone)]
pub struct RefreshTokenRecord {
    pub family_id: String,
    pub tenant_id: String,
    pub client_id: String,
    pub user_oid: String,
    pub scope: String,
    pub issued_at_secs: i64,
    pub new_refresh_token: String,
}

/// Who a refresh token signs in, and for what.
#[derive(Debug, Clone)]
pub struct UserGrant {
    pub tenant_id: String,
    pub client_id: String,
    pub user_oid: String,
    pub scope: String,
}

/// Outcome of rotating a refresh token (enforcing family revocation on replay).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum RefreshOutcome {
    Rotated(RefreshTokenRecord),
    NotFound,
    Expired,
    /// The user or app was revoked after the token was issued.
    SessionRevoked,
    ReusedAndFamilyRevoked,
}

/// Lifecycle state of a device code poll.
#[derive(Debug, Clone)]
pub enum DevicePollOutcome {
    NotFound,
    Pending,
    Expired,
    Denied,
    /// The user or app was revoked after the code was approved. Polling uses it up.
    Revoked,
    Approved {
        tenant_id: String,
        client_id: String,
        user_oid: String,
        scope: String,
    },
}

/// Newly created device code pair (`device_code` + human-readable `user_code`).
#[derive(Debug, Clone)]
pub struct IssuedDeviceCode {
    pub device_code: String,
    pub user_code: String,
    pub expires_in: i64,
}

impl GuardStore {
    fn cleanup_is_due(&self, now: i64) -> bool {
        let cleaned = self.cleaned.load(Ordering::Relaxed);
        let due = now.abs_diff(cleaned) >= CLEANUP_INTERVAL_SECS;
        if due {
            self.cleaned.store(now, Ordering::Relaxed);
        }
        due
    }

    /// Lists all seeded user personas in `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn list_users(&self, tenant_id: &str) -> Result<Vec<UserRecord>, StoreError> {
        let tid = tenant_id.to_owned();
        self.store
            .read(move |tx| -> Result<Vec<UserRecord>, StoreError> {
                let mut stmt = tx.prepare(
                    "SELECT tenant_id, oid, upn, display_name, email, groups_json
                     FROM users WHERE tenant_id = ?1 ORDER BY rowid ASC",
                )?;
                let mapped = stmt.query_map(params![tid], |row| {
                    let groups_json: String = row.get(5)?;
                    Ok(UserRecord {
                        tenant_id: row.get(0)?,
                        oid: row.get(1)?,
                        upn: row.get(2)?,
                        display_name: row.get(3)?,
                        email: row.get(4)?,
                        groups: serde_json::from_str(&groups_json).unwrap_or_default(),
                    })
                })?;
                let mut out = Vec::new();
                for row in mapped {
                    out.push(row?);
                }
                Ok(out)
            })
            .await?
    }

    /// Creates a new single-use authorization code, persisting only its SHA-256 hash. Like
    /// every new code or refresh token, it may also delete old ones, at most once an hour.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on write failure.
    pub async fn create_auth_code(&self, req: NewAuthCode) -> Result<String, StoreError> {
        let raw_code = format!(
            "azg_code_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let code_hash = sha256_hex(&raw_code);
        let now = self.clock.now_millis() / 1000;
        let expires_at = now + AUTH_CODE_TTL_SECS;
        let clean = self.cleanup_is_due(now);
        self.store
            .write(move |tx| -> Result<(), StoreError> {
                if clean {
                    delete_old_grants(tx, now)?;
                }
                tx.execute(
                    "INSERT INTO auth_codes (
                        code_hash, tenant_id, client_id, user_oid, redirect_uri, scope,
                        nonce, code_challenge, code_challenge_method, expires_at_secs, consumed_at_secs,
                        issued_at_secs, revocation_seq
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12)",
                    params![
                        code_hash,
                        req.tenant_id,
                        req.client_id,
                        req.user_oid,
                        req.redirect_uri,
                        req.scope,
                        req.nonce,
                        req.code_challenge,
                        req.code_challenge_method,
                        expires_at,
                        now,
                        latest_revocation(tx)?,
                    ],
                )?;
                Ok(())
            })
            .await??;
        Ok(raw_code)
    }

    /// Looks up an authorization code that can still be redeemed, without using it up.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub async fn find_auth_code(
        &self,
        raw_code: &str,
    ) -> Result<Option<AuthCodeRecord>, StoreError> {
        let code_hash = sha256_hex(raw_code);
        let now = self.clock.now_millis() / 1000;
        self.store
            .read(move |tx| -> Result<Option<AuthCodeRecord>, StoreError> {
                let row = tx
                    .query_row(
                        &format!(
                            "SELECT {AUTH_CODE_COLUMNS} FROM auth_codes
                             WHERE code_hash = ?1 AND consumed_at_secs IS NULL
                               AND expires_at_secs >= ?2"
                        ),
                        params![code_hash, now],
                        auth_code_row,
                    )
                    .optional()?;
                let Some((record, issued, _)) = row else {
                    return Ok(None);
                };
                Ok((!auth_code_revoked(tx, &record, issued)?).then_some(record))
            })
            .await?
    }

    /// Looks up a refresh token that can still be used, without rotating it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub async fn find_refresh_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<UserGrant>, StoreError> {
        let hash = sha256_hex(raw_token);
        let now = self.clock.now_millis() / 1000;
        self.store
            .read(move |tx| -> Result<Option<UserGrant>, StoreError> {
                Ok(tx
                    .query_row(
                        "SELECT tenant_id, client_id, user_oid, scope FROM refresh_tokens
                         WHERE token_hash = ?1 AND revoked_at_secs IS NULL
                           AND expires_at_secs >= ?2",
                        params![hash, now],
                        |r| {
                            Ok(UserGrant {
                                tenant_id: r.get(0)?,
                                client_id: r.get(1)?,
                                user_oid: r.get(2)?,
                                scope: r.get(3)?,
                            })
                        },
                    )
                    .optional()?)
            })
            .await?
    }

    /// Looks up the state of a device code, without using it up.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub async fn find_device_code(
        &self,
        raw_device_code: &str,
    ) -> Result<DevicePollOutcome, StoreError> {
        let dc_hash = sha256_hex(raw_device_code);
        let now = self.clock.now_millis() / 1000;
        self.store
            .read(move |tx| device_code_state(tx, &dc_hash, now))
            .await?
    }

    /// Atomically verifies and consumes an authorization code so it can never be replayed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub async fn consume_auth_code(&self, raw_code: &str) -> Result<AuthCodeOutcome, StoreError> {
        let code_hash = sha256_hex(raw_code);
        let now = self.clock.now_millis() / 1000;
        self.store
            .write(move |tx| -> Result<AuthCodeOutcome, StoreError> {
                let row = tx
                    .query_row(
                        &format!("SELECT {AUTH_CODE_COLUMNS} FROM auth_codes WHERE code_hash = ?1"),
                        params![code_hash],
                        auth_code_row,
                    )
                    .optional()?;
                let Some((record, issued, consumed_at)) = row else {
                    return Ok(AuthCodeOutcome::NotFound);
                };
                if consumed_at.is_some() {
                    return Ok(AuthCodeOutcome::AlreadyUsed);
                }
                if now > record.expires_at_secs {
                    return Ok(AuthCodeOutcome::Expired);
                }
                tx.execute(
                    "UPDATE auth_codes SET consumed_at_secs = ?1 WHERE code_hash = ?2",
                    params![now, code_hash],
                )?;
                if auth_code_revoked(tx, &record, issued)? {
                    return Ok(AuthCodeOutcome::Revoked);
                }
                Ok(AuthCodeOutcome::Consumed(record))
            })
            .await?
    }

    /// Creates a new refresh token family and persists only the SHA-256 hash.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on write failure.
    pub async fn create_refresh_token(
        &self,
        tenant_id: &str,
        client_id: &str,
        user_oid: &str,
        scope: &str,
        ttl_secs: i64,
    ) -> Result<String, StoreError> {
        let raw_token = format!(
            "azg_rt_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let token_hash = sha256_hex(&raw_token);
        let family_id = Uuid::new_v4().to_string();
        let now = self.clock.now_millis() / 1000;
        let expires_at = now + ttl_secs.max(1);
        let tid = tenant_id.to_owned();
        let cid = client_id.to_owned();
        let oid = user_oid.to_owned();
        let sc = scope.to_owned();
        let clean = self.cleanup_is_due(now);
        self.store
            .write(move |tx| -> Result<(), StoreError> {
                if clean {
                    delete_old_grants(tx, now)?;
                }
                tx.execute(
                    "INSERT INTO refresh_tokens (
                        token_hash, family_id, tenant_id, client_id, user_oid, scope,
                        issued_at_secs, expires_at_secs, revoked_at_secs, revocation_seq
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)",
                    params![
                        token_hash,
                        family_id,
                        tid,
                        cid,
                        oid,
                        sc,
                        now,
                        expires_at,
                        latest_revocation(tx)?
                    ],
                )?;
                Ok(())
            })
            .await??;
        Ok(raw_token)
    }

    /// Atomically rotates a refresh token. Replaying an already-rotated/revoked token revokes the
    /// entire `family_id` and fails closed. A token whose user or app was revoked
    /// since it was issued is used up without a replacement.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub async fn rotate_refresh_token(
        &self,
        raw_token: &str,
        ttl_secs: i64,
    ) -> Result<RefreshOutcome, StoreError> {
        let old_hash = sha256_hex(raw_token);
        let new_raw = format!(
            "azg_rt_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let new_hash = sha256_hex(&new_raw);
        let now = self.clock.now_millis() / 1000;
        let new_exp = now + ttl_secs.max(1);
        self.store
            .write(move |tx| -> Result<RefreshOutcome, StoreError> {
                type RowTuple = (
                    String,
                    String,
                    String,
                    String,
                    String,
                    i64,
                    i64,
                    Option<i64>,
                    i64,
                );
                let row: Option<RowTuple> = tx
                    .query_row(
                        "SELECT family_id, tenant_id, client_id, user_oid, scope,
                                issued_at_secs, expires_at_secs, revoked_at_secs, revocation_seq
                         FROM refresh_tokens WHERE token_hash = ?1",
                        params![old_hash],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                                r.get(6)?,
                                r.get(7)?,
                                r.get(8)?,
                            ))
                        },
                    )
                    .optional()?;
                let Some((
                    family_id,
                    tenant_id,
                    client_id,
                    user_oid,
                    scope,
                    issued_at_secs,
                    expires_at,
                    revoked_at,
                    revocation_seq,
                )) = row
                else {
                    return Ok(RefreshOutcome::NotFound);
                };
                if revoked_at.is_some() {
                    // Replay detected: revoke the entire family atomically.
                    tx.execute(
                        "UPDATE refresh_tokens SET revoked_at_secs = COALESCE(revoked_at_secs, ?1)
                         WHERE family_id = ?2",
                        params![now, family_id],
                    )?;
                    return Ok(RefreshOutcome::ReusedAndFamilyRevoked);
                }
                if now > expires_at {
                    return Ok(RefreshOutcome::Expired);
                }
                tx.execute(
                    "UPDATE refresh_tokens SET revoked_at_secs = ?1 WHERE token_hash = ?2",
                    params![now, old_hash],
                )?;
                if revoked_not_before(
                    tx,
                    &tenant_id,
                    &user_oid,
                    Some(&client_id),
                    "",
                    Issued {
                        at_secs: issued_at_secs,
                        revocation_seq,
                    },
                )?
                .is_some()
                {
                    return Ok(RefreshOutcome::SessionRevoked);
                }
                tx.execute(
                    "INSERT INTO refresh_tokens (
                        token_hash, family_id, tenant_id, client_id, user_oid, scope,
                        issued_at_secs, expires_at_secs, revoked_at_secs, revocation_seq
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)",
                    params![
                        new_hash,
                        family_id,
                        tenant_id,
                        client_id,
                        user_oid,
                        scope,
                        now,
                        new_exp,
                        latest_revocation(tx)?
                    ],
                )?;
                Ok(RefreshOutcome::Rotated(RefreshTokenRecord {
                    family_id,
                    tenant_id,
                    client_id,
                    user_oid,
                    scope,
                    issued_at_secs,
                    new_refresh_token: new_raw,
                }))
            })
            .await?
    }

    /// Issues a new device code pair (`device_code` + human-readable `user_code`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on write failure.
    pub async fn create_device_code(
        &self,
        tenant_id: &str,
        client_id: &str,
        scope: &str,
    ) -> Result<IssuedDeviceCode, StoreError> {
        let device_code = format!(
            "azg_dc_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let dc_hash = sha256_hex(&device_code);
        let raw_hex = Uuid::new_v4().simple().to_string().to_uppercase();
        let user_code = format!("{}-{}", &raw_hex[..4], &raw_hex[4..8]);
        let now = self.clock.now_millis() / 1000;
        let expires_at = now + DEVICE_CODE_TTL_SECS;
        let clean = self.cleanup_is_due(now);
        let tid = tenant_id.to_owned();
        let cid = client_id.to_owned();
        let sc = scope.to_owned();
        let uc = user_code.clone();
        self.store
            .write(move |tx| -> Result<(), StoreError> {
                if clean {
                    delete_old_grants(tx, now)?;
                }
                tx.execute(
                    "INSERT INTO device_codes (
                        device_code_hash, user_code, tenant_id, client_id, scope,
                        status, user_oid, expires_at_secs
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', NULL, ?6)",
                    params![dc_hash, uc, tid, cid, sc, expires_at],
                )?;
                Ok(())
            })
            .await??;
        Ok(IssuedDeviceCode {
            device_code,
            user_code,
            expires_in: DEVICE_CODE_TTL_SECS,
        })
    }

    /// Approves or denies a pending device code by `user_code`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub async fn resolve_device_code(
        &self,
        user_code: &str,
        approve_user_oid: Option<&str>,
    ) -> Result<bool, StoreError> {
        let uc = user_code.trim().to_uppercase();
        let oid = approve_user_oid.map(str::to_owned);
        let status = if oid.is_some() { "approved" } else { "denied" };
        let now = self.clock.now_millis() / 1000;
        self.store
            .write(move |tx| -> Result<bool, StoreError> {
                let updated = tx.execute(
                    "UPDATE device_codes
                     SET status = ?1, user_oid = ?2, approved_at_secs = ?4, revocation_seq = ?5
                     WHERE upper(user_code) = ?3 AND status = 'pending' AND expires_at_secs >= ?4",
                    params![status, oid, uc, now, latest_revocation(tx)?],
                )?;
                Ok(updated > 0)
            })
            .await?
    }

    /// Polls a device code and consumes it atomically once approved or denied.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub async fn poll_device_code(
        &self,
        raw_device_code: &str,
    ) -> Result<DevicePollOutcome, StoreError> {
        let dc_hash = sha256_hex(raw_device_code);
        let now = self.clock.now_millis() / 1000;
        self.store
            .write(move |tx| -> Result<DevicePollOutcome, StoreError> {
                let outcome = device_code_state(tx, &dc_hash, now)?;
                if matches!(
                    outcome,
                    DevicePollOutcome::Approved { .. }
                        | DevicePollOutcome::Denied
                        | DevicePollOutcome::Revoked
                ) {
                    tx.execute(
                        "UPDATE device_codes SET status = 'consumed' WHERE device_code_hash = ?1",
                        params![dc_hash],
                    )?;
                }
                Ok(outcome)
            })
            .await?
    }
}

fn delete_old_grants(tx: &Transaction<'_>, now: i64) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM refresh_tokens WHERE family_id IN (
            SELECT family_id FROM refresh_tokens
            GROUP BY family_id HAVING MAX(expires_at_secs) < ?1)",
        params![now - REFRESH_TOKEN_KEEP_SECS],
    )?;
    for delete in [
        "DELETE FROM auth_codes WHERE expires_at_secs < ?1",
        "DELETE FROM device_codes WHERE expires_at_secs < ?1",
    ] {
        tx.execute(delete, params![now - CODE_KEEP_SECS])?;
    }
    Ok(())
}

fn device_code_state(
    tx: &Transaction<'_>,
    dc_hash: &str,
    now: i64,
) -> Result<DevicePollOutcome, StoreError> {
    type RowTuple = (String, String, String, String, Option<String>, i64, Issued);
    let row: Option<RowTuple> = tx
        .query_row(
            "SELECT tenant_id, client_id, scope, status, user_oid, expires_at_secs,
                    approved_at_secs, revocation_seq
             FROM device_codes WHERE device_code_hash = ?1",
            params![dc_hash],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    Issued {
                        at_secs: r.get(6)?,
                        revocation_seq: r.get(7)?,
                    },
                ))
            },
        )
        .optional()?;
    let Some((tenant_id, client_id, scope, status, user_oid, expires_at, approved)) = row else {
        return Ok(DevicePollOutcome::NotFound);
    };
    if now > expires_at {
        return Ok(DevicePollOutcome::Expired);
    }
    Ok(match (status.as_str(), user_oid) {
        ("pending", _) => DevicePollOutcome::Pending,
        ("approved", Some(user_oid))
            if revoked_not_before(tx, &tenant_id, &user_oid, Some(&client_id), "", approved)?
                .is_some() =>
        {
            DevicePollOutcome::Revoked
        }
        ("approved", Some(user_oid)) => DevicePollOutcome::Approved {
            tenant_id,
            client_id,
            user_oid,
            scope,
        },
        ("approved" | "denied", _) => DevicePollOutcome::Denied,
        _ => DevicePollOutcome::NotFound,
    })
}

const AUTH_CODE_COLUMNS: &str = "tenant_id, client_id, user_oid, redirect_uri, scope, nonce,
    code_challenge, code_challenge_method, expires_at_secs, issued_at_secs, revocation_seq,
    consumed_at_secs";

fn auth_code_row(
    r: &azuniverse_store::rusqlite::Row<'_>,
) -> azuniverse_store::rusqlite::Result<(AuthCodeRecord, Issued, Option<i64>)> {
    Ok((
        AuthCodeRecord {
            tenant_id: r.get(0)?,
            client_id: r.get(1)?,
            user_oid: r.get(2)?,
            redirect_uri: r.get(3)?,
            scope: r.get(4)?,
            nonce: r.get(5)?,
            code_challenge: r.get(6)?,
            code_challenge_method: r.get(7)?,
            expires_at_secs: r.get(8)?,
        },
        Issued {
            at_secs: r.get(9)?,
            revocation_seq: r.get(10)?,
        },
        r.get(11)?,
    ))
}

fn auth_code_revoked(
    tx: &Transaction<'_>,
    record: &AuthCodeRecord,
    issued: Issued,
) -> Result<bool, StoreError> {
    Ok(revoked_not_before(
        tx,
        &record.tenant_id,
        &record.user_oid,
        Some(&record.client_id),
        "",
        issued,
    )?
    .is_some())
}
