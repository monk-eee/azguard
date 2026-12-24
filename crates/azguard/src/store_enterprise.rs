//! Continuous Access Evaluation (CAE) revocation persistence for Azguard `v0.3.0`.

use crate::store::GuardStore;
use azuniverse_store::StoreError;
use azuniverse_store::rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};

/// Subject category targeted by a CAE revocation event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevocationSubject {
    Oid,
    Appid,
    Uti,
}

impl RevocationSubject {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Oid => "oid",
            Self::Appid => "appid",
            Self::Uti => "uti",
        }
    }
}

/// Persisted CAE revocation rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationRecord {
    pub id: i64,
    pub tenant_id: String,
    pub subject_kind: String,
    pub subject_id: String,
    pub not_before_secs: i64,
    pub reason: Option<String>,
}

impl GuardStore {
    /// Records a CAE revocation rule invalidating tokens issued before `not_before_secs`
    /// (or matching `uti` unconditionally), and refresh tokens that exist already from that
    /// second.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite write failure.
    pub async fn record_revocation(
        &self,
        tenant_id: &str,
        subject_kind: RevocationSubject,
        subject_id: &str,
        not_before_secs: i64,
        reason: Option<String>,
    ) -> Result<RevocationRecord, StoreError> {
        let tid = tenant_id.to_owned();
        let kind = subject_kind.as_str().to_owned();
        let sid = subject_id.to_owned();
        self.store
            .write(move |tx| -> Result<RevocationRecord, StoreError> {
                tx.execute(
                    "INSERT INTO revocations (tenant_id, subject_kind, subject_id, not_before_secs, reason)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![tid, kind, sid, not_before_secs, reason],
                )?;
                let id = tx.last_insert_rowid();
                // Times are whole seconds. These tokens exist already, so they are older, unlike
                // one that is issued later in the same second.
                let owner = match subject_kind {
                    RevocationSubject::Oid => Some("user_oid"),
                    RevocationSubject::Appid => Some("client_id"),
                    RevocationSubject::Uti => None,
                };
                if let Some(owner) = owner {
                    tx.execute(
                        &format!(
                            "UPDATE refresh_tokens SET issued_at_secs = issued_at_secs - 1
                             WHERE tenant_id = ?1 AND lower({owner}) = lower(?2)
                               AND issued_at_secs = ?3"
                        ),
                        params![tid, sid, not_before_secs],
                    )?;
                }
                Ok(RevocationRecord {
                    id,
                    tenant_id: tid,
                    subject_kind: kind,
                    subject_id: sid,
                    not_before_secs,
                    reason,
                })
            })
            .await?
    }

    /// Checks whether a token (`tenant_id`, `oid`, `appid`, `uti`, issued at `iat_secs`) is
    /// revoked, returning the triggering `not_before_secs` timestamp if so.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn revocation_not_before(
        &self,
        tenant_id: &str,
        oid: &str,
        appid: Option<&str>,
        uti: &str,
        iat_secs: i64,
    ) -> Result<Option<i64>, StoreError> {
        let tid = tenant_id.to_owned();
        let oid = oid.to_owned();
        let appid = appid.map(str::to_owned);
        let uti = uti.to_owned();
        self.store
            .read(move |tx| revoked_not_before(tx, &tid, &oid, appid.as_deref(), &uti, iat_secs))
            .await?
    }

    /// Lists all active revocation records across tenants.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn list_revocations(&self) -> Result<Vec<RevocationRecord>, StoreError> {
        self.store
            .read(|tx| -> Result<Vec<RevocationRecord>, StoreError> {
                let mut stmt = tx.prepare(
                    "SELECT id, tenant_id, subject_kind, subject_id, not_before_secs, reason
                     FROM revocations ORDER BY id ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok(RevocationRecord {
                        id: r.get(0)?,
                        tenant_id: r.get(1)?,
                        subject_kind: r.get(2)?,
                        subject_id: r.get(3)?,
                        not_before_secs: r.get(4)?,
                        reason: r.get(5)?,
                    })
                })?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row?);
                }
                Ok(out)
            })
            .await?
    }
}

pub(crate) fn revoked_not_before(
    tx: &Transaction<'_>,
    tenant_id: &str,
    oid: &str,
    appid: Option<&str>,
    uti: &str,
    iat_secs: i64,
) -> Result<Option<i64>, StoreError> {
    let mut stmt = tx.prepare(
        "SELECT subject_kind, subject_id, not_before_secs FROM revocations
         WHERE tenant_id = ?1",
    )?;
    let rows = stmt.query_map(params![tenant_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let mut latest: Option<i64> = None;
    for row in rows {
        let (kind, sid, nbf) = row?;
        let matched = match kind.as_str() {
            "uti" => sid == uti,
            "oid" => sid.eq_ignore_ascii_case(oid) && iat_secs < nbf,
            "appid" => appid.is_some_and(|a| sid.eq_ignore_ascii_case(a)) && iat_secs < nbf,
            _ => false,
        };
        if matched {
            latest = Some(latest.map_or(nbf, |prev| prev.max(nbf)));
        }
    }
    Ok(latest)
}
