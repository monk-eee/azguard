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

/// When a token, code or refresh token was issued, in the order revocations are recorded.
///
/// Times are whole seconds, so within one second the revocation's `id` decides: something
/// issued while an older revocation was the newest came before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Issued {
    pub at_secs: i64,
    /// The `id` of the newest revocation at the time, or 0 if there was none.
    pub revocation_seq: i64,
}

const RH_PREFIX: &str = "0.AZGUARD.";

impl Issued {
    /// The opaque `rh` claim that carries this in an access token.
    #[must_use]
    pub fn rh(self) -> String {
        format!("{RH_PREFIX}{}", self.revocation_seq)
    }

    /// What a token with `iat` and `rh` carries. A token without a number counts as issued
    /// before every revocation from its second.
    #[must_use]
    pub fn of_token(iat: i64, rh: &str) -> Self {
        let revocation_seq = rh
            .strip_prefix(RH_PREFIX)
            .and_then(|seq| seq.parse().ok())
            .unwrap_or(0);
        Self {
            at_secs: iat,
            revocation_seq,
        }
    }

    /// Whether this was issued before the revocation `id` that stops what was issued before
    /// `not_before_secs`.
    const fn precedes(self, not_before_secs: i64, id: i64) -> bool {
        self.at_secs < not_before_secs
            || (self.at_secs == not_before_secs && self.revocation_seq < id)
    }
}

impl GuardStore {
    /// When something issued now was issued. Read it before checking whether the grant it
    /// comes from was revoked, so that a revocation in between stops it too.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failure.
    pub async fn issued_now(&self) -> Result<Issued, StoreError> {
        let at_secs = self.clock.now_millis() / 1000;
        let revocation_seq = self.store.read(latest_revocation).await??;
        Ok(Issued {
            at_secs,
            revocation_seq,
        })
    }

    /// Records a CAE revocation rule invalidating tokens issued before `not_before_secs`,
    /// or earlier in that second, before this revocation (or matching `uti` unconditionally).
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

    /// Checks whether a token (`tenant_id`, `oid`, `appid`, `uti`, `issued`) is revoked,
    /// returning the triggering `not_before_secs` timestamp if so.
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
        issued: Issued,
    ) -> Result<Option<i64>, StoreError> {
        let tid = tenant_id.to_owned();
        let oid = oid.to_owned();
        let appid = appid.map(str::to_owned);
        let uti = uti.to_owned();
        self.store
            .read(move |tx| revoked_not_before(tx, &tid, &oid, appid.as_deref(), &uti, issued))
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

/// The `id` of the newest revocation, or 0 if there is none.
pub(crate) fn latest_revocation(tx: &Transaction<'_>) -> Result<i64, StoreError> {
    Ok(
        tx.query_row("SELECT COALESCE(MAX(id), 0) FROM revocations", [], |r| {
            r.get(0)
        })?,
    )
}

pub(crate) fn revoked_not_before(
    tx: &Transaction<'_>,
    tenant_id: &str,
    oid: &str,
    appid: Option<&str>,
    uti: &str,
    issued: Issued,
) -> Result<Option<i64>, StoreError> {
    let mut stmt = tx.prepare(
        "SELECT id, subject_kind, subject_id, not_before_secs FROM revocations
         WHERE tenant_id = ?1",
    )?;
    let rows = stmt.query_map(params![tenant_id], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })?;
    let mut latest: Option<i64> = None;
    for row in rows {
        let (id, kind, sid, nbf) = row?;
        let matched = match kind.as_str() {
            "uti" => sid == uti,
            "oid" => sid.eq_ignore_ascii_case(oid) && issued.precedes(nbf, id),
            "appid" => {
                appid.is_some_and(|a| sid.eq_ignore_ascii_case(a)) && issued.precedes(nbf, id)
            }
            _ => false,
        };
        if matched {
            latest = Some(latest.map_or(nbf, |prev| prev.max(nbf)));
        }
    }
    Ok(latest)
}
