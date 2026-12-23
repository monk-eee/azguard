//! Signing keys: which one signs, and how long the others are kept for checking tokens.
//!
//! `retired_at_ms` holds when the last token of a key expires, rounded up. A day later the key
//! is deleted, unless it still signs. In keys made by a version before 0.3.2 it is empty,
//! because those versions don't record it. Such keys are never deleted automatically.
//!
//! A key made here is stored as `verify_only`, even while it signs. An earlier version that
//! opens the database again finds no `active` key and makes one of its own. So it checks
//! tokens with our keys but never signs with them, and what is recorded for them stays true.

use crate::store::{GuardStore, KeyRingEntry, KeyState};
use azguard_oidc::RsaSigningKey;
use azuniverse_store::StoreError;
use azuniverse_store::rusqlite::{OptionalExtension as _, Transaction, params};

/// The key that signs: one that an earlier version made active, or else our newest.
pub(crate) const SIGNING_KID: &str = "SELECT kid FROM signing_keys
    WHERE state = 'active' OR retired_at_ms IS NOT NULL
    ORDER BY state = 'active' DESC, rowid DESC LIMIT 1";

/// How long a key is kept after its last token has expired. Allows for clock corrections.
const KEEP_MS: i64 = 86_400_000;
/// Expiry times are rounded up to this, so that most tokens need no write.
const ROUND_UP_MS: i64 = 3_600_000;

type SigningKeyRow = (String, Vec<u8>, Option<i64>);

impl GuardStore {
    /// The key to sign a token with that expires at `exp_secs`. That time is saved before
    /// this returns, so the key stays available for as long as the token is valid.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if reading or saving fails.
    pub async fn signing_key_until(
        &self,
        exp_secs: i64,
    ) -> Result<Option<RsaSigningKey>, StoreError> {
        let exp_ms = exp_secs.saturating_mul(1000);
        let covers = move |row: &SigningKeyRow| row.2.is_none_or(|end| end >= exp_ms);
        let mut row = self.store.read(signing_key).await??;
        if row.as_ref().is_some_and(|row| !covers(row)) {
            let now = self.clock.now_millis();
            row = self
                .store
                .write(move |tx| {
                    // Another request may have replaced the key or saved a later time.
                    let row = signing_key(tx)?;
                    if let Some(row) = row.as_ref().filter(|row| !covers(row)) {
                        let end = (exp_ms / ROUND_UP_MS + 1).saturating_mul(ROUND_UP_MS);
                        tx.execute(
                            "UPDATE signing_keys SET retired_at_ms = ?1 WHERE kid = ?2",
                            params![end, row.0],
                        )?;
                    }
                    delete_old_keys(tx, now)?;
                    Ok::<_, StoreError>(row)
                })
                .await??;
        }
        Ok(row.and_then(|(kid, der, _)| RsaSigningKey::from_pkcs8(der, Some(kid)).ok()))
    }

    pub(crate) async fn has_signing_key(&self) -> Result<bool, StoreError> {
        let row = self.store.read(signing_key).await??;
        Ok(row.is_some())
    }

    /// Makes a new RSA-2048 key off the async executor and signs with it from now on. The
    /// others stay for checking tokens until no token needs them.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if making or saving the key fails.
    pub async fn rotate_signing_key(&self) -> Result<RsaSigningKey, StoreError> {
        let key = azuniverse_runtime::exec::spawn_blocking(RsaSigningKey::generate)
            .await
            .map_err(|_| StoreError::Closed)?
            .map_err(|_| StoreError::Closed)?;
        let (kid, der) = (key.kid().to_owned(), key.pkcs8_der().to_vec());
        let now = self.clock.now_millis();
        self.store
            .write(move |tx| -> Result<(), StoreError> {
                tx.execute(
                    "UPDATE signing_keys SET state = 'verify_only' WHERE state = 'active'",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO signing_keys (kid, state, pkcs8_der, created_at_ms, retired_at_ms)
                     VALUES (?1, 'verify_only', ?2, ?3, ?3)",
                    params![kid, der, now],
                )?;
                delete_old_keys(tx, now)
            })
            .await??;
        Ok(key)
    }

    /// Loads all keys that tokens can be checked with, the one that signs first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on SQLite read failure.
    pub async fn load_keys(&self) -> Result<Vec<KeyRingEntry>, StoreError> {
        let rows = self
            .store
            .read(|tx| -> Result<Vec<(String, Vec<u8>, bool)>, StoreError> {
                let mut stmt = tx.prepare(&format!(
                    "SELECT kid, pkcs8_der, kid = ({SIGNING_KID}) AS signs FROM signing_keys
                     WHERE state IN ('active', 'verify_only')
                     ORDER BY signs DESC, created_at_ms DESC, rowid DESC"
                ))?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .await??;
        Ok(rows
            .into_iter()
            .filter_map(|(kid, der, signs)| {
                let key = RsaSigningKey::from_pkcs8(der, Some(kid)).ok()?;
                let state = if signs {
                    KeyState::Active
                } else {
                    KeyState::VerifyOnly
                };
                Some(KeyRingEntry { key, state })
            })
            .collect())
    }

    /// How many old keys are kept because an earlier version made them.
    pub(crate) async fn keys_of_unknown_use(&self) -> Result<i64, StoreError> {
        self.store
            .read(|tx| {
                Ok(tx.query_row(
                    "SELECT COUNT(*) FROM signing_keys
                     WHERE state = 'verify_only' AND retired_at_ms IS NULL",
                    [],
                    |row| row.get(0),
                )?)
            })
            .await?
    }
}

fn signing_key(tx: &Transaction<'_>) -> Result<Option<SigningKeyRow>, StoreError> {
    let query = format!(
        "SELECT kid, pkcs8_der, retired_at_ms FROM signing_keys WHERE kid = ({SIGNING_KID})"
    );
    Ok(tx
        .query_row(&query, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?)
}

fn delete_old_keys(tx: &Transaction<'_>, now_ms: i64) -> Result<(), StoreError> {
    tx.execute(
        &format!(
            "DELETE FROM signing_keys
             WHERE state = 'verify_only' AND retired_at_ms < ?1 AND kid <> ({SIGNING_KID})"
        ),
        params![now_ms.saturating_sub(KEEP_MS)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use azuniverse_clock::{Clock, TestClock};
    use azuniverse_runtime::exec;
    use azuniverse_store::Location;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    const HOUR: i64 = 3600;
    const DAY: i64 = 24 * HOUR;

    async fn open() -> (GuardStore, Arc<TestClock>) {
        let start = UNIX_EPOCH + Duration::from_secs(1_770_000_000);
        let clock = Arc::new(TestClock::frozen(start));
        let shared: Arc<dyn Clock> = clock.clone();
        let store = GuardStore::open(Location::Memory, shared, exec::spawner());
        (store.await.unwrap(), clock)
    }

    fn advance(clock: &TestClock, secs: i64) {
        clock.advance(Duration::from_secs(secs.unsigned_abs()));
    }

    /// Signs a token that is valid for `secs`, and returns the key's ID.
    async fn sign(store: &GuardStore, secs: i64) -> String {
        let exp = store.clock.now_millis() / 1000 + secs;
        let key = store.signing_key_until(exp).await.unwrap().unwrap();
        key.kid().to_owned()
    }

    async fn rotate(store: &GuardStore) -> String {
        store.rotate_signing_key().await.unwrap().kid().to_owned()
    }

    async fn kids(store: &GuardStore) -> Vec<String> {
        let keys = store.load_keys().await.unwrap();
        assert_eq!(keys[0].state, KeyState::Active);
        assert!(
            keys[1..]
                .iter()
                .all(|key| key.state == KeyState::VerifyOnly)
        );
        keys.iter().map(|key| key.key.kid().to_owned()).collect()
    }

    /// What versions before 0.3.2 do when they start and when they rotate the key.
    async fn earlier_version(store: &GuardStore, rotates: bool) -> String {
        let key = RsaSigningKey::generate().unwrap();
        let (kid, der) = (key.kid().to_owned(), key.pkcs8_der().to_vec());
        store
            .store
            .write(move |tx| -> Result<String, StoreError> {
                let active = "SELECT kid FROM signing_keys WHERE state = 'active'";
                let found: Option<String> = tx.query_row(active, [], |r| r.get(0)).optional()?;
                if let (Some(found), false) = (found, rotates) {
                    return Ok(found);
                }
                tx.execute(
                    "UPDATE signing_keys SET state = 'verify_only' WHERE state = 'active'",
                    [],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO signing_keys
                     (kid, state, pkcs8_der, created_at_ms, retired_at_ms)
                     VALUES (?1, 'active', ?2, 0, NULL)",
                    params![kid, der],
                )?;
                Ok(kid)
            })
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn a_key_goes_a_day_after_its_last_token_unless_it_signs() {
        let (store, clock) = open().await;
        let short = sign(&store, HOUR).await;
        let unused = rotate(&store).await;
        let long = rotate(&store).await;
        assert_eq!(sign(&store, 3650 * DAY).await, long);
        assert_eq!(
            sign(&store, HOUR).await,
            long,
            "a shorter one changes nothing"
        );
        let signs = rotate(&store).await;
        assert_eq!(kids(&store).await.len(), 4);

        advance(&clock, HOUR + DAY);
        assert_eq!(sign(&store, HOUR).await, signs);
        let now = kids(&store).await;
        assert!(now.contains(&short), "its token expired only a day ago");
        assert!(!now.contains(&unused), "no token was signed with it");

        advance(&clock, 2 * HOUR);
        sign(&store, HOUR).await;
        assert_eq!(kids(&store).await, [signs.clone(), long.clone()]);

        // The key that signs stays, however long nothing was signed.
        advance(&clock, 365 * DAY);
        assert_eq!(sign(&store, HOUR).await, signs);
        assert_eq!(kids(&store).await, [signs, long.clone()]);
        advance(&clock, 3300 * DAY);
        let newest = rotate(&store).await;
        assert_eq!(kids(&store).await, [newest], "ten years are over");
    }

    #[tokio::test]
    async fn signing_writes_only_when_the_expiry_passes_the_next_hour() {
        let (store, clock) = open().await;
        let writes = || store.store.commit_generation();
        let before = writes();
        for _ in 0..20 {
            sign(&store, HOUR).await;
            advance(&clock, 60);
        }
        assert!(
            (1..=2).contains(&(writes() - before)),
            "20 minutes of tokens"
        );

        earlier_version(&store, true).await;
        let before = writes();
        sign(&store, 3650 * DAY).await;
        assert_eq!(
            writes(),
            before,
            "nothing is recorded for a key of unknown use"
        );
    }

    #[tokio::test]
    async fn keys_that_an_earlier_version_signed_with_are_kept() {
        let (store, clock) = open().await;
        let ours = sign(&store, HOUR).await;

        // Back to an earlier version: it must not sign with our key, and still check with it.
        let theirs = earlier_version(&store, false).await;
        assert_ne!(theirs, ours);
        assert_eq!(
            earlier_version(&store, false).await,
            theirs,
            "a second start"
        );
        let also_theirs = earlier_version(&store, true).await;

        // Forward again: go on with its key, and treat both as unknown.
        assert_eq!(sign(&store, HOUR).await, also_theirs);
        assert_eq!(store.keys_of_unknown_use().await.unwrap(), 1);
        assert!(kids(&store).await.contains(&ours));
        let new = rotate(&store).await;
        assert_eq!(sign(&store, HOUR).await, new);
        assert_eq!(store.keys_of_unknown_use().await.unwrap(), 2);

        advance(&clock, 3650 * DAY);
        let newest = rotate(&store).await;
        let mut left = kids(&store).await;
        assert_eq!(left.remove(0), newest);
        left.sort();
        let mut expected = [theirs, also_theirs];
        expected.sort();
        assert_eq!(left, expected, "ours are gone, the unknown ones stay");
    }
}
