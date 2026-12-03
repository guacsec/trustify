//! Coordinates pauses and bulk-import handoffs across worker processes.

use crate::error::Error;
use sea_orm::{ConnectionTrait, DatabaseTransaction, DbErr, IsolationLevel, TransactionTrait};
use trustify_common::db::{ReadWrite, sql};

// Dedicated advisory lock namespace, separate from the refresh job and SBOM claim locks.
// Paused pollers stay out of the way of resume. Recheck after acquiring the lock because
// pause does not take this lock and could have committed in the meantime.
const WORKER_LOCK: &str = "SELECT CASE WHEN enabled THEN pg_try_advisory_xact_lock_shared(2682, 1)
    ELSE false END AS locked FROM correlation_processing";
const RESUME_LOCK: &str = "SELECT pg_try_advisory_xact_lock(2682, 1) AS locked";

pub async fn enabled(db: &impl ConnectionTrait) -> Result<bool, Error> {
    read_enabled(db, "SELECT enabled FROM correlation_processing").await
}

async fn read_enabled(db: &impl ConnectionTrait, query: &str) -> Result<bool, Error> {
    let row = db
        .query_one_raw(sql(query, []))
        .await?
        .ok_or_else(|| DbErr::Custom("missing correlation processing state".into()))?;
    Ok(row.try_get("", "enabled")?)
}

/// A claim made before pause can finish. Resume waits for a retry if one is still active.
pub(crate) async fn begin_step(db: &ReadWrite) -> Result<Option<DatabaseTransaction>, Error> {
    let tx = db
        .begin_with_config(Some(IsolationLevel::ReadCommitted), None)
        .await?;
    if !lock(&tx, WORKER_LOCK).await? || !enabled(&tx).await? {
        return Ok(None);
    }
    Ok(Some(tx))
}

async fn lock(tx: &DatabaseTransaction, query: &str) -> Result<bool, Error> {
    let row = tx
        .query_one_raw(sql(query, []))
        .await?
        .ok_or_else(|| DbErr::Custom("missing correlation worker lock result".into()))?;
    Ok(row.try_get("", "locked")?)
}

/// On resume, replace the accumulated advisory work with a full SBOM refresh.
/// Returns the number of advisory events covered by that refresh.
pub async fn set_enabled(db: &ReadWrite, enabled: bool) -> Result<u64, Error> {
    let tx = db
        .begin_with_config(Some(IsolationLevel::ReadCommitted), None)
        .await?;
    let was_enabled =
        read_enabled(&tx, "SELECT enabled FROM correlation_processing FOR UPDATE").await?;
    if was_enabled == enabled {
        tx.commit().await?;
        return Ok(0);
    }

    let covered = if enabled {
        if !lock(&tx, RESUME_LOCK).await? {
            return Err(Error::Conflict(
                "Correlation workers are finishing in-flight work. Retry enabling processing."
                    .into(),
            ));
        }
        // A queue row and its advisory commit together. New commits outside this statement's
        // snapshot keep their queue rows and are processed incrementally.
        let covered = tx
            .execute_raw(sql(
                "DELETE FROM correlation_extraction_queue WHERE entity_type = 'advisory'",
                [],
            ))
            .await?
            .rows_affected();
        tx.execute_raw(sql(
            "UPDATE correlation_extraction_revision SET revision = revision + 1",
            [],
        ))
        .await?;
        covered
    } else {
        0
    };

    tx.execute_raw(sql(
        "UPDATE correlation_processing SET enabled = $1",
        [enabled.into()],
    ))
    .await?;
    tx.commit().await?;
    Ok(covered)
}

#[cfg(test)]
mod tests;
