//! Settings of the correlation worker.

use crate::error::Error;
use bytesize::ByteSize;
use sea_orm::{ConnectionTrait, DatabaseTransaction};
use std::num::NonZeroUsize;
use trustify_common::db::sql;

/// The smallest `work_mem` PostgreSQL accepts.
const MIN_WORK_MEM: ByteSize = ByteSize::kib(64);
/// The largest `work_mem` PostgreSQL accepts (`INT_MAX` kB).
const MAX_WORK_MEM: ByteSize = ByteSize::kib(i32::MAX as u64);
/// The default of [`WorkerConfig::match_batch`].
pub const DEFAULT_MATCH_BATCH: usize = 100_000;

/// Resource budgets for matching an advisory against SBOM nodes. Byte budgets are per task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvisoryMatchConfig {
    pub fetch_rows: NonZeroUsize,
    pub version_cache_bytes: usize,
    pub claim_cache_bytes: usize,
    pub node_bytes: usize,
    pub claim_index_bytes: usize,
    pub range_index_bytes: usize,
    pub package_index_bytes: usize,
}

impl Default for AdvisoryMatchConfig {
    fn default() -> Self {
        Self {
            fetch_rows: NonZeroUsize::new(1_000).unwrap(),
            version_cache_bytes: 12 * 1024 * 1024,
            claim_cache_bytes: 4 * 1024 * 1024,
            node_bytes: 24 * 1024 * 1024,
            claim_index_bytes: 6 * 1024 * 1024,
            range_index_bytes: 1024 * 1024,
            package_index_bytes: 1024 * 1024,
        }
    }
}

/// Buffering threshold for writing advisory evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvisoryWriteConfig {
    pub batch_bytes: NonZeroUsize,
    /// Coordinate incremental writes by advisory and SBOM.
    pub pair_locks: bool,
}

impl Default for AdvisoryWriteConfig {
    fn default() -> Self {
        Self {
            batch_bytes: NonZeroUsize::new(16 * 1024 * 1024).unwrap(),
            pair_locks: false,
        }
    }
}

/// Settings of the correlation worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerConfig {
    /// The number of workers of an instance, see
    /// [`run_extraction_workers`](crate::extractor::worker::run_extraction_workers).
    pub workers: NonZeroUsize,
    /// The `work_mem` of the worker's transactions, `None` keeps the database's setting.
    ///
    /// Matching packages with many statements (e.g. the kernel of a RHEL SBOM) aggregates
    /// millions of rows, which spill to disk with PostgreSQL's default of 4 MB.
    pub work_mem: Option<ByteSize>,
    /// The number of matches held in memory before advisory or SBOM evidence is written.
    ///
    /// The matches of a node are written together, so a node with more matches (e.g. the kernel of
    /// a RHEL SBOM) exceeds it.
    pub match_batch: usize,
    pub advisory_match: AdvisoryMatchConfig,
    pub advisory_write: AdvisoryWriteConfig,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            workers: NonZeroUsize::MIN,
            work_mem: None,
            match_batch: DEFAULT_MATCH_BATCH,
            advisory_match: AdvisoryMatchConfig::default(),
            advisory_write: AdvisoryWriteConfig::default(),
        }
    }
}

impl WorkerConfig {
    /// Apply the settings to a transaction, for its duration only (`SET LOCAL`).
    pub async fn apply(&self, tx: &DatabaseTransaction) -> Result<(), Error> {
        if let Some(work_mem) = self.work_mem {
            tx.execute_raw(sql(
                "SELECT set_config('work_mem', $1, true)",
                vec![format!("{}kB", work_mem.as_u64() / 1024).into()],
            ))
            .await?;
        }
        Ok(())
    }
}

/// Parse a `work_mem` value, within the range PostgreSQL accepts.
pub fn parse_work_mem(value: &str) -> Result<ByteSize, String> {
    let size = value.parse::<ByteSize>()?;
    if (MIN_WORK_MEM..=MAX_WORK_MEM).contains(&size) {
        Ok(size)
    } else {
        Err(format!(
            "must be between {} and {}",
            MIN_WORK_MEM.display().iec(),
            MAX_WORK_MEM.display().iec()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_context::test_context;
    use test_log::test;
    use trustify_test_context::TrustifyContext;

    #[test]
    fn parse() {
        assert_eq!(parse_work_mem("256MiB"), Ok(ByteSize::mib(256)));
        assert_eq!(parse_work_mem("64KiB"), Ok(ByteSize::kib(64)));
        assert_eq!(
            parse_work_mem("1KiB"),
            Err("must be between 64.0 KiB and 2.0 TiB".to_string())
        );
    }

    #[test_context(TrustifyContext)]
    #[test(tokio::test)]
    async fn applies_to_the_transaction_only(ctx: &TrustifyContext) -> anyhow::Result<()> {
        use sea_orm::TransactionTrait;

        let show = async |tx: &DatabaseTransaction| -> anyhow::Result<String> {
            let row = tx
                .query_one_raw(sql("SHOW work_mem", []))
                .await?
                .ok_or_else(|| anyhow::anyhow!("no work_mem"))?;
            Ok(row.try_get("", "work_mem")?)
        };

        let tx = ctx.db.begin().await?;
        let default = show(&tx).await?;
        WorkerConfig::default().apply(&tx).await?;
        assert_eq!(show(&tx).await?, default);
        WorkerConfig {
            work_mem: Some(ByteSize::mib(256)),
            ..Default::default()
        }
        .apply(&tx)
        .await?;
        assert_eq!(show(&tx).await?, "256MB");
        tx.commit().await?;

        let tx = ctx.db.begin().await?;
        assert_eq!(show(&tx).await?, default);
        Ok(())
    }
}
