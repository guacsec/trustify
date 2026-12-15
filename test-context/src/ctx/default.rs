use crate::{
    TrustifyTestContext,
    resource::{ResourceStack, TestResourceExt, defer},
};
use migration::Migrator;
use std::{env, ops::Deref, path::PathBuf};
use test_context::AsyncTestContext;
use tracing::instrument;
use trustify_common::{config, db};
use trustify_db::embedded::{Builder, Source};
use trustify_module_storage::service::fs::FileSystemBackend;

pub struct TrustifyContext(pub TrustifyTestContext);

impl TrustifyContext {
    pub async fn new(
        db: db::Database,
        port: u16,
        storage: FileSystemBackend,
        resources: impl Into<ResourceStack>,
    ) -> Self {
        Self(TrustifyTestContext::new(db, port, storage, resources))
    }

    /// Restore a database dump into a fresh embedded PostgreSQL instance.
    pub async fn from_database_dump(path: impl Into<PathBuf>) -> anyhow::Result<Self> {
        Self::setup_embedded(Source::Import(path.into())).await
    }

    async fn setup_embedded(source: Source) -> anyhow::Result<Self> {
        let (storage, tmp) = FileSystemBackend::for_test().await?;
        let migrator = Migrator::new(storage.clone(), ());
        let (db, postgresql) = Builder::new()?.source(source).create(&migrator).await?;
        Ok(Self::new(
            db,
            postgresql.settings().port,
            storage,
            defer(tmp).then(defer(postgresql)),
        )
        .await)
    }
}

impl From<TrustifyTestContext> for TrustifyContext {
    fn from(value: TrustifyTestContext) -> Self {
        Self(value)
    }
}

impl Deref for TrustifyContext {
    type Target = TrustifyTestContext;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsyncTestContext for TrustifyContext {
    #[instrument]
    #[allow(clippy::expect_used)]
    async fn setup() -> Self {
        if env::var("EXTERNAL_TEST_DB").is_ok() {
            log::warn!("Using external database from 'DB_*' env vars");
            let (storage, tmp) = FileSystemBackend::for_test()
                .await
                .expect("initializing the storage backend");
            let config = config::Database::from_env().expect("DB config from env");

            let db = if matches!(
                env::var("EXTERNAL_TEST_DB_BOOTSTRAP").as_deref(),
                Ok("1" | "true")
            ) {
                let migrator = Migrator::new(storage.clone(), ());
                trustify_db::Database::bootstrap(&config, &migrator).await
            } else {
                db::Database::new(&config).await
            }
            .expect("Configuring the database");

            return TrustifyContext::new(db, config.port, storage, defer(tmp)).await;
        }

        Self::setup_embedded(Source::Bootstrap)
            .await
            .expect("Create an embedded database")
    }

    async fn teardown(self) {
        self.0.teardown().await;
    }
}
