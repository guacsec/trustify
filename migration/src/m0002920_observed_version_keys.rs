use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                r#"
CREATE TABLE versioned_purl_key (
    versioned_purl_id uuid NOT NULL REFERENCES versioned_purl(id) ON DELETE CASCADE,
    base_purl_id uuid NOT NULL,
    scheme text NOT NULL,
    maven_domain smallint,
    order_key text[] COLLATE "C",
    order_key_indexable boolean NOT NULL,
    exact_value text COLLATE "C",
    reason text,
    PRIMARY KEY (versioned_purl_id, scheme),
    CHECK (num_nonnulls(order_key, exact_value, reason) = 1)
);
CREATE INDEX versioned_purl_order_key_idx
    ON versioned_purl_key (base_purl_id, scheme, order_key)
    INCLUDE (versioned_purl_id, maven_domain)
    WHERE order_key_indexable AND order_key IS NOT NULL;
CREATE INDEX versioned_purl_exact_key_idx
    ON versioned_purl_key (base_purl_id, scheme, exact_value)
    INCLUDE (versioned_purl_id)
    WHERE exact_value IS NOT NULL AND octet_length(exact_value) <= 1024;

CREATE FUNCTION public.invalidate_observed_version_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM public.versioned_purl_key WHERE versioned_purl_id = NEW.id;
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_observed_version_key
    AFTER UPDATE OF version, base_purl_id ON public.versioned_purl FOR EACH ROW
    WHEN (ROW(OLD.version, OLD.base_purl_id) IS DISTINCT FROM ROW(NEW.version, NEW.base_purl_id))
    EXECUTE FUNCTION public.invalidate_observed_version_key();
"#,
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "DROP TRIGGER invalidate_observed_version_key ON public.versioned_purl;
             DROP FUNCTION public.invalidate_observed_version_key();
             DROP TABLE public.versioned_purl_key;",
            )
            .await?;
        Ok(())
    }
}
