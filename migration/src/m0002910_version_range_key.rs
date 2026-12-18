use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
CREATE TABLE version_range_key (
    version_range_id uuid PRIMARY KEY REFERENCES version_range(id) ON DELETE CASCADE,
    scheme text NOT NULL,
    maven_domain smallint,
    lower_key text[] COLLATE "C",
    upper_key text[] COLLATE "C",
    bounds text,
    affected_range public.version_key_range,
    exact_versions text[],
    state text NOT NULL CHECK (state IN ('interval', 'exact', 'all', 'empty', 'unevaluable')),
    reason text,
    CHECK ((state = 'unevaluable') = (reason IS NOT NULL))
);
CREATE INDEX version_range_key_lookup_idx ON version_range_key
    USING gist (scheme, affected_range) WHERE affected_range IS NOT NULL;

CREATE FUNCTION public.invalidate_version_range_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM public.version_range_key WHERE version_range_id = NEW.id;
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_version_range_key
    AFTER UPDATE OF version_scheme_id, low_version, low_inclusive, high_version, high_inclusive
    ON public.version_range FOR EACH ROW
    WHEN (ROW(OLD.version_scheme_id, OLD.low_version, OLD.low_inclusive, OLD.high_version, OLD.high_inclusive)
       IS DISTINCT FROM ROW(NEW.version_scheme_id, NEW.low_version, NEW.low_inclusive, NEW.high_version, NEW.high_inclusive))
    EXECUTE FUNCTION public.invalidate_version_range_key();
"#).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "DROP TRIGGER invalidate_version_range_key ON public.version_range;
             DROP FUNCTION public.invalidate_version_range_key();
             DROP TABLE public.version_range_key;",
            )
            .await?;
        Ok(())
    }
}
