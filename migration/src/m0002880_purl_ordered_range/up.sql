CREATE EXTENSION IF NOT EXISTS btree_gist;

CREATE TABLE public.purl_ordered_range (
    purl_status_id uuid PRIMARY KEY REFERENCES public.purl_status(id) ON DELETE CASCADE,
    base_purl_id uuid NOT NULL,
    scheme text NOT NULL,
    maven_domain smallint NOT NULL DEFAULT 0,
    lower_key text[] COLLATE "C",
    upper_key text[] COLLATE "C",
    exact_version text,
    boundary_key text[] COLLATE "C",
    affected_range public.version_key_range
);

CREATE INDEX purl_ordered_range_lookup_idx
    ON public.purl_ordered_range USING gist (base_purl_id, scheme, affected_range)
    WHERE affected_range IS NOT NULL;

CREATE INDEX purl_ordered_range_exact_idx
    ON public.purl_ordered_range (base_purl_id, exact_version)
    WHERE exact_version IS NOT NULL;

CREATE INDEX purl_ordered_range_boundary_idx
    ON public.purl_ordered_range (base_purl_id, scheme, boundary_key)
    WHERE boundary_key IS NOT NULL;

-- External changes invalidate the projection. Normal ingestion writes immutable source rows.
CREATE FUNCTION public.invalidate_purl_ordered_range() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM public.purl_ordered_range WHERE purl_status_id = NEW.id;
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_purl_ordered_range
    AFTER UPDATE OF base_purl_id, version_range_id, status_id, source_provider ON public.purl_status
    FOR EACH ROW WHEN (OLD.base_purl_id IS DISTINCT FROM NEW.base_purl_id
                       OR OLD.version_range_id IS DISTINCT FROM NEW.version_range_id
                       OR OLD.status_id IS DISTINCT FROM NEW.status_id
                       OR OLD.source_provider IS DISTINCT FROM NEW.source_provider)
    EXECUTE FUNCTION public.invalidate_purl_ordered_range();

CREATE FUNCTION public.invalidate_purl_ordered_range_bounds() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM public.purl_ordered_range AS projection
    USING public.purl_status AS source
    WHERE source.id = projection.purl_status_id AND source.version_range_id = NEW.id;
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_purl_ordered_range_bounds
    AFTER UPDATE OF version_scheme_id, low_version, low_inclusive, high_version, high_inclusive
    ON public.version_range FOR EACH ROW WHEN (OLD IS DISTINCT FROM NEW)
    EXECUTE FUNCTION public.invalidate_purl_ordered_range_bounds();
