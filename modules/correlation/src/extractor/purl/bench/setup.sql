CREATE SCHEMA IF NOT EXISTS correlation_bench;
CREATE UNLOGGED TABLE IF NOT EXISTS correlation_bench.purl_ordered_range
    (LIKE public.purl_ordered_range INCLUDING ALL);
CREATE UNLOGGED TABLE IF NOT EXISTS correlation_bench.shared_match_group (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    base_purl_id uuid NOT NULL,
    range_id uuid NOT NULL,
    status_id uuid NOT NULL,
    publisher_namespace text,
    scheme text,
    maven_domain smallint,
    lower_key text[] COLLATE "C",
    upper_key text[] COLLATE "C",
    affected_range public.version_key_range,
    boundary_key text[] COLLATE "C",
    exact_indexed boolean NOT NULL,
    status_ids uuid[] NOT NULL
);
CREATE UNLOGGED TABLE IF NOT EXISTS correlation_bench.shared_match_interval (
    base_purl_id uuid NOT NULL,
    scheme text NOT NULL,
    maven_domain smallint NOT NULL,
    affected_range public.version_key_range NOT NULL,
    group_ids bigint[] NOT NULL
);
CREATE UNLOGGED TABLE IF NOT EXISTS correlation_bench.shared_match_boundary (
    base_purl_id uuid NOT NULL,
    scheme text NOT NULL,
    maven_domain smallint NOT NULL,
    boundary_key text[] COLLATE "C" NOT NULL,
    route integer NOT NULL,
    group_ids bigint[] NOT NULL
);
CREATE UNLOGGED TABLE IF NOT EXISTS correlation_bench.shared_match_package (
    base_purl_id uuid NOT NULL,
    scheme text,
    maven_domain smallint,
    route integer NOT NULL,
    group_ids bigint[] NOT NULL
);
CREATE INDEX IF NOT EXISTS shared_match_interval_gist
    ON correlation_bench.shared_match_interval USING gist (base_purl_id, scheme, affected_range);
CREATE INDEX IF NOT EXISTS shared_match_boundary_btree
    ON correlation_bench.shared_match_boundary (base_purl_id, scheme, route, boundary_key);
CREATE INDEX IF NOT EXISTS shared_match_package_btree
    ON correlation_bench.shared_match_package (base_purl_id, route, scheme, maven_domain);

TRUNCATE correlation_bench.shared_match_group, correlation_bench.shared_match_interval,
    correlation_bench.shared_match_boundary, correlation_bench.shared_match_package RESTART IDENTITY;
