CREATE UNLOGGED TABLE IF NOT EXISTS correlation_bench.purl_shared_match_members (
    purl_status_id uuid PRIMARY KEY,
    base_purl_id uuid NOT NULL,
    group_id uuid
);
CREATE INDEX IF NOT EXISTS shared_match_members_group_idx
    ON correlation_bench.purl_shared_match_members (group_id) INCLUDE (purl_status_id)
    WHERE group_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS shared_match_members_untracked_idx
    ON correlation_bench.purl_shared_match_members (base_purl_id) INCLUDE (purl_status_id)
    WHERE group_id IS NULL;
TRUNCATE correlation_bench.purl_shared_match_members, correlation_bench.purl_shared_match_lookup_group,
    correlation_bench.purl_shared_match_lookup, correlation_bench.purl_shared_match_group;

INSERT INTO correlation_bench.purl_shared_match_group
SELECT md5(g.id::text)::uuid, g.base_purl_id, range_id, status_id, publisher_namespace, scheme, maven_domain,
       lower_key, upper_key, affected_range, boundary_key, exact_indexed, classification.route
FROM correlation_bench.shared_match_group g
JOIN public.status t ON t.id = g.status_id
JOIN public.version_range r ON r.id = g.range_id
CROSS JOIN LATERAL (
    SELECT CASE
        WHEN r.version_scheme_id = 'generic' AND r.low_version = '' AND r.high_version = '' THEN 4
        WHEN g.affected_range IS NULL OR (
            g.boundary_key IS NULL AND r.low_version = r.high_version
            AND t.slug IN ('fixed', 'first_fixed', 'first_affected', 'last_affected', 'recommended')
        ) THEN 5
        ELSE 6
    END
) classification(route);

INSERT INTO correlation_bench.purl_shared_match_members
SELECT unnest(status_ids), base_purl_id, md5(id::text)::uuid
FROM correlation_bench.shared_match_group;

INSERT INTO correlation_bench.purl_shared_match_lookup
SELECT DISTINCT id, base_purl_id, scheme, maven_domain, route, affected_range, boundary_key
FROM correlation_bench.purl_shared_match_lookup_source;
INSERT INTO correlation_bench.purl_shared_match_lookup_group
SELECT id, group_id FROM correlation_bench.purl_shared_match_lookup_source;

ANALYZE correlation_bench.purl_shared_match_members;
ANALYZE correlation_bench.purl_shared_match_group;
ANALYZE correlation_bench.purl_shared_match_lookup;
ANALYZE correlation_bench.purl_shared_match_lookup_group;
