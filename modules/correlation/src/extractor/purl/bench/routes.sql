-- An interval or boundary is probed once. Groups retain raw ranges, statuses, and publishers.
INSERT INTO correlation_bench.shared_match_interval
SELECT base_purl_id, scheme, maven_domain, affected_range, array_agg(id)
FROM correlation_bench.shared_match_group
WHERE affected_range IS NOT NULL
GROUP BY base_purl_id, scheme, maven_domain, affected_range;

INSERT INTO correlation_bench.shared_match_boundary
SELECT g.base_purl_id, g.scheme, g.maven_domain, g.boundary_key, direction.route, array_agg(g.id)
FROM correlation_bench.shared_match_group g
JOIN public.status t ON t.id = g.status_id
CROSS JOIN LATERAL (
    SELECT 1 WHERE t.slug IN ('fixed', 'first_fixed', 'first_affected', 'recommended')
    UNION ALL SELECT 2 WHERE t.slug IN ('fixed', 'first_fixed', 'recommended')
    UNION ALL SELECT 3 WHERE t.slug = 'last_affected'
) direction(route)
WHERE g.boundary_key IS NOT NULL
GROUP BY g.base_purl_id, g.scheme, g.maven_domain, g.boundary_key, direction.route;

-- The package index retrieves versionless groups (4), groups with residual comparisons (5),
-- and otherwise fully indexed groups whose scheme/domain may lack an input key (6).
INSERT INTO correlation_bench.shared_match_package
SELECT g.base_purl_id, g.scheme, g.maven_domain, classification.route, array_agg(g.id)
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
) classification(route)
GROUP BY g.base_purl_id, g.scheme, g.maven_domain, classification.route;

ANALYZE correlation_bench.shared_match_group;
ANALYZE correlation_bench.shared_match_interval;
ANALYZE correlation_bench.shared_match_boundary;
ANALYZE correlation_bench.shared_match_package;
