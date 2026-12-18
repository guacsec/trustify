CREATE TABLE purl_shared_match_group (
    id uuid PRIMARY KEY,
    base_purl_id uuid NOT NULL REFERENCES base_purl(id) ON DELETE CASCADE,
    range_id uuid NOT NULL REFERENCES version_range(id) ON DELETE CASCADE,
    status_id uuid NOT NULL,
    publisher_namespace text,
    scheme text,
    maven_domain smallint,
    lower_key text[] COLLATE "C",
    upper_key text[] COLLATE "C",
    affected_range public.version_key_range,
    boundary_key text[] COLLATE "C",
    exact_indexed boolean NOT NULL,
    route integer NOT NULL CHECK (route IN (4, 5, 6))
);
CREATE INDEX purl_shared_match_package_idx
    ON purl_shared_match_group (base_purl_id, route, scheme, maven_domain);

CREATE TABLE purl_shared_match_lookup (
    id uuid PRIMARY KEY,
    base_purl_id uuid NOT NULL REFERENCES base_purl(id) ON DELETE CASCADE,
    scheme text NOT NULL,
    maven_domain smallint NOT NULL,
    route integer NOT NULL,
    affected_range public.version_key_range,
    boundary_key text[] COLLATE "C",
    CHECK ((route = 0 AND affected_range IS NOT NULL AND boundary_key IS NULL)
        OR (route IN (1, 2, 3) AND affected_range IS NULL AND boundary_key IS NOT NULL))
);
CREATE INDEX purl_shared_match_lookup_gist
    ON purl_shared_match_lookup USING gist (base_purl_id, scheme, affected_range) WHERE route = 0;
CREATE INDEX purl_shared_match_boundary_idx
    ON purl_shared_match_lookup (base_purl_id, scheme, route, boundary_key) WHERE route <> 0;

CREATE TABLE purl_shared_match_lookup_group (
    lookup_id uuid NOT NULL REFERENCES purl_shared_match_lookup(id) ON DELETE CASCADE,
    group_id uuid NOT NULL REFERENCES purl_shared_match_group(id) ON DELETE CASCADE,
    PRIMARY KEY (lookup_id, group_id)
);
CREATE INDEX purl_shared_match_lookup_group_reverse_idx ON purl_shared_match_lookup_group (group_id);

-- Keep the normalized policy-independent lookup values linked to the groups that use them.
CREATE VIEW purl_shared_match_lookup_source AS
SELECT md5(jsonb_build_array(g.base_purl_id, g.scheme, g.maven_domain, d.route,
                            d.affected_range, d.boundary_key)::text)::uuid AS id,
       g.id AS group_id, g.base_purl_id, g.scheme, g.maven_domain, d.route,
       d.affected_range, d.boundary_key
FROM purl_shared_match_group g
JOIN status t ON t.id = g.status_id
CROSS JOIN LATERAL (
    SELECT 0, g.affected_range, NULL::text[] WHERE g.affected_range IS NOT NULL
    UNION ALL SELECT 1, NULL, g.boundary_key
       WHERE g.boundary_key IS NOT NULL AND t.slug IN ('fixed', 'first_fixed', 'first_affected', 'recommended')
    UNION ALL SELECT 2, NULL, g.boundary_key
       WHERE g.boundary_key IS NOT NULL AND t.slug IN ('fixed', 'first_fixed', 'recommended')
    UNION ALL SELECT 3, NULL, g.boundary_key
       WHERE g.boundary_key IS NOT NULL AND t.slug = 'last_affected'
) d(route, affected_range, boundary_key);
