v.id AS version_id, hit.group_id, hit.route
FROM versioned_purl v
CROSS JOIN LATERAL (
    SELECT g.id AS group_id, least(g.route, 5) AS route
    FROM purl_shared_match_group g
    WHERE g.base_purl_id = v.base_purl_id
      AND (g.route < 6 OR NOT EXISTS (
          SELECT 1 FROM input_order_keys k
          WHERE k.id = v.id AND k.scheme = g.scheme
            AND (k.maven_domain = g.maven_domain OR k.maven_domain = 1 OR g.maven_domain = 1)
      ))
    OFFSET 0
) hit
