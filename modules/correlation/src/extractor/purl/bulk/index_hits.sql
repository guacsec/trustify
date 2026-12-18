v.id AS version_id, link.group_id, hit.route
FROM input_order_keys k
JOIN versioned_purl v ON v.id = k.id
CROSS JOIN LATERAL (
    SELECT i.id, i.route
    FROM purl_shared_match_lookup i
    WHERE i.base_purl_id = v.base_purl_id AND i.scheme = k.scheme
      AND i.route = 0 AND i.affected_range @> k.order_key
      AND (i.maven_domain = k.maven_domain OR i.maven_domain = 1 OR k.maven_domain = 1)
    UNION ALL
    SELECT b.id, b.route
    FROM purl_shared_match_lookup b
    WHERE b.base_purl_id = v.base_purl_id AND b.scheme = k.scheme
      AND b.route = 1 AND b.boundary_key <= k.order_key
      AND (b.maven_domain = k.maven_domain OR b.maven_domain = 1 OR k.maven_domain = 1)
    UNION ALL
    SELECT b.id, b.route
    FROM purl_shared_match_lookup b
    WHERE b.base_purl_id = v.base_purl_id AND b.scheme = k.scheme
      AND b.route = 2 AND b.boundary_key > k.order_key
      AND (b.maven_domain = k.maven_domain OR b.maven_domain = 1 OR k.maven_domain = 1)
    UNION ALL
    SELECT b.id, b.route
    FROM purl_shared_match_lookup b
    WHERE b.base_purl_id = v.base_purl_id AND b.scheme = k.scheme
      AND b.route = 3 AND b.boundary_key >= k.order_key
      AND (b.maven_domain = k.maven_domain OR b.maven_domain = 1 OR k.maven_domain = 1)
    OFFSET 0
) hit
JOIN purl_shared_match_lookup_group link ON link.lookup_id = hit.id
