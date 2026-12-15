v.id AS version_id, hit.group_id, hit.route
FROM versioned_purl v
CROSS JOIN LATERAL (
    SELECT unnest(p.group_ids) AS group_id, least(p.route, 5) AS route
    FROM correlation_bench.shared_match_package p
    WHERE p.base_purl_id = v.base_purl_id
      AND (p.route < 6 OR NOT EXISTS (
          SELECT 1 FROM input_order_keys k
          WHERE k.id = v.id AND k.scheme = p.scheme
            AND (k.maven_domain = p.maven_domain OR k.maven_domain = 1 OR p.maven_domain = 1)
      ))
    OFFSET 0
) hit
