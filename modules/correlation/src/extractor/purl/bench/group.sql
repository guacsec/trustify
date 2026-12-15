INSERT INTO correlation_bench.shared_match_group
    (base_purl_id, range_id, status_id, publisher_namespace, scheme, maven_domain,
     lower_key, upper_key, affected_range, boundary_key, exact_indexed, status_ids)
SELECT s.base_purl_id, s.version_range_id, s.status_id, rtrim(a.publisher_namespace, '/'),
       p.scheme, p.maven_domain, p.lower_key, p.upper_key, p.affected_range, p.boundary_key,
       p.exact_version IS NOT NULL, array_agg(s.id)
FROM public.purl_status s
JOIN public.advisory a ON a.id = s.advisory_id
LEFT JOIN correlation_bench.purl_ordered_range p ON p.purl_status_id = s.id
WHERE s.base_purl_id IN (
    SELECT v.base_purl_id
    FROM public.sbom_node_purl_ref n
    JOIN public.qualified_purl q ON q.id = n.qualified_purl_id
    JOIN public.versioned_purl v ON v.id = q.versioned_purl_id
    WHERE n.sbom_id = ANY($1::uuid[])
)
GROUP BY s.base_purl_id, s.version_range_id, s.status_id, rtrim(a.publisher_namespace, '/'),
         p.scheme, p.maven_domain, p.lower_key, p.upper_key, p.affected_range, p.boundary_key,
         p.exact_version IS NOT NULL
