LOCK TABLE correlation_evidence, correlation_verdict, correlation_verdict_dirty_group IN ACCESS EXCLUSIVE MODE;
CREATE TABLE correlation_node (
    id uuid PRIMARY KEY,
    sbom_id uuid NOT NULL REFERENCES sbom(sbom_id) ON DELETE CASCADE,
    node_id text COLLATE "C" NOT NULL,
    UNIQUE (sbom_id, node_id),
    UNIQUE (sbom_id, id)
);
DECLARE correlation_node_keys NO SCROLL CURSOR FOR
    SELECT sbom_id, node_id COLLATE "C" FROM correlation_evidence
    UNION SELECT sbom_id, node_id FROM correlation_verdict
    UNION SELECT sbom_id, node_id FROM correlation_verdict_dirty_group
    ORDER BY 1, 2;
