use crate::{common::fix_statement::fix_statement_sql, legacy_context, lightwell};

#[cfg(test)]
mod test;

/// PURL applicability is package-local; the SBOM root is only a fallback for
/// packages without a recognized RPM product context.
pub fn context_cpe_filter_sql() -> String {
    status_context_filter_sql("purl_status", "version_range")
}

/// [`context_cpe_filter_sql`] for the status row `purl_status` with the version range
/// `version_range` (both aliases), of the `qualified_purl` component of SBOM `$1`.
fn status_context_filter_sql(purl_status: &str, version_range: &str) -> String {
    let context = format!("{purl_status}.context_cpe_id");
    let (explicit, missing) = legacy_context::describing(&context, "$1");
    legacy_context::filter(
        &context,
        "qualified_purl.purl",
        &format!("COALESCE({version_range}.high_version, {version_range}.low_version)"),
        &explicit,
        &missing,
        &legacy_context::attribute_proof("proof_d.sbom_id = $1"),
    )
}

/// Returns SQL listing the packages of an SBOM with their PURLs:
/// `$1 = sbom_id (uuid)` → `node_id`, `qualified_purl_id`, `base_purl_id`, `version`.
pub fn sbom_package_purls_sql() -> &'static str {
    r#"
        SELECT
            "sbom_package"."node_id",
            "sbom_node_purl_ref"."qualified_purl_id",
            "versioned_purl"."base_purl_id",
            "versioned_purl"."version"
        FROM "sbom_package"
        JOIN "sbom_node_purl_ref"
          ON "sbom_node_purl_ref"."sbom_id" = "sbom_package"."sbom_id"
         AND "sbom_node_purl_ref"."node_id" = "sbom_package"."node_id"
        JOIN "qualified_purl" ON "qualified_purl"."id" = "sbom_node_purl_ref"."qualified_purl_id"
        JOIN "versioned_purl" ON "versioned_purl"."id" = "qualified_purl"."versioned_purl_id"
        WHERE "sbom_package"."sbom_id" = $1
    "#
}

/// Returns SQL deriving the resolved status of SBOM components an upstream advisory speaks for
/// without any of its statements matching the installed version (TC-7959). Takes
/// `$1 = sbom_id (uuid)`; returns `IdSet`-shaped rows plus a `resolved_slug` column.
///
/// Every `(component, advisory, vulnerability)` triple is returned where the advisory has a
/// status statement for the component's package and vulnerability. The status is one per
/// component and vulnerability, shared by every advisory speaking for it:
///
/// * `fixed` when any upstream advisory of the package names a fix version (see
///   `common::fix_statement`) at or below the installed version, in a product context the
///   component is in (as for the matched statements): a fix for another product never makes the
///   component fixed;
/// * `not_affected` otherwise: the installed version never fell inside an affected range, and a
///   range's end alone is not a fix.
///
/// Rows only supplement the matched statements: the caller drops every component and
/// vulnerability pair a statement already matched, with whatever status. Lightwell record keys
/// never speak for a package here; their evidence is resolved separately.
pub fn derived_resolved_statuses_sql() -> String {
    format!(
        r#"
        SELECT DISTINCT
            "advisory"."id" AS "advisory_id",
            "advisory_vulnerability"."advisory_id" AS "av_advisory_id",
            "advisory_vulnerability"."vulnerability_id" AS "av_vulnerability_id",
            "vulnerability"."id" AS "vulnerability_id",
            "qualified_purl"."id" AS "qualified_purl_id",
            "versioned_purl"."base_purl_id" AS "base_purl_id",
            "sbom_node_purl_ref"."sbom_id" AS "sbom_id",
            "sbom_node_purl_ref"."node_id" AS "node_id",
            "purl_status"."context_cpe_id" AS "cpe_id",
            "organization"."id" AS "organization_id",
            CASE WHEN EXISTS (
                SELECT 1
                FROM purl_status fix_status
                JOIN status fix_slug ON fix_slug.id = fix_status.status_id
                JOIN version_range fix_range ON fix_range.id = fix_status.version_range_id
                JOIN advisory fix_advisory ON fix_advisory.id = fix_status.advisory_id
                WHERE fix_status.vulnerability_id = "vulnerability"."id"
                  AND fix_status.base_purl_id = "versioned_purl"."base_purl_id"
                  AND fix_advisory.deprecated = false
                  AND fix_range.high_version IS NOT NULL
                  AND {fix_statement}
                  AND {fix_context}
                  AND version_matches(
                        "versioned_purl"."version",
                        ROW(fix_range.id, fix_range.version_scheme_id,
                            fix_range.high_version, true, NULL, NULL)::version_range
                      )
            ) THEN 'fixed' ELSE 'not_affected' END AS "resolved_slug"
        FROM "sbom_node_purl_ref"
        JOIN "qualified_purl" ON "sbom_node_purl_ref"."qualified_purl_id" = "qualified_purl"."id"
        JOIN "versioned_purl" ON "qualified_purl"."versioned_purl_id" = "versioned_purl"."id"
        JOIN "purl_status" ON "purl_status"."base_purl_id" = "versioned_purl"."base_purl_id"
        JOIN "version_range" ON "purl_status"."version_range_id" = "version_range"."id"
        JOIN "advisory"
            ON "advisory"."id" = "purl_status"."advisory_id"
           AND "advisory"."deprecated" = false
        JOIN "advisory_vulnerability"
            ON "advisory_vulnerability"."advisory_id" = "advisory"."id"
           AND "advisory_vulnerability"."vulnerability_id" = "purl_status"."vulnerability_id"
        JOIN "vulnerability" ON "vulnerability"."id" = "purl_status"."vulnerability_id"
        LEFT JOIN "organization" ON "organization"."id" = "advisory"."issuer_id"
        WHERE "sbom_node_purl_ref"."sbom_id" = $1
          AND {not_lightwell_record}
          AND {context}
        "#,
        fix_statement = fix_statement_sql("fix_status", "fix_slug", "fix_range"),
        not_lightwell_record = lightwell::not_record_key_sql(r#""purl_status"."vulnerability_id""#),
        context = context_cpe_filter_sql(),
        fix_context = status_context_filter_sql("fix_status", "fix_range"),
    )
}

/// Returns SQL that counts affected vulnerabilities grouped by severity for
/// multiple SBOMs in a single query. Combines PURL-based matching (via
/// `purl_status` + `version_matches()`), name-keyed CPE matching (via
/// `product_status` + package name matching), and package-level CPE-identity
/// matching (via `cpe_status` + `version_matches()`, mirroring
/// [`cpe_advisory_info_sql`] so SBOM-list severity counts agree with the
/// details endpoint). Takes `$1 = Uuid[]` and returns
/// `(sbom_id, severity, count)` rows.
///
/// Lightwell record keys never count as vulnerabilities. `$2 = Uuid[]`,
/// `$3 = text[]` and `$4 = text[]` are parallel arrays of the
/// `(base_purl_id, version, vulnerability_id)` PURL findings that installed
/// Lightwell builds resolve, as computed by `lightwell::Evidence::resolved`;
/// they are removed per component before counting, as in the details view.
///
/// Deduplicates package versions before matching, sharing range checks across
/// nodes, qualifiers and SBOMs in the page. Parameterized LATERAL lookups keep
/// the status search scoped to those packages instead of scanning the entire
/// status corpus. Context filtering still uses each SBOM's package qualifiers
/// and describing CPEs after range matching.
pub fn batch_severity_counts_sql() -> String {
    r#"
    WITH
    -- Unnest the input array of SBOM IDs
    input_sboms AS (
        SELECT unnest($1::uuid[]) AS sbom_id
    ),

    -- Deduplicate packages within each SBOM. Only Red Hat RPMs need their
    -- qualified PURL to determine applicability.
    sbom_purl_info AS MATERIALIZED (
        SELECT DISTINCT
            spr.sbom_id,
            vp.version,
            vp.base_purl_id,
            bp.name,
            bp.namespace,
            CASE WHEN qp.purl->>'ty' = 'rpm' AND qp.purl->>'namespace' = 'redhat'
                 THEN qp.purl
            END AS purl
        FROM input_sboms i
        JOIN sbom_node_purl_ref spr ON spr.sbom_id = i.sbom_id
        JOIN qualified_purl qp ON spr.qualified_purl_id = qp.id
        JOIN versioned_purl vp ON qp.versioned_purl_id = vp.id
        JOIN base_purl bp ON vp.base_purl_id = bp.id
    ),

    -- CPE-based matching: per-SBOM allowed CPE IDs with generalized matching
    sbom_cpes AS (
        SELECT i.sbom_id, cpe.*
        FROM input_sboms i
        JOIN sbom_describing_cpe sdc ON sdc.sbom_id = i.sbom_id
        JOIN cpe ON sdc.cpe_id = cpe.id
    ),
    sbom_generalized_cpes AS (
        SELECT sc.sbom_id, c.*
        FROM sbom_cpes sc
        JOIN cpe c ON c.vendor = sc.vendor
            AND c.product = sc.product
            AND c.version = split_part(sc.version, '.', 1)
    ),
    sbom_allowed_cpes AS (
        SELECT sbom_id, id AS cpe_id FROM sbom_cpes
        UNION
        SELECT sbom_id, id AS cpe_id FROM sbom_generalized_cpes
    ),
    sbom_has_cpes AS (
        SELECT DISTINCT sbom_id FROM sbom_cpes
    ),

    -- Share range matching across SBOMs with the same package version.
    sbom_purl_versions AS (
        SELECT DISTINCT base_purl_id, version FROM sbom_purl_info
    ),
    purl_version_matches AS MATERIALIZED (
        SELECT pv.base_purl_id, pv.version, m.*
        FROM sbom_purl_versions pv
        CROSS JOIN LATERAL (
            SELECT DISTINCT
                pst.advisory_id,
                pst.vulnerability_id,
                pst.context_cpe_id,
                -- The release's RPM context filter still needs the range bound.
                COALESCE(vr.high_version, vr.low_version) AS bound
            FROM purl_status pst
            JOIN version_range vr ON pst.version_range_id = vr.id
            JOIN status ON pst.status_id = status.id
            WHERE pst.base_purl_id = pv.base_purl_id
              AND status.slug = 'affected'
              AND version_matches(pv.version, vr.*)
            -- An optimization fence, not pagination: without it PostgreSQL can
            -- flatten the lookup into a hash join scanning all purl_status rows.
            OFFSET 0
        ) m
    ),
    purl_matches AS (
        SELECT DISTINCT
            sp.sbom_id,
            pm.advisory_id,
            pm.vulnerability_id
        FROM sbom_purl_info sp
        JOIN purl_version_matches pm
            ON pm.base_purl_id = sp.base_purl_id AND pm.version = sp.version
        WHERE NOT EXISTS (
              SELECT 1 FROM advisory a
              WHERE a.id = pm.advisory_id AND a.deprecated
          )
          AND {not_lightwell_record}
          AND NOT EXISTS (
              SELECT 1
              FROM unnest($2::uuid[], $3::text[], $4::text[])
                  AS resolved(base_purl_id, version, vulnerability_id)
              WHERE resolved.base_purl_id = sp.base_purl_id
                AND resolved.version = sp.version
                AND resolved.vulnerability_id = pm.vulnerability_id
          )
          AND {purl_context}
    ),

    -- CPE product_status matches by name. Like PURL lookups, keep these
    -- parameterized so the planner cannot scan the complete status corpus.
    cpe_matches_name AS (
        SELECT DISTINCT
            sp.sbom_id,
            ps.advisory_id,
            ps.vulnerability_id
        FROM sbom_purl_info sp
        CROSS JOIN LATERAL (
            SELECT candidate.* FROM product_status candidate
            WHERE candidate.package = sp.name
            OFFSET 0
        ) ps
        JOIN status ON ps.status_id = status.id
        JOIN advisory ON ps.advisory_id = advisory.id
        WHERE status.slug = 'affected'
          AND advisory.deprecated = false
          AND {product_context}
    ),

    -- CPE product_status matches by namespace/name
    cpe_matches_ns AS (
        SELECT DISTINCT
            sp.sbom_id,
            ps.advisory_id,
            ps.vulnerability_id
        FROM sbom_purl_info sp
        CROSS JOIN LATERAL (
            SELECT candidate.* FROM product_status candidate
            WHERE candidate.package = CONCAT(sp.namespace, '/', sp.name)
            OFFSET 0
        ) ps
        JOIN status ON ps.status_id = status.id
        JOIN advisory ON ps.advisory_id = advisory.id
        WHERE sp.namespace IS NOT NULL
          AND status.slug = 'affected'
          AND advisory.deprecated = false
          AND {product_context}
    ),

    -- Package-level CPEs harvested from SBOMs (e.g. SPDX cpe23Type refs),
    -- joined back to the owning package for its (fallback) version. Mirrors
    -- sbom_cpe_pkgs in cpe_advisory_info_sql().
    sbom_cpe_pkgs AS (
        SELECT
            scr.sbom_id,
            c.vendor,
            c.product,
            c.part,
            COALESCE(NULLIF(c.version, '*'), sp.version) AS version
        FROM input_sboms i
        JOIN sbom_node_cpe_ref scr ON scr.sbom_id = i.sbom_id
        JOIN cpe c ON scr.cpe_id = c.id
        JOIN sbom_package sp ON sp.sbom_id = scr.sbom_id AND sp.node_id = scr.node_id
    ),

    -- CPE-based matching via cpe_status (package-level CPE identity, as
    -- opposed to cpe_matches_name/_ns above which key off product_status by
    -- package name). Part+vendor+product identity for applications and the
    -- Linux kernel OS, plus version_matches() against the affected range -- no
    -- sbom_describing_cpe context filter, matching cpe_advisory_info_sql().
    cpe_version_matches AS (
        SELECT DISTINCT
            p.sbom_id,
            cs.advisory_id,
            cs.vulnerability_id
        FROM sbom_cpe_pkgs p
        JOIN cpe sc ON sc.part = p.part AND sc.vendor = p.vendor AND sc.product = p.product
        JOIN cpe_status cs ON cs.cpe_id = sc.id
        JOIN version_range vr ON cs.version_range_id = vr.id
        JOIN status ON cs.status_id = status.id
        JOIN advisory ON cs.advisory_id = advisory.id
        WHERE (sc.part = 'a' OR (sc.part = 'o' AND sc.vendor = 'linux' AND sc.product = 'linux_kernel'))
          AND status.slug = 'affected'
          AND advisory.deprecated = false
          AND version_matches(p.version, vr.*)
    ),

    -- Union all matches
    all_affected AS (
        SELECT * FROM purl_matches
        UNION
        SELECT * FROM cpe_matches_name
        UNION
        SELECT * FROM cpe_matches_ns
        UNION
        SELECT * FROM cpe_version_matches
    ),

    -- One row per (sbom, vulnerability), collapsing the scores of the
    -- advisories establishing the finding with the selection rule of the base
    -- score (ADR 00023): the newest CVSS version, then the highest score in it.
    -- A Lightwell record never supplies a severity. Unknown when none scores it.
    scored AS (
        SELECT DISTINCT ON (a.sbom_id, a.vulnerability_id)
            a.sbom_id,
            COALESCE(avs.severity::text, 'unknown') AS severity
        FROM all_affected a
        LEFT JOIN advisory_vulnerability_score avs
            ON avs.advisory_id = a.advisory_id
            AND avs.vulnerability_id = a.vulnerability_id
            AND NOT EXISTS (
                SELECT 1 FROM advisory lw
                WHERE lw.id = avs.advisory_id AND lw.document_id LIKE '{record_prefix}%'
            )
        ORDER BY a.sbom_id, a.vulnerability_id,
            avs.type DESC NULLS LAST, avs.score DESC NULLS LAST
    )

    SELECT
        sbom_id,
        severity,
        COUNT(*) AS count
    FROM scored
    GROUP BY sbom_id, severity
    "#
    .replace(
        "{not_lightwell_record}",
        &lightwell::not_record_key_sql("pm.vulnerability_id"),
    )
    .replace("{record_prefix}", lightwell::RECORD_PREFIX)
    .replace(
        "{purl_context}",
        &legacy_context::filter(
            "pm.context_cpe_id",
            "sp.purl",
            "pm.bound",
            "pm.context_cpe_id IN (SELECT cpe_id FROM sbom_allowed_cpes WHERE sbom_id = sp.sbom_id)",
            "sp.sbom_id NOT IN (SELECT sbom_id FROM sbom_has_cpes)",
            &legacy_context::attribute_proof("proof_d.sbom_id = sp.sbom_id"),
        ),
    )
    .replace(
        "{product_context}",
        &legacy_context::filter(
            "ps.context_cpe_id",
            "sp.purl",
            "NULL::text",
            "ps.context_cpe_id IN (SELECT cpe_id FROM sbom_allowed_cpes WHERE sbom_id = sp.sbom_id)",
            "sp.sbom_id NOT IN (SELECT sbom_id FROM sbom_has_cpes)",
            &legacy_context::attribute_proof("proof_d.sbom_id = sp.sbom_id"),
        ),
    )
}

/// Returns SQL that finds advisory/vulnerability matches for a single SBOM
/// through package-level CPE identity, keyed by `cpe_status` (populated by the
/// CVE loader from `affected[].cpes`). Takes `$1 = sbom_id (uuid)`,
/// `$2 = statuses (text[])`, and returns rows shaped like
/// [`product_advisory_info_sql`] so callers can merge the two result sets
/// through the same row-assembly code (`IdSet`).
///
/// Matching requires equal part+vendor+product for applications or the Linux
/// kernel OS (`o:linux:linux_kernel`), plus `version_matches()` against the
/// version range recorded on `cpe_status` -- deliberately *not*
/// filtered by the `sbom_describing_cpe` context filter
/// ([`context_cpe_filter_sql`]): that concept encodes Red Hat product-stream
/// membership and is meaningless for component-level CPEs harvested from
/// third-party SBOMs (e.g. SPDX `cpe23Type` external references).
///
/// Nodes without a `qualified_purl_id` are included — `IdSet::qualified_purl_id`
/// is `Option<Uuid>` so CPE-only components (no PURL) are reported correctly.
pub fn cpe_advisory_info_sql() -> String {
    r#"
        WITH
        -- Package-level CPEs referenced by this SBOM, joined back to the
        -- owning package for its purl and (fallback) version.
        sbom_cpe_pkgs AS (
            SELECT
                scr.sbom_id,
                scr.node_id,
                c.vendor,
                c.product,
                c.part,
                COALESCE(NULLIF(c.version, '*'), sp.version) AS version,
                spr.qualified_purl_id
            FROM sbom_node_cpe_ref scr
            JOIN cpe c ON scr.cpe_id = c.id
            JOIN sbom_package sp ON sp.sbom_id = scr.sbom_id AND sp.node_id = scr.node_id
            LEFT JOIN sbom_node_purl_ref spr ON spr.sbom_id = scr.sbom_id AND spr.node_id = scr.node_id
            WHERE scr.sbom_id = $1
        ),

        -- CPE-status matches: equal part+vendor+product for applications or
        -- the Linux kernel OS, with the affected range checked via version_matches().
        cpe_status_matches AS (
            SELECT DISTINCT
                cs.advisory_id,
                cs.vulnerability_id,
                cs.status_id,
                cs.context_cpe_id,
                p.qualified_purl_id,
                p.sbom_id,
                p.node_id
            FROM cpe_status cs
            JOIN cpe sc ON cs.cpe_id = sc.id
            JOIN sbom_cpe_pkgs p
                ON p.part = sc.part
               AND p.vendor = sc.vendor
               AND p.product = sc.product
               AND (sc.part = 'a' OR (sc.part = 'o' AND sc.vendor = 'linux' AND sc.product = 'linux_kernel'))
            JOIN version_range vr ON cs.version_range_id = vr.id
            WHERE version_matches(p.version, vr.*)
        )

        -- Final query joins to get all required fields (mirrors the tail of
        -- product_advisory_info_sql).
        SELECT DISTINCT
            "advisory"."id" AS "advisory_id",
            "advisory_vulnerability"."advisory_id" AS "av_advisory_id",
            "advisory_vulnerability"."vulnerability_id" AS "av_vulnerability_id",
            "vulnerability"."id" AS "vulnerability_id",
            m.qualified_purl_id AS "qualified_purl_id",
            NULL::uuid AS "base_purl_id",
            m.sbom_id AS "sbom_id",
            m.node_id AS "node_id",
            "status"."id" AS "status_id",
            "cpe"."id" AS "cpe_id",
            "organization"."id" AS "organization_id"
        FROM cpe_status_matches m
        JOIN "status" ON m.status_id = "status"."id"
        JOIN "advisory" ON m.advisory_id = "advisory"."id"
        LEFT JOIN "organization" ON "advisory"."issuer_id" = "organization"."id"
        JOIN "advisory_vulnerability" ON m.advisory_id = "advisory_vulnerability"."advisory_id"
            AND m.vulnerability_id = "advisory_vulnerability"."vulnerability_id"
        JOIN "vulnerability" ON "advisory_vulnerability"."vulnerability_id" = "vulnerability"."id"
        LEFT JOIN "cpe" ON m.context_cpe_id = "cpe"."id"
        WHERE ($2::text[] = ARRAY[]::text[] OR "status"."slug" = ANY($2::text[]))
          AND "advisory"."deprecated" = false
        "#
    .to_string()
}

pub fn product_advisory_info_sql() -> String {
    r#"
        WITH
        -- Read describing CPEs from the materialized table
        filtered_cpes AS (
            SELECT cpe.*
            FROM sbom_describing_cpe sdc
            JOIN cpe ON sdc.cpe_id = cpe.id
            WHERE sdc.sbom_id = $1
        ),
        generalized_cpes AS (
            SELECT *
            FROM cpe
            WHERE (vendor, product, version) IN (
                  SELECT vendor, product, split_part(version, '.', 1)
                  FROM filtered_cpes
              )
        ),
        allowed_cpe_ids AS (
            SELECT id FROM filtered_cpes
            UNION
            SELECT id FROM generalized_cpes
        ),

        -- Pre-filter SBOM packages for this specific SBOM to avoid repeated scans
        sbom_purls AS (
            SELECT
                qp.id as qualified_purl_id,
                bp.name,
                bp.namespace,
                qp.purl,
                spr.sbom_id,
                spr.node_id
            FROM sbom_node_purl_ref spr
            JOIN qualified_purl qp ON spr.qualified_purl_id = qp.id
            JOIN versioned_purl vp ON qp.versioned_purl_id = vp.id
            JOIN base_purl bp ON vp.base_purl_id = bp.id
            WHERE spr.sbom_id = $1
        ),

        -- Split OR condition into UNION to enable index usage
        -- Match 1: Simple name equality (most common case)
        product_status_matches_name AS (
            SELECT DISTINCT
                ps.id as product_status_id,
                ps.advisory_id,
                ps.vulnerability_id,
                ps.status_id,
                ps.context_cpe_id,
                sp.qualified_purl_id,
                sp.sbom_id,
                sp.node_id
            FROM sbom_purls sp
            CROSS JOIN LATERAL (
                SELECT candidate.* FROM product_status candidate
                WHERE candidate.package = sp.name
                OFFSET 0
            ) ps
            WHERE {product_context}
        ),

        -- Match 2: Namespace/name concatenation (handles scoped packages like npm, maven)
        product_status_matches_namespace AS (
            SELECT DISTINCT
                ps.id as product_status_id,
                ps.advisory_id,
                ps.vulnerability_id,
                ps.status_id,
                ps.context_cpe_id,
                sp.qualified_purl_id,
                sp.sbom_id,
                sp.node_id
            FROM sbom_purls sp
            CROSS JOIN LATERAL (
                SELECT candidate.* FROM product_status candidate
                WHERE candidate.package = CONCAT(sp.namespace, '/', sp.name)
                OFFSET 0
            ) ps
            WHERE sp.namespace IS NOT NULL
              AND {product_context}
        ),

        -- Union the two match types to eliminate OR in JOIN
        all_matches AS (
            SELECT * FROM product_status_matches_name
            UNION
            SELECT * FROM product_status_matches_namespace
        )

        -- Final query joins to get all required fields
        SELECT DISTINCT
            "advisory"."id" AS "advisory_id",
            "advisory_vulnerability"."advisory_id" AS "av_advisory_id",
            "advisory_vulnerability"."vulnerability_id" AS "av_vulnerability_id",
            "vulnerability"."id" AS "vulnerability_id",
            m.qualified_purl_id AS "qualified_purl_id",
            NULL::uuid AS "base_purl_id",
            m.sbom_id AS "sbom_id",
            m.node_id AS "node_id",
            "status"."id" AS "status_id",
            "cpe"."id" AS "cpe_id",
            "organization"."id" AS "organization_id"
        FROM all_matches m
        JOIN sbom_package ON sbom_package.sbom_id = m.sbom_id AND sbom_package.node_id = m.node_id
        JOIN sbom_node ON sbom_node.sbom_id = m.sbom_id AND sbom_node.node_id = m.node_id
        JOIN "status" ON m.status_id = "status"."id"
        JOIN "advisory" ON m.advisory_id = "advisory"."id"
        LEFT JOIN "organization" ON "advisory"."issuer_id" = "organization"."id"
        JOIN "advisory_vulnerability" ON m.advisory_id = "advisory_vulnerability"."advisory_id"
            AND m.vulnerability_id = "advisory_vulnerability"."vulnerability_id"
        JOIN "vulnerability" ON "advisory_vulnerability"."vulnerability_id" = "vulnerability"."id"
        LEFT JOIN "cpe" ON m.context_cpe_id = "cpe"."id"
        WHERE ($2::text[] = ARRAY[]::text[] OR "status"."slug" = ANY($2::text[]))
          AND "advisory"."deprecated" = false
        "#
    .replace(
        "{product_context}",
        &legacy_context::filter(
            "ps.context_cpe_id",
            "sp.purl",
            // The product version range describes the product, not the installed RPM.
            "NULL::text",
            "ps.context_cpe_id IN (SELECT id FROM allowed_cpe_ids)",
            "NOT EXISTS (SELECT 1 FROM filtered_cpes)",
            &legacy_context::attribute_proof("proof_d.sbom_id = sp.sbom_id"),
        ),
    )
}
