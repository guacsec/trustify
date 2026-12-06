use sea_orm::{
    ActiveEnum, EntityTrait, QuerySelect, QueryTrait, Select,
    sea_query::{Alias, Expr},
};
use trustify_entity::{relationship::Relationship, sbom_crypto, sbom_node};

const PROJECT_SCOPE: &str = r"COALESCE((
    SELECT jsonb_agg(jsonb_build_array(purl.qualified_purl_id, pkg.version)) -> 0
    FROM package_relates_to_package rel
    LEFT JOIN sbom_node_purl_ref purl
        ON (purl.sbom_id, purl.node_id) = (rel.sbom_id, rel.right_node_id)
    LEFT JOIN sbom_package pkg
        ON (pkg.sbom_id, pkg.node_id) = (rel.sbom_id, rel.right_node_id)
    WHERE rel.sbom_id = sbom_crypto.sbom_id AND rel.relationship = $1
    HAVING count(*) = 1 AND count(purl.qualified_purl_id) = 1
), to_jsonb(sbom_crypto.sbom_id))";

/// Group reports of a material finding, not physical keys. A bom-ref is document-local:
/// only compare it across reports describing the same package. Without unambiguous
/// package provenance, keep the occurrence scoped to its original SBOM.
///
/// `occurrences` has already been filtered, but must not yet be ordered or paginated.
/// Return the earliest source ID as a stable, valid representative for existing clients.
pub(super) fn group(occurrences: Select<sbom_crypto::Entity>) -> Select<sbom_crypto::Entity> {
    use sbom_crypto::{Column, Entity};

    let sources = "array_agg(sbom_crypto.sbom_id ORDER BY sbom_crypto.sbom_id)";
    let mut groups = occurrences
        .select_only()
        .column_as(Expr::cust(format!("({sources})[1]")), "sbom_id")
        .column_as(Expr::cust(sources), "source_sbom_ids")
        .columns([
            Column::NodeId,
            Column::AssetType,
            Column::Oid,
            Column::Properties,
        ])
        .group_by(Column::NodeId)
        .group_by(Column::AssetType)
        .group_by(Column::Oid)
        .group_by(Column::Properties)
        .group_by(sbom_node::Column::Name)
        .group_by(Expr::cust_with_values(
            PROJECT_SCOPE,
            [Relationship::Describes.to_value()],
        ))
        .group_by(Expr::cust(
            "(SELECT jsonb_object_agg(c.type, c.value) FROM sbom_node_checksum c \
              WHERE (c.sbom_id, c.node_id) = (sbom_crypto.sbom_id, sbom_crypto.node_id))",
        ));

    let mut findings = Entity::find().column_as(
        Expr::col((Entity, Alias::new("source_sbom_ids"))),
        "source_sbom_ids",
    );
    QueryTrait::query(&mut findings)
        .from_clear()
        .from_subquery(QueryTrait::query(&mut groups).clone(), Entity);
    findings
}
