use itertools::Itertools;
use sea_orm::{
    ActiveEnum, EntityTrait, QuerySelect, QueryTrait, Select,
    sea_query::{Alias, Expr},
};
use trustify_common::db::query::Query;
use trustify_entity::{
    relationship::Relationship, sbom_crypto, sbom_crypto::CryptoAssetType, sbom_node,
};
use uuid::Uuid;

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

/// A material-only search is global unless it explicitly selects one report.
pub(super) fn is_global(
    query: &Query,
    asset_type: Option<CryptoAssetType>,
    sbom_id: Option<Uuid>,
) -> bool {
    if sbom_id.is_some() {
        return false;
    }
    let material = CryptoAssetType::RelatedCryptoMaterial;
    let material_only = asset_type == Some(material)
        || query
            .equality_values(&["asset_type", "sbom_crypto:asset_type"])
            .any(|values| {
                values
                    .iter()
                    .all(|v| CryptoAssetType::try_from_value(v).ok() == Some(material))
            });

    // The inner join equates the two SBOM ID columns. Parse UUIDs as the SQL filter does,
    // so different spellings of the same UUID still select a single report.
    material_only
        && !query
            .equality_values(&["sbom_id", "sbom_crypto:sbom_id", "sbom_node:sbom_id"])
            .any(|values| {
                matches!(
                    values
                        .iter()
                        .map(|v| Uuid::parse_str(v).ok())
                        .all_equal_value(),
                    Ok(Some(_))
                )
            })
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use trustify_common::db::query::q;

    #[test]
    fn groups_only_explicit_material_selections() {
        for (filter, grouped) in [
            ("asset_type=related-crypto-material", true),
            (
                r"name=x\&y&SBOM_CRYPTO:ASSET_TYPE=related\-crypto-material",
                true,
            ),
            (
                "asset_type!=algorithm&asset_type=related-crypto-material",
                true,
            ),
            (
                "asset_type=related-crypto-material|related-crypto-material",
                true,
            ),
            ("asset_type=algorithm|related-crypto-material", false),
            (r"asset_type=algorithm\|related-crypto-material", false),
            ("asset_type!=related-crypto-material", false),
            ("asset_type~material", false),
            ("asset_type=RELATED-CRYPTO-MATERIAL", false),
            (r"name=foo\&asset_type=related-crypto-material", false),
            ("properties:asset_type=related-crypto-material", false),
            ("", false),
        ] {
            assert_eq!(is_global(&q(filter), None, None), grouped, "{filter}");
        }
        assert!(is_global(
            &q(""),
            Some(CryptoAssetType::RelatedCryptoMaterial),
            None
        ));
        assert!(!is_global(&q(""), Some(CryptoAssetType::Algorithm), None));
    }

    #[test]
    fn only_one_exact_sbom_id_is_occurrence_scoped() {
        let material = Some(CryptoAssetType::RelatedCryptoMaterial);
        let a = Uuid::from_u128(10);
        let b = Uuid::from_u128(11);
        assert!(!is_global(
            &q("asset_type=related-crypto-material"),
            None,
            Some(a)
        ));
        for (filter, grouped) in [
            (format!("sbom_id={a}"), false),
            (format!("SBOM_CRYPTO:SBOM_ID={a}"), false),
            (format!("sbom_node:sbom_id={a}|{}", a.simple()), false),
            (format!("sbom_id!={b}&sbom_id={a}"), false),
            (format!("sbom_id={a}|{b}"), true),
            (format!("sbom_id!={a}"), true),
            (format!("sbom_id>={a}"), true),
            (format!("properties:sbom_id={a}"), true),
            (format!(r"name=foo\&sbom_id={a}"), true),
        ] {
            assert_eq!(is_global(&q(&filter), material, None), grouped, "{filter}");
        }
    }
}
