//! Checking the version of an SBOM node against the version range of an assertion.
//!
//! Some identifiers name a product, but not its version, e.g. the model number of a firmware. An
//! advisory then states the versions of that product separately (e.g. `vers:semver/<4.1.0`), and
//! the node only matches if its own version is in that range.

use super::{Assertion, NodeRef};
use crate::{compute::on_worker, error::Error};
use sea_orm::{ConnectionTrait, FromQueryResult};
use serde::Serialize;
use std::{
    borrow::Borrow,
    collections::{BTreeSet, HashMap, HashSet},
};
use tracing::{Instrument, info_span};
use trustify_common::db::sql;
use trustify_entity::{
    version_key::{VersionKey, encode},
    version_scheme::VersionScheme,
};
use uuid::Uuid;

#[derive(FromQueryResult)]
struct InRangeRow {
    sbom_id: Uuid,
    node_id: String,
    range_id: Uuid,
}

#[derive(FromQueryResult)]
struct VersionCandidate {
    sbom_id: Uuid,
    node_id: String,
    range_id: Uuid,
    version: String,
    scheme: VersionScheme,
}

#[derive(Serialize)]
struct KeyCandidate {
    sbom_id: Uuid,
    node_id: String,
    range_id: Uuid,
    version: String,
    exact_value: Option<String>,
    order_key: Option<Vec<String>>,
    maven_domain: Option<i16>,
}

impl VersionCandidate {
    fn with_key(self, key: Option<&VersionKey>) -> KeyCandidate {
        let (exact_value, order_key, maven_domain) = match key {
            Some(VersionKey::Ordered(key)) => (
                None,
                Some(key.tokens().to_vec()),
                Some(key.maven_domain() as i16),
            ),
            Some(VersionKey::EqualityOnly(key)) => (Some(key.value().to_owned()), None, None),
            None => (None, None, None),
        };
        KeyCandidate {
            sbom_id: self.sbom_id,
            node_id: self.node_id,
            range_id: self.range_id,
            version: self.version,
            exact_value,
            order_key,
            maven_domain,
        }
    }
}

/// Keep the matches without a version range, and the ones whose node has a version in the range of
/// its assertion. A node without a version is in no range.
///
/// The matches can be owned or shared, as only their node and version range are read. Collecting
/// and filtering them runs on a worker thread (see [`on_worker`]), the check here.
pub async fn retain_in_range<N, A, C>(
    matches: Vec<(N, A)>,
    connection: &C,
) -> Result<Vec<(N, A)>, Error>
where
    N: Borrow<NodeRef> + Send + 'static,
    A: Borrow<Assertion> + Send + 'static,
    C: ConnectionTrait,
{
    let (matches, sboms, nodes, ranges) = on_worker(move || {
        let candidates = matches
            .iter()
            .filter_map(|(node, assertion)| {
                let node = node.borrow();
                assertion
                    .borrow()
                    .version_range_id
                    .map(|range| (node.sbom_id, node.node_id.clone(), range))
            })
            .collect::<BTreeSet<_>>();
        let mut sboms = Vec::with_capacity(candidates.len());
        let mut nodes = Vec::with_capacity(candidates.len());
        let mut ranges = Vec::with_capacity(candidates.len());
        for (sbom_id, node_id, range_id) in candidates {
            sboms.push(sbom_id);
            nodes.push(node_id);
            ranges.push(range_id);
        }
        Ok((matches, sboms, nodes, ranges))
    })
    .await?;
    if sboms.is_empty() {
        return Ok(matches);
    }

    let candidates = VersionCandidate::find_by_statement(sql(
        r#"
SELECT c.sbom_id, c.node_id, c.range_id, p.version, vr.version_scheme_id AS scheme
FROM unnest($1::uuid[], $2::text[], $3::uuid[]) AS c(sbom_id, node_id, range_id)
JOIN sbom_package p ON p.sbom_id = c.sbom_id AND p.node_id = c.node_id
JOIN version_range vr ON vr.id = c.range_id
WHERE p.version IS NOT NULL
"#,
        [sboms.into(), nodes.into(), ranges.into()],
    ))
    .all(connection)
    .instrument(info_span!("loading node versions"))
    .await?;
    if candidates.is_empty() {
        return Ok(matches
            .into_iter()
            .filter(|(_, assertion)| assertion.borrow().version_range_id.is_none())
            .collect());
    }

    let keys = on_worker(move || {
        let mut keys = HashMap::new();
        let candidates = candidates
            .into_iter()
            .map(|candidate| {
                let key = keys
                    .entry((candidate.scheme, candidate.version.clone()))
                    .or_insert_with(|| encode(candidate.scheme, &candidate.version).ok());
                candidate.with_key(key.as_ref())
            })
            .collect::<Vec<_>>();
        serde_json::to_value(candidates)
            .map_err(|err| sea_orm::DbErr::Custom(err.to_string()))
            .map_err(Error::from)
    })
    .await?;
    let rows = InRangeRow::find_by_statement(sql(
        r#"
SELECT c.sbom_id, c.node_id, c.range_id
FROM jsonb_to_recordset($1::jsonb) AS c(
    sbom_id uuid, node_id text, range_id uuid, version text, exact_value text,
    order_key text[], maven_domain smallint
)
JOIN version_range vr ON vr.id = c.range_id
LEFT JOIN version_range_key k ON k.version_range_id = vr.id
WHERE CASE k.state
    WHEN 'all' THEN true
    WHEN 'empty' THEN false
    WHEN 'exact' THEN CASE WHEN c.exact_value IS NOT NULL
                           THEN c.exact_value = ANY(k.exact_versions)
                           ELSE version_matches(c.version, vr) END
    WHEN 'interval' THEN CASE WHEN c.order_key IS NOT NULL AND
                  (k.maven_domain = c.maven_domain OR k.maven_domain = 1 OR c.maven_domain = 1)
         THEN coalesce(k.affected_range, public.version_key_range(k.lower_key, k.upper_key, k.bounds))
                  @> c.order_key
         ELSE version_matches(c.version, vr) END
    ELSE version_matches(c.version, vr)
END
"#,
        [keys.into()],
    ))
    .all(connection)
    .instrument(info_span!("checking node version keys"))
    .await?;

    on_worker(move || {
        let in_range = rows
            .into_iter()
            .map(|row| (row.sbom_id, row.node_id, row.range_id))
            .collect::<HashSet<_>>();
        Ok(matches
            .into_iter()
            .filter(
                |(node, assertion)| match assertion.borrow().version_range_id {
                    None => true,
                    Some(range) => {
                        let node = node.borrow();
                        in_range.contains(&(node.sbom_id, node.node_id.clone(), range))
                    }
                },
            )
            .collect())
    })
    .await
}
