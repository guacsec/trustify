//! Read-time resolution of Red Hat Lightwell remediation evidence.
//!
//! A Lightwell record without a CVE alias is stored under its own `RHLW-…` ID, with its upstream
//! CVEs linked through `advisory_vulnerability_upstream`. Such a record is remediation evidence
//! only: it never establishes that a component is affected. An independent CVE finding on an
//! installed component is resolved here, per component and CVE, before any view groups or counts.
//!
//! All evidence comes from the active record itself: its package, its unambiguous base, its exact
//! fixed version and the CVEs it names. No build naming scheme is assumed, and membership is
//! never granted from a version prefix alone:
//!
//! * an installed version equal to a record's fixed version has that record's CVEs resolved;
//! * an installed version equal to an active record's fixed version is a published build of that
//!   record's line (same package, base and flavor): it also carries the fixes of the earlier
//!   builds published on the line, so their CVEs are resolved too (cumulative fixes);
//! * an installed version equal to the base keeps the finding and is offered the fixed versions
//!   of that line (from the earliest one fixing the CVE onwards, as later builds carry the fix);
//! * any other version — an unlisted build such as `1.5.16.rhlw-00022` next to the recorded
//!   `1.5.16.rhlw-00002`, a withdrawn record's build, another base, flavor or vendor build — is
//!   left unchanged, with no fixes.
//!
//! `backport_base_version` is not stored on this branch. A record's base is the single distinct
//! exact `affected` version of the generic scheme, which the loader creates from the record's
//! explicit `versions[]`. A missing or ambiguous base, or a fixed version that is not on the base's
//! line and flavor, makes the record offer nothing, so the independent finding stays unchanged.

use sea_orm::{ConnectionTrait, DbBackend, DbErr, FromQueryResult, Statement};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use tracing::instrument;
use trustify_entity::version_scheme::VersionScheme;
use uuid::Uuid;

#[cfg(test)]
mod test;

/// The ID prefix of Lightwell records, which the loader also uses as their vulnerability key.
pub(crate) const RECORD_PREFIX: &str = "RHLW-";

/// Whether a vulnerability ID is a Lightwell record key rather than a vulnerability.
pub(crate) fn is_record_key(vulnerability_id: &str) -> bool {
    vulnerability_id.starts_with(RECORD_PREFIX)
}

/// A SQL predicate excluding Lightwell record keys stored in `column`.
pub(crate) fn not_record_key_sql(column: &str) -> String {
    format!("{column} NOT LIKE '{RECORD_PREFIX}%'")
}

/// One token of a normalized version.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Number(u64),
    Text(String),
}

/// Split a version into tokens, treating padded leading numeric segments (`2.0`, `2.0.0`) and
/// separators (`28.2-jre`, `28.2.0.jre`) as equal, while text such as a flavor stays significant.
fn tokens(version: &str) -> Vec<Token> {
    let mut tokens = version
        .split(['.', '-', '_', '+'])
        .filter(|token| !token.is_empty())
        .map(|token| match token.parse::<u64>() {
            Ok(number) => Token::Number(number),
            Err(_) => Token::Text(token.to_ascii_lowercase()),
        })
        .collect::<Vec<_>>();
    let numeric = tokens
        .iter()
        .take_while(|token| matches!(token, Token::Number(_)))
        .count();
    let mut end = numeric;
    while end > 1 && tokens[end - 1] == Token::Number(0) {
        end -= 1;
    }
    tokens.drain(end..numeric);
    tokens
}

/// Whether a fixed version (or its naming prefix) is a build of exactly the base version: it
/// spells the base (trailing zero release segments aside, so `2.0` is `2.0.0`) and continues with
/// a non-numeric marker (`.rhlw-`, `-android-rhlw-`, `.lightwell-final`). A further release
/// number before the marker names another upstream version (`2.17.0` → `2.17.4.rhlw-`, `2.0` →
/// `2.1.rhlw-`, `2.17.3` → `2.17.3.1.rhlw-`), and so does an ordinary later release or another
/// flavor; none of them counts.
fn extends_base(base: &str, fixed: &str) -> bool {
    let base = tokens(base);
    let fixed = tokens(fixed);
    fixed.starts_with(&base) && matches!(fixed.get(base.len()), Some(Token::Text(_)))
}

/// The naming a recorded fixed version demonstrates: its literal prefix and terminal revision,
/// when it ends in ASCII digits (`1.5.16.rhlw-` and `2` for `1.5.16.rhlw-00002`).
fn naming(fixed: &str) -> Option<(&str, u64)> {
    let prefix = fixed.trim_end_matches(|c: char| c.is_ascii_digit());
    let digits = &fixed[prefix.len()..];
    if prefix.is_empty() || digits.is_empty() {
        return None;
    }
    Some((prefix, digits.parse().ok()?))
}

/// A stored status row of a Lightwell record, as needed to establish its base and fix.
#[derive(Clone, Debug, FromQueryResult)]
pub(crate) struct RecordStatusRow {
    pub(crate) advisory_id: Uuid,
    pub(crate) base_purl_id: Uuid,
    pub(crate) status: String,
    pub(crate) version_scheme_id: VersionScheme,
    pub(crate) low_version: Option<String>,
    pub(crate) low_inclusive: Option<bool>,
    pub(crate) high_version: Option<String>,
    pub(crate) high_inclusive: Option<bool>,
}

impl RecordStatusRow {
    /// The version of an explicit `versions[]` entry: an exact, generic-scheme `affected` row.
    fn explicit_affected(&self) -> Option<&str> {
        match (
            self.status.as_str(),
            self.version_scheme_id,
            &self.low_version,
            self.low_inclusive,
            &self.high_version,
            self.high_inclusive,
        ) {
            ("affected", VersionScheme::Generic, Some(low), Some(true), Some(high), Some(true))
                if low == high =>
            {
                Some(low)
            }
            _ => None,
        }
    }

    /// The fixing build of a range: the release loader stores a range's `fixed` event as an
    /// exact `fixed` row of the native (non-generic) scheme. No other shape is accepted.
    fn fixing_build(&self) -> Option<&str> {
        match (
            self.status.as_str(),
            self.version_scheme_id,
            &self.low_version,
            self.low_inclusive,
            &self.high_version,
            self.high_inclusive,
        ) {
            ("fixed", VersionScheme::Generic, ..) => None,
            ("fixed", _, Some(low), Some(true), Some(high), Some(true)) if low == high => Some(low),
            _ => None,
        }
    }

    /// The version a row publishes as fixed: any exact `fixed` row, whatever its scheme. Unlike
    /// [`Self::fixing_build`], this establishes no base or line; it only says which exact build
    /// the record publishes.
    fn published_build(&self) -> Option<&str> {
        match (
            self.status.as_str(),
            &self.low_version,
            self.low_inclusive,
            &self.high_version,
            self.high_inclusive,
        ) {
            ("fixed", Some(low), Some(true), Some(high), Some(true)) if low == high => Some(low),
            _ => None,
        }
    }
}

/// The distinct CVEs that each Lightwell record names in its upstream array, by advisory, sorted.
///
/// Advisory views show these references in place of the record's own key. They are references
/// only: no score, description or finding is derived from them, and GHSA references are not
/// counted. Advisories that are not Lightwell records have no entry.
#[instrument(skip_all, err(level = tracing::Level::INFO))]
pub(crate) async fn references<C: ConnectionTrait>(
    advisory_ids: impl IntoIterator<Item = Uuid>,
    db: &C,
) -> Result<HashMap<Uuid, Vec<String>>, DbErr> {
    let advisory_ids = advisory_ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if advisory_ids.is_empty() {
        return Ok(HashMap::new());
    }

    let rows = UpstreamRow::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
            r#"
            SELECT DISTINCT avu.advisory_id, avu.upstream_id
            FROM advisory_vulnerability_upstream avu
            JOIN advisory a ON a.id = avu.advisory_id
            WHERE avu.advisory_id = ANY($1::uuid[])
              AND avu.vulnerability_id = a.identifier
              AND a.identifier LIKE '{RECORD_PREFIX}%'
              AND avu.upstream_id LIKE 'CVE-%'
            ORDER BY avu.advisory_id, avu.upstream_id
            "#
        ),
        [advisory_ids.into()],
    ))
    .all(db)
    .await?;

    let mut references = HashMap::<Uuid, Vec<String>>::new();
    for row in rows {
        references
            .entry(row.advisory_id)
            .or_default()
            .push(row.upstream_id);
    }
    Ok(references)
}

/// The `advisory_vulnerability` entries `(advisory, record key)` of the Lightwell records that
/// explicitly name `cve` in their upstream array, whatever their state (callers apply
/// deprecation). A vulnerability view lists such a record as a related advisory only. Collected
/// first, so that the view's own query filters on indexed `advisory_vulnerability` columns.
#[instrument(skip(db), err(level = tracing::Level::INFO))]
pub(crate) async fn naming_records<C: ConnectionTrait>(
    cve: &str,
    db: &C,
) -> Result<Vec<(Uuid, String)>, DbErr> {
    #[derive(FromQueryResult)]
    struct Entry {
        advisory_id: Uuid,
        vulnerability_id: String,
    }
    let entries = Entry::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
            r#"
            SELECT avu.advisory_id, avu.vulnerability_id
            FROM advisory_vulnerability_upstream avu
            JOIN advisory a ON a.id = avu.advisory_id
            WHERE avu.upstream_id = $1
              AND avu.vulnerability_id = a.identifier
              AND a.identifier LIKE '{RECORD_PREFIX}%'
            "#
        ),
        [cve.into()],
    ))
    .all(db)
    .await?;
    Ok(entries
        .into_iter()
        .map(|entry| (entry.advisory_id, entry.vulnerability_id))
        .collect())
}

/// An upstream link of a Lightwell record.
#[derive(Clone, Debug, FromQueryResult)]
pub(crate) struct UpstreamRow {
    pub(crate) advisory_id: Uuid,
    pub(crate) upstream_id: String,
}

/// One active Lightwell record's fixed version for one package.
#[derive(Clone, Debug)]
struct Record {
    /// The Lightwell advisory this record is.
    advisory_id: Uuid,
    /// The exact base version.
    base: String,
    /// The exact fixed version.
    fix_version: String,
    /// The naming prefix and revision the fixed version demonstrates, if any.
    naming: Option<(String, u64)>,
    cves: BTreeSet<String>,
}

impl Record {
    /// Whether this record is on the line `(base, prefix)`.
    fn on_line(&self, base: &str, prefix: &str) -> bool {
        self.base == base && self.naming.as_ref().is_some_and(|(own, _)| own == prefix)
    }

    /// The revision of this record's fix, on its line.
    fn revision(&self) -> Option<u64> {
        self.naming.as_ref().map(|(_, revision)| *revision)
    }
}

/// The outcome of applying Lightwell evidence to one independent finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// The installed Lightwell build already contains a fix for the CVE.
    Resolved,
    /// The finding remains; these same-line Lightwell builds fix it (possibly none).
    Remaining { fixes: Vec<String> },
}

/// Active Lightwell remediation evidence, by base PURL.
#[derive(Clone, Debug, Default)]
pub(crate) struct Evidence {
    records: HashMap<Uuid, Vec<Record>>,
}

impl Evidence {
    /// Load the evidence of active (neither deprecated nor withdrawn) Lightwell records for the
    /// given packages, in two batched queries.
    pub(crate) async fn load<C: ConnectionTrait>(
        base_purl_ids: impl IntoIterator<Item = Uuid>,
        db: &C,
    ) -> Result<Self, DbErr> {
        let base_purl_ids = base_purl_ids
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if base_purl_ids.is_empty() {
            return Ok(Self::default());
        }
        Self::load_where(Some(base_purl_ids), db).await
    }

    /// Load the evidence of every active Lightwell record in the catalog, with the same
    /// eligibility as [`Self::load`].
    pub(crate) async fn load_all<C: ConnectionTrait>(db: &C) -> Result<Self, DbErr> {
        Self::load_where(None, db).await
    }

    /// Load active record rows, for the given packages or for all of them.
    #[instrument(skip_all, fields(catalog = base_purl_ids.is_none()), err(level = tracing::Level::INFO))]
    async fn load_where<C: ConnectionTrait>(
        base_purl_ids: Option<Vec<Uuid>>,
        db: &C,
    ) -> Result<Self, DbErr> {
        let sql = format!(
            r#"
            SELECT
                ps.advisory_id,
                ps.base_purl_id,
                s.slug AS status,
                vr.version_scheme_id,
                vr.low_version,
                vr.low_inclusive,
                vr.high_version,
                vr.high_inclusive
            FROM purl_status ps
            JOIN advisory a ON a.id = ps.advisory_id
            JOIN status s ON s.id = ps.status_id
            JOIN version_range vr ON vr.id = ps.version_range_id
            WHERE ps.vulnerability_id = a.identifier
              AND a.identifier LIKE '{RECORD_PREFIX}%'
              AND NOT a.deprecated
              AND a.withdrawn IS NULL
              {}
            "#,
            if base_purl_ids.is_some() {
                "AND ps.base_purl_id = ANY($1::uuid[])"
            } else {
                ""
            }
        );
        let statement = match base_purl_ids {
            Some(ids) => Statement::from_sql_and_values(DbBackend::Postgres, sql, [ids.into()]),
            None => Statement::from_string(DbBackend::Postgres, sql),
        };
        let statuses = RecordStatusRow::find_by_statement(statement)
            .all(db)
            .await?;

        let advisory_ids = statuses
            .iter()
            .map(|row| row.advisory_id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if advisory_ids.is_empty() {
            return Ok(Self::default());
        }

        let upstream = UpstreamRow::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Postgres,
            r#"
            SELECT avu.advisory_id, avu.upstream_id
            FROM advisory_vulnerability_upstream avu
            JOIN advisory a ON a.id = avu.advisory_id
            WHERE avu.advisory_id = ANY($1::uuid[])
              AND avu.vulnerability_id = a.identifier
              AND avu.upstream_id LIKE 'CVE-%'
            "#,
            [advisory_ids.into()],
        ))
        .all(db)
        .await?;

        Ok(Self::from_rows(statuses, upstream))
    }

    /// The CVEs for which at least one eligible record supplies a fixed version: an active
    /// record with a single base, a fixed version on that base's line, and an explicit upstream
    /// link to the CVE. A bare upstream link without such a fix does not count.
    pub(crate) fn fixed_cves(&self) -> BTreeSet<&str> {
        self.records
            .values()
            .flatten()
            .flat_map(|record| &record.cves)
            .map(String::as_str)
            .collect()
    }

    /// Build the evidence from a record's stored rows. Rows must belong to active records only.
    pub(crate) fn from_rows(statuses: Vec<RecordStatusRow>, upstream: Vec<UpstreamRow>) -> Self {
        let mut cves = HashMap::<Uuid, BTreeSet<String>>::new();
        for link in upstream
            .into_iter()
            .filter(|link| link.upstream_id.starts_with("CVE-"))
        {
            cves.entry(link.advisory_id)
                .or_default()
                .insert(link.upstream_id);
        }

        #[derive(Default)]
        struct Candidate {
            bases: BTreeSet<String>,
            fixes: BTreeSet<String>,
        }
        let mut candidates = BTreeMap::<(Uuid, Uuid), Candidate>::new();
        for row in &statuses {
            let candidate = candidates
                .entry((row.advisory_id, row.base_purl_id))
                .or_default();
            if let Some(base) = row.explicit_affected() {
                candidate.bases.insert(base.to_string());
            }
            if let Some(fix) = row.fixing_build() {
                candidate.fixes.insert(fix.to_string());
            }
        }

        let mut records = HashMap::<Uuid, Vec<Record>>::new();
        for ((advisory_id, base_purl_id), candidate) in candidates {
            let Some(cves) = cves.get(&advisory_id).filter(|cves| !cves.is_empty()) else {
                continue;
            };
            let bases = candidate.bases.iter().collect::<Vec<_>>();
            let fixes = candidate.fixes.iter().collect::<Vec<_>>();
            let ([base], [fix]) = (bases.as_slice(), fixes.as_slice()) else {
                tracing::debug!(
                    "Lightwell record {advisory_id} has no single base and fix for {base_purl_id}"
                );
                continue;
            };
            // The fixed version (or the naming it demonstrates) must stay on the base's line.
            let naming = naming(fix);
            let on_line = match naming {
                Some((prefix, _)) => extends_base(base, prefix),
                None => extends_base(base, fix),
            };
            if !on_line {
                tracing::debug!(
                    "Lightwell record {advisory_id} fix {fix} is not on its base {base} for {base_purl_id}"
                );
                continue;
            }
            records.entry(base_purl_id).or_default().push(Record {
                advisory_id,
                base: (*base).clone(),
                fix_version: (*fix).clone(),
                naming: naming.map(|(prefix, revision)| (prefix.to_string(), revision)),
                cves: cves.clone(),
            });
        }

        Self { records }
    }

    /// Whether any active record exists for this package.
    pub(crate) fn covers(&self, base_purl_id: Uuid) -> bool {
        self.records.contains_key(&base_purl_id)
    }

    /// The builds the active records of this package publish: the only versions [`Self::resolve`]
    /// can resolve.
    pub(crate) fn builds(&self, base_purl_id: Uuid) -> BTreeSet<&str> {
        self.records
            .get(&base_purl_id)
            .into_iter()
            .flatten()
            .map(|record| record.fix_version.as_str())
            .collect()
    }

    /// The `(record, CVE)` pairs the active records of this package name.
    pub(crate) fn named_cves(&self, base_purl_id: Uuid) -> BTreeSet<(Uuid, &str)> {
        self.records
            .get(&base_purl_id)
            .into_iter()
            .flatten()
            .flat_map(|record| {
                record
                    .cves
                    .iter()
                    .map(|cve| (record.advisory_id, cve.as_str()))
            })
            .collect()
    }

    /// Apply the evidence to an independent finding of `cve` on an installed component.
    pub(crate) fn resolve(&self, base_purl_id: Uuid, version: &str, cve: &str) -> Resolution {
        let unchanged = Resolution::Remaining { fixes: vec![] };
        let Some(records) = self.records.get(&base_purl_id) else {
            return unchanged;
        };

        // The installed version is exactly a recorded fix for this CVE.
        if records
            .iter()
            .any(|record| record.fix_version == version && record.cves.contains(cve))
        {
            return Resolution::Resolved;
        }

        // The installed version is a build published on exactly one line: an active record's
        // fixed version. An unlisted version never joins a line, whatever its spelling.
        let lines = records
            .iter()
            .filter(|record| record.fix_version == version)
            .filter_map(|record| {
                let (prefix, installed) = record.naming.as_ref()?;
                Some((record.base.as_str(), prefix.as_str(), *installed))
            })
            .collect::<BTreeSet<_>>();
        if !lines.is_empty() {
            let [(base, prefix, installed)] = lines.into_iter().collect::<Vec<_>>()[..] else {
                return unchanged;
            };
            let line = records
                .iter()
                .filter(|record| record.on_line(base, prefix))
                .collect::<Vec<_>>();
            let Some(earliest) = earliest_revision(&line, cve) else {
                return unchanged;
            };
            if installed >= earliest {
                return Resolution::Resolved;
            }
            return Resolution::Remaining {
                fixes: line_fixes(&line, earliest.max(installed + 1)),
            };
        }

        // The installed version is exactly the base: offer every line's applicable fixes.
        let based = records
            .iter()
            .filter(|record| record.base == version)
            .collect::<Vec<_>>();
        // Fixes without a terminal revision, each once and in a stable order (records are
        // otherwise in advisory-id order), then each line's fixes in revision order.
        let mut fixes = based
            .iter()
            .filter(|record| record.naming.is_none() && record.cves.contains(cve))
            .map(|record| record.fix_version.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let prefixes = based
            .iter()
            .filter_map(|record| record.naming.as_ref().map(|(prefix, _)| prefix.as_str()))
            .collect::<BTreeSet<_>>();
        for prefix in prefixes {
            let line = based
                .iter()
                .copied()
                .filter(|record| record.on_line(version, prefix))
                .collect::<Vec<_>>();
            if let Some(earliest) = earliest_revision(&line, cve) {
                fixes.extend(line_fixes(&line, earliest));
            }
        }
        Resolution::Remaining { fixes }
    }

    /// Attribute each remaining fix of `cve` on a package to the Lightwell record that supplies
    /// it, keeping the given order.
    ///
    /// A fix belongs to the record that names `cve` and lists that fix. A later same-line build
    /// that only carries an earlier fix forward is attributed to the nearest earlier record on
    /// its line that names `cve`. Only records that name `cve` receive fixes, so carry-forward
    /// never creates a new CVE reference. Ties go to the lowest advisory ID.
    pub(crate) fn attribute(
        &self,
        base_purl_id: Uuid,
        cve: &str,
        fixes: Vec<String>,
    ) -> Vec<(Uuid, String)> {
        let naming_cve = self
            .records
            .get(&base_purl_id)
            .into_iter()
            .flatten()
            .filter(|record| record.cves.contains(cve))
            .collect::<Vec<_>>();
        fixes
            .into_iter()
            .filter_map(|fix| {
                let explicit = naming_cve
                    .iter()
                    .filter(|record| record.fix_version == fix)
                    .map(|record| record.advisory_id)
                    .min();
                let carried = || {
                    let (prefix, revision) = naming(&fix)?;
                    naming_cve
                        .iter()
                        .filter_map(|record| match &record.naming {
                            Some((own, own_revision))
                                if own == prefix && *own_revision <= revision =>
                            {
                                Some((*own_revision, std::cmp::Reverse(record.advisory_id)))
                            }
                            _ => None,
                        })
                        .max()
                        .map(|(_, std::cmp::Reverse(advisory_id))| advisory_id)
                };
                let Some(advisory_id) = explicit.or_else(carried) else {
                    tracing::debug!("No Lightwell record names {cve} for fix {fix}");
                    return None;
                };
                Some((advisory_id, fix))
            })
            .collect()
    }

    /// The `(base PURL, version, CVE)` findings resolved by the evidence, for the given installed
    /// components. Only CVEs some active record on the component's line names can be resolved.
    pub(crate) fn resolved<'a>(
        &self,
        components: impl IntoIterator<Item = (Uuid, &'a str)>,
    ) -> Vec<(Uuid, String, String)> {
        let mut result = Vec::new();
        for (base_purl_id, version) in components {
            let Some(records) = self.records.get(&base_purl_id) else {
                continue;
            };
            let cves = records
                .iter()
                .flat_map(|record| &record.cves)
                .collect::<BTreeSet<_>>();
            for cve in cves {
                if self.resolve(base_purl_id, version, cve) == Resolution::Resolved {
                    result.push((base_purl_id, version.to_string(), cve.clone()));
                }
            }
        }
        result
    }
}

/// The naming prefixes of the builds that any Lightwell record of these packages publishes,
/// active, withdrawn or deprecated, by package (`1.5.16.rhlw-` for `1.5.16.rhlw-00002`).
/// A version spelled with one of them is a Lightwell build ([`is_lightwell_build`]), which only
/// the active evidence may recommend.
#[instrument(skip_all, err(level = tracing::Level::INFO))]
pub(crate) async fn build_namings<C: ConnectionTrait>(
    base_purl_ids: impl IntoIterator<Item = Uuid>,
    db: &C,
) -> Result<HashMap<Uuid, BTreeSet<String>>, DbErr> {
    let rows = record_rows(base_purl_ids, "true", db).await?;
    let mut namings = HashMap::<Uuid, BTreeSet<String>>::new();
    for row in &rows {
        if let Some((prefix, _)) = row.fixing_build().and_then(naming) {
            namings
                .entry(row.base_purl_id)
                .or_default()
                .insert(prefix.to_string());
        }
    }
    Ok(namings)
}

/// The builds that active (neither deprecated nor withdrawn) Lightwell records of these packages
/// publish, by package, whether or not the records establish a base. A Lightwell build
/// ([`is_lightwell_build`]) no active record publishes, such as a withdrawn record's or one no
/// record lists, is never recommended, not even by the ordinary vendor-pattern selection.
#[instrument(skip_all, err(level = tracing::Level::INFO))]
pub(crate) async fn active_builds<C: ConnectionTrait>(
    base_purl_ids: impl IntoIterator<Item = Uuid>,
    db: &C,
) -> Result<HashMap<Uuid, BTreeSet<String>>, DbErr> {
    let rows = record_rows(
        base_purl_ids,
        "NOT a.deprecated AND a.withdrawn IS NULL",
        db,
    )
    .await?;
    let mut builds = HashMap::<Uuid, BTreeSet<String>>::new();
    for row in &rows {
        if let Some(build) = row.published_build() {
            builds
                .entry(row.base_purl_id)
                .or_default()
                .insert(build.to_string());
        }
    }
    Ok(builds)
}

/// Whether `version` is spelled as a Lightwell build: a release followed by an `rhlw` marker and
/// a terminal numeric revision, whatever the separators (`1.5.16.rhlw-00002`,
/// `28.2.0.jre-rhlw-00001`, `4.1.13.Final-rhlw-00001`, `1.42.47+rhlw.1`). The spelling only marks
/// a candidate that needs publication evidence; it is never that evidence.
///
/// Recognition is textual, never numeric: the release may carry a leading `v` (`v1.5.18`) and
/// the revision is any ASCII digit sequence, even one beyond `u64`, so whether a version needs
/// publication evidence never depends on whether an integer parser can order it.
pub(crate) fn is_lightwell_spelling(version: &str) -> bool {
    let segments = version
        .split(['.', '-', '_', '+'])
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    let is_digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match segments.as_slice() {
        [release, .., marker, revision] => {
            let release = release.strip_prefix(['v', 'V']).unwrap_or(release);
            is_digits(release) && marker.eq_ignore_ascii_case("rhlw") && is_digits(revision)
        }
        _ => false,
    }
}

/// Whether `version` is a Lightwell build no active record publishes: spelled as one
/// ([`is_lightwell_spelling`]) or named like a build of the package's records (`namings`, from
/// [`build_namings`]), and not among the builds active records publish (`active`, from
/// [`active_builds`]). `/recommend` never offers such a candidate; the report credits it only
/// through an independent advisory's explicit fix of that exact build, never through a Lightwell
/// record.
pub(crate) fn is_unpublished_build(
    namings: Option<&BTreeSet<String>>,
    active: Option<&BTreeSet<String>>,
    version: &str,
) -> bool {
    (is_lightwell_spelling(version)
        || namings.is_some_and(|namings| is_lightwell_build(namings, version)))
        && !active.is_some_and(|active| active.contains(version))
}

/// The status rows of the Lightwell records of these packages matching the trusted SQL
/// `condition` over the record `a`.
async fn record_rows<C: ConnectionTrait>(
    base_purl_ids: impl IntoIterator<Item = Uuid>,
    condition: &str,
    db: &C,
) -> Result<Vec<RecordStatusRow>, DbErr> {
    let base_purl_ids = base_purl_ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if base_purl_ids.is_empty() {
        return Ok(vec![]);
    }
    RecordStatusRow::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
            r#"
            SELECT
                ps.advisory_id,
                ps.base_purl_id,
                s.slug AS status,
                vr.version_scheme_id,
                vr.low_version,
                vr.low_inclusive,
                vr.high_version,
                vr.high_inclusive
            FROM purl_status ps
            JOIN advisory a ON a.id = ps.advisory_id
            JOIN status s ON s.id = ps.status_id
            JOIN version_range vr ON vr.id = ps.version_range_id
            WHERE ps.vulnerability_id = a.identifier
              AND a.identifier LIKE '{RECORD_PREFIX}%'
              AND ps.base_purl_id = ANY($1::uuid[])
              AND ({condition})
            "#
        ),
        [base_purl_ids.into()],
    ))
    .all(db)
    .await
}

/// Whether `version` is spelled as a Lightwell build of a package with these `namings`
/// ([`build_namings`]): a naming prefix followed by a terminal revision.
pub(crate) fn is_lightwell_build(namings: &BTreeSet<String>, version: &str) -> bool {
    naming(version).is_some_and(|(prefix, _)| namings.contains(prefix))
}

/// The earliest revision on a line among the records naming `cve`.
fn earliest_revision(line: &[&Record], cve: &str) -> Option<u64> {
    line.iter()
        .filter(|record| record.cves.contains(cve))
        .filter_map(|record| record.revision())
        .min()
}

/// The fixed versions on a line from revision `from` onwards, in revision order: later builds on
/// the same line carry earlier fixes.
fn line_fixes(line: &[&Record], from: u64) -> Vec<String> {
    let mut fixes = line
        .iter()
        .filter_map(|record| Some((record.revision()?, record.fix_version.clone())))
        .filter(|(revision, _)| *revision >= from)
        .collect::<Vec<_>>();
    fixes.sort();
    fixes.dedup();
    fixes.into_iter().map(|(_, version)| version).collect()
}
