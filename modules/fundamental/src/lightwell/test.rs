use super::*;
use rstest::rstest;

const PKG: Uuid = Uuid::from_u128(1);

/// A stored row of the explicit `versions[]` entry of a record.
fn explicit(advisory: u128, version: &str) -> RecordStatusRow {
    RecordStatusRow {
        advisory_id: Uuid::from_u128(advisory),
        base_purl_id: PKG,
        status: "affected".into(),
        version_scheme_id: VersionScheme::Generic,
        low_version: Some(version.into()),
        low_inclusive: Some(true),
        high_version: Some(version.into()),
        high_inclusive: Some(true),
    }
}

/// The stored rows of a record's range ending at `fix`, as the release OSV loader writes them:
/// an `affected` range `[introduced, fix)` and an exact `fixed` row at `fix`.
fn range(advisory: u128, introduced: Option<&str>, fix: &str) -> [RecordStatusRow; 2] {
    let row = |status: &str, low: Option<&str>, high: &str, high_inclusive: bool| RecordStatusRow {
        advisory_id: Uuid::from_u128(advisory),
        base_purl_id: PKG,
        status: status.into(),
        version_scheme_id: VersionScheme::Maven,
        low_version: low.map(Into::into),
        low_inclusive: low.map(|_| true),
        high_version: Some(high.into()),
        high_inclusive: Some(high_inclusive),
    };
    [
        row("affected", introduced, fix, false),
        row("fixed", Some(fix), fix, true),
    ]
}

/// The upstream links of a record.
fn upstream(advisory: u128, ids: &[&str]) -> Vec<UpstreamRow> {
    ids.iter()
        .map(|id| UpstreamRow {
            advisory_id: Uuid::from_u128(advisory),
            upstream_id: id.to_string(),
        })
        .collect()
}

/// A record with one explicit base version, one fixing build and its CVEs.
fn record(
    advisory: u128,
    base: &str,
    fix: &str,
    cves: &[&str],
) -> (Vec<RecordStatusRow>, Vec<UpstreamRow>) {
    let mut rows = vec![explicit(advisory, base)];
    rows.extend(range(advisory, None, fix));
    (rows, upstream(advisory, cves))
}

/// Combine several records into evidence.
fn evidence(records: Vec<(Vec<RecordStatusRow>, Vec<UpstreamRow>)>) -> Evidence {
    let (rows, links): (Vec<_>, Vec<_>) = records.into_iter().unzip();
    Evidence::from_rows(
        rows.into_iter().flatten().collect(),
        links.into_iter().flatten().collect(),
    )
}

/// The fixes of a remaining finding.
fn remaining(fixes: &[&str]) -> Resolution {
    Resolution::Remaining {
        fixes: fixes.iter().map(ToString::to_string).collect(),
    }
}

/// Verifies the naming a recorded fixed version demonstrates: literal prefix and terminal revision.
#[rstest]
#[case("2.17.3.rhlw-00006", Some(("2.17.3.rhlw-", 6)))]
#[case("4.1.17.Final-rhlw-00001", Some(("4.1.17.Final-rhlw-", 1)))]
#[case("3.0.1+rhlw.1", Some(("3.0.1+rhlw.", 1)))]
#[case("4.2.0.lwfix7", Some(("4.2.0.lwfix", 7)))]
#[case("4.2.0.lightwell-final", None)]
#[case("12", None)]
fn recorded_naming(#[case] fixed: &str, #[case] expected: Option<(&str, u64)>) {
    assert_eq!(naming(fixed), expected);
}

/// Verifies which fixed versions (or naming prefixes) stay on their base's line and flavor.
#[rstest]
#[case("2.17.3", "2.17.3.rhlw-", true)]
#[case("2.0", "2.0.0.rhlw-", true)]
#[case("28.2-jre", "28.2.0.jre-rhlw-", true)]
#[case("30.1.1-android", "30.1.1.android-rhlw-", true)]
#[case("4.2.0", "4.2.0.lightwell-final", true)]
#[case("33.2.1-jre", "33.2.1.android-rhlw-", false)]
#[case("2.17.3", "2.17.4.rhlw-", false)]
#[case("2.17.3", "2.17.4", false)]
#[case("2.17", "2.17.4.", false)]
#[case("2.17.3.rhlw-00001", "2.17.3.rhlw-", false)]
// A further release number before the marker names another upstream version, also when the base
// ends in `.0` or has fewer segments.
#[case("2.17.0", "2.17.4.rhlw-", false)]
#[case("2.0", "2.1.rhlw-", false)]
#[case("2.0", "2.0.1.rhlw-", false)]
#[case("2.17.3", "2.17.3.1.rhlw-", false)]
// Spellings of the PR #3030 records: padded (Commons Net, Guava, Databind), suffixed (Netty),
// PEP 440 local (AWS CLI), and an unfamiliar exact fix.
#[case("3.5", "3.5.0.rhlw-", true)]
#[case("3.8.0", "3.8.0.rhlw-", true)]
#[case("19.0", "19.0.0.rhlw-", true)]
#[case("2.18.0", "2.18.0.rhlw-", true)]
#[case("4.1.17.Final", "4.1.17.Final-rhlw-", true)]
#[case("1.42.61", "1.42.61+rhlw.", true)]
#[case("4.2.0", "4.2.0.lwfix", true)]
fn fixed_extends_base(#[case] base: &str, #[case] fixed: &str, #[case] expected: bool) {
    assert_eq!(extends_base(base, fixed), expected);
}

/// Verifies the Jackson builds: five findings on the base, one on 00005, none on 00006.
#[test]
fn jackson_builds_resolve_per_cve() {
    // Given the two Jackson records on base 2.17.3
    let four = [
        "CVE-2026-18401",
        "CVE-2026-68494",
        "CVE-2026-89407",
        "CVE-2026-89425",
    ];
    let evidence = evidence(vec![
        record(1, "2.17.3", "2.17.3.rhlw-00005", &four),
        record(2, "2.17.3", "2.17.3.rhlw-00006", &["CVE-2026-68498"]),
    ]);

    // Then the base keeps every finding, offered every same-line fix at or above the earliest
    for cve in four {
        assert_eq!(
            evidence.resolve(PKG, "2.17.3", cve),
            remaining(&["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"])
        );
    }
    assert_eq!(
        evidence.resolve(PKG, "2.17.3", "CVE-2026-68498"),
        remaining(&["2.17.3.rhlw-00006"])
    );

    // And 00005 keeps only CVE-2026-68498, fixed by 00006
    for cve in four {
        assert_eq!(
            evidence.resolve(PKG, "2.17.3.rhlw-00005", cve),
            Resolution::Resolved
        );
    }
    assert_eq!(
        evidence.resolve(PKG, "2.17.3.rhlw-00005", "CVE-2026-68498"),
        remaining(&["2.17.3.rhlw-00006"])
    );

    // And 00006 keeps none, including the CVEs first fixed by 00005
    for cve in four.into_iter().chain(["CVE-2026-68498"]) {
        assert_eq!(
            evidence.resolve(PKG, "2.17.3.rhlw-00006", cve),
            Resolution::Resolved
        );
    }

    // And other bases and a CVE no record names are left unchanged
    assert_eq!(evidence.resolve(PKG, "2.17.2", four[0]), remaining(&[]));
    assert_eq!(evidence.resolve(PKG, "2.18.0", four[0]), remaining(&[]));
    assert_eq!(
        evidence.resolve(PKG, "2.17.3.rhlw-00006", "CVE-2026-00000"),
        remaining(&[])
    );

    // And only the resolved pairs are listed for counting
    let mut resolved = evidence.resolved([(PKG, "2.17.3.rhlw-00005"), (PKG, "2.17.3")]);
    resolved.sort();
    assert_eq!(
        resolved,
        four.iter()
            .map(|cve| (PKG, "2.17.3.rhlw-00005".to_string(), cve.to_string()))
            .collect::<Vec<_>>()
    );
}

/// Verifies that a padded fixing build applies to its unpadded Commons Net base.
#[test]
fn commons_net_padded_base() {
    let evidence = evidence(vec![record(
        1,
        "2.0",
        "2.0.0.rhlw-00001",
        &["CVE-2021-37533"],
    )]);

    assert_eq!(
        evidence.resolve(PKG, "2.0", "CVE-2021-37533"),
        remaining(&["2.0.0.rhlw-00001"])
    );
    assert_eq!(
        evidence.resolve(PKG, "2.0.0.rhlw-00001", "CVE-2021-37533"),
        Resolution::Resolved
    );
    assert_eq!(
        evidence.resolve(PKG, "1.4.1", "CVE-2021-37533"),
        remaining(&[])
    );
}

/// Verifies that Guava Android and JRE flavors never share fixes.
#[test]
fn guava_flavors_stay_separate() {
    let evidence = evidence(vec![
        record(
            1,
            "30.1.1-android",
            "30.1.1.android-rhlw-00001",
            &["CVE-2023-2976"],
        ),
        record(2, "33.2.1-jre", "33.2.1.jre-rhlw-00001", &["CVE-2023-2976"]),
    ]);

    assert_eq!(
        evidence.resolve(PKG, "30.1.1-android", "CVE-2023-2976"),
        remaining(&["30.1.1.android-rhlw-00001"])
    );
    assert_eq!(
        evidence.resolve(PKG, "30.1.1-jre", "CVE-2023-2976"),
        remaining(&[])
    );
    assert_eq!(
        evidence.resolve(PKG, "30.1.1.android-rhlw-00001", "CVE-2023-2976"),
        Resolution::Resolved
    );
    assert_eq!(
        evidence.resolve(PKG, "33.2.1.jre-rhlw-00001", "CVE-2023-2976"),
        Resolution::Resolved
    );
    assert_eq!(
        evidence.resolve(PKG, "33.2.1-android", "CVE-2023-2976"),
        remaining(&[])
    );
}

/// Verifies that a record without a single valid base, or with a fix off its line, offers nothing.
#[rstest]
#[case::missing_base(vec![], "2.17.3.rhlw-00005")]
#[case::multiple_bases(vec!["2.17.3", "2.17.4"], "2.17.3.rhlw-00005")]
#[case::fix_on_other_line(vec!["2.17.3"], "2.17.4.rhlw-00005")]
#[case::fix_on_other_flavor(vec!["33.2.1-jre"], "33.2.1.android-rhlw-00001")]
#[case::fix_is_a_later_release(vec!["2.17.3"], "2.17.4")]
#[case::base_is_a_build(vec!["2.17.3.rhlw-00001"], "2.17.3.rhlw-00005")]
#[case::zero_base_fix_on_later_release(vec!["2.17.0"], "2.17.4.rhlw-00001")]
#[case::short_base_fix_on_later_release(vec!["2.0"], "2.1.rhlw-00001")]
#[case::fix_on_longer_release(vec!["2.17.3"], "2.17.3.1.rhlw-00001")]
fn invalid_records_offer_nothing(#[case] bases: Vec<&str>, #[case] fix: &str) {
    // Given a record whose explicit versions or fix do not establish one same-line base
    let mut rows = bases
        .iter()
        .map(|base| explicit(1, base))
        .collect::<Vec<_>>();
    rows.extend(range(1, None, fix));
    let evidence = Evidence::from_rows(rows, upstream(1, &["CVE-1"]));

    // Then it offers no fix and resolves nothing, on any candidate version
    assert!(!evidence.covers(PKG));
    for version in bases.iter().copied().chain([fix, "2.17.3"]) {
        assert_eq!(evidence.resolve(PKG, version, "CVE-1"), remaining(&[]));
    }
}

/// Verifies that an open-ended `fixed` row, a shape the release loader never writes, gives no
/// fix credit, so the upstream finding stays.
#[test]
fn open_ended_fixed_row_is_not_a_fix() {
    // Given a record whose only fixed row is open-ended
    let mut rows = vec![explicit(1, "5.0.3")];
    let [affected, mut fixed] = range(1, None, "5.0.3.rhlw-00001");
    fixed.high_version = None;
    fixed.high_inclusive = None;
    rows.extend([affected, fixed]);
    let evidence = Evidence::from_rows(rows, upstream(1, &["CVE-2022-40152"]));

    // Then it offers nothing, even to the build it names
    assert!(!evidence.covers(PKG));
    assert_eq!(
        evidence.resolve(PKG, "5.0.3.rhlw-00001", "CVE-2022-40152"),
        remaining(&[])
    );
}

/// Verifies that a build not following the recorded naming is never credited with a fix.
#[test]
fn build_off_the_recorded_naming_keeps_the_finding() {
    let evidence = evidence(vec![record(
        1,
        "5.0.3",
        "5.0.3.rhlw-00001",
        &["CVE-2022-40152"],
    )]);

    for version in [
        "5.0.3.rhlw1",
        "5.0.3.RHLW-00001",
        "5.0.3+rhlw-1",
        "5.0.3.rhlw-00001-1",
    ] {
        assert_eq!(
            evidence.resolve(PKG, version, "CVE-2022-40152"),
            remaining(&[]),
            "{version}"
        );
    }
}

/// Verifies that the lower bound of a native range never stands in for a missing base.
#[test]
fn native_range_lower_bound_is_not_a_base() {
    let rows = range(1, Some("5.6.1"), "5.6.1.rhlw-00012").to_vec();
    let evidence = Evidence::from_rows(rows, upstream(1, &["CVE-1"]));

    assert!(!evidence.covers(PKG));
    assert_eq!(
        evidence.resolve(PKG, "5.6.1.rhlw-00012", "CVE-1"),
        remaining(&[])
    );
}

/// Verifies that a record without upstream CVE links offers nothing.
#[test]
fn record_without_cves_offers_nothing() {
    let (rows, _) = record(1, "2.17.3", "2.17.3.rhlw-00005", &[]);
    let evidence = Evidence::from_rows(rows, upstream(1, &["GHSA-xxxx-xxxx-xxxx"]));

    assert!(!evidence.covers(PKG));
}

/// Verifies which vulnerability IDs are Lightwell record keys.
#[rstest]
#[case("RHLW-2026-18cc190ee66fb1ed", true)]
#[case("CVE-2026-68498", false)]
#[case("GHSA-7hhh-6rmp-j9qf", false)]
fn record_keys(#[case] id: &str, #[case] expected: bool) {
    assert_eq!(is_record_key(id), expected);
}

/// Verifies that an unfamiliar, explicitly recorded fixed version is honored exactly, without
/// assuming any naming scheme, and offered to the base.
#[rstest]
#[case::with_revision("4.2.0.lwfix7")]
#[case::without_revision("4.2.0.lightwell-final")]
fn unfamiliar_recorded_fix_is_honored(#[case] fix: &str) {
    let evidence = evidence(vec![record(1, "4.2.0", fix, &["CVE-1"])]);

    assert_eq!(evidence.resolve(PKG, fix, "CVE-1"), Resolution::Resolved);
    assert_eq!(evidence.resolve(PKG, "4.2.0", "CVE-1"), remaining(&[fix]));
    assert_eq!(evidence.resolve(PKG, "4.2.1", "CVE-1"), remaining(&[]));
}

/// Verifies the merged rule's counterexample: the unlisted Logback build 00022 does not join the
/// line of the recorded 00002 merely because its version shares the prefix. It keeps the finding,
/// with no Lightwell fixes; so does any other unlisted build on that prefix.
#[rstest]
#[case::unlisted_later("1.5.16.rhlw-00022")]
#[case::unlisted_earlier("1.5.16.rhlw-00001")]
fn unlisted_build_does_not_join_a_line(#[case] installed: &str) {
    let evidence = evidence(vec![record(
        1,
        "1.5.16",
        "1.5.16.rhlw-00002",
        &["CVE-2024-12798"],
    )]);

    assert_eq!(
        evidence.resolve(PKG, installed, "CVE-2024-12798"),
        remaining(&[])
    );
}

/// Verifies cumulative fixes on published builds: a build an active record publishes on the line
/// carries the fixes of the earlier builds published on that line (Jackson 00006 carries 00005),
/// and an earlier published build is offered the later one for the CVEs it lacks.
#[test]
fn published_build_carries_earlier_line_fixes() {
    let evidence = evidence(vec![
        record(1, "2.17.3", "2.17.3.rhlw-00005", &["CVE-A"]),
        record(2, "2.17.3", "2.17.3.rhlw-00006", &["CVE-B"]),
    ]);

    assert_eq!(
        evidence.resolve(PKG, "2.17.3.rhlw-00006", "CVE-A"),
        Resolution::Resolved
    );
    assert_eq!(
        evidence.resolve(PKG, "2.17.3.rhlw-00006", "CVE-B"),
        Resolution::Resolved
    );
    assert_eq!(
        evidence.resolve(PKG, "2.17.3.rhlw-00005", "CVE-A"),
        Resolution::Resolved
    );
    assert_eq!(
        evidence.resolve(PKG, "2.17.3.rhlw-00005", "CVE-B"),
        remaining(&["2.17.3.rhlw-00006"])
    );
}

/// Verifies that an unlisted build of another vendor or flavor does not inherit a fix.
#[rstest]
#[case::other_vendor("1.5.16", "1.5.16.rhlw-00002", "1.5.16.redhat-00022")]
#[case::other_flavor("30.1.1-android", "30.1.1.android-rhlw-00001", "30.1.1.jre-rhlw-00002")]
#[case::other_base("1.5.16", "1.5.16.rhlw-00002", "1.5.17.rhlw-00022")]
fn unlisted_build_of_other_vendor_or_flavor_does_not_inherit(
    #[case] base: &str,
    #[case] fix: &str,
    #[case] installed: &str,
) {
    let evidence = evidence(vec![record(1, base, fix, &["CVE-1"])]);

    assert_eq!(evidence.resolve(PKG, installed, "CVE-1"), remaining(&[]));
}

/// Verifies that the fixes offered to a base list each fixing version once, in an order that does
/// not depend on record ids: revision-less fixes sorted, then each line in revision order.
#[rstest]
#[case::ids_ascending([1, 2, 3, 4, 5])]
#[case::ids_descending([5, 4, 3, 2, 1])]
fn base_fixes_are_unique_and_ordered(#[case] ids: [u128; 5]) {
    // Given records sharing fixed versions, with and without a terminal revision
    let evidence = evidence(vec![
        record(ids[0], "4.2.0", "4.2.0.beta", &["CVE-1"]),
        record(ids[1], "4.2.0", "4.2.0.rhlw-00002", &["CVE-1"]),
        record(ids[2], "4.2.0", "4.2.0.alpha", &["CVE-1"]),
        record(ids[3], "4.2.0", "4.2.0.beta", &["CVE-1"]),
        record(ids[4], "4.2.0", "4.2.0.rhlw-00002", &["CVE-1"]),
    ]);

    // When the base is resolved
    let resolution = evidence.resolve(PKG, "4.2.0", "CVE-1");

    // Then each fixing version is offered once, in a stable order
    assert_eq!(
        resolution,
        remaining(&["4.2.0.alpha", "4.2.0.beta", "4.2.0.rhlw-00002"])
    );
}

/// Verifies fix attribution: each fix goes to the record that lists it and names the CVE; a
/// carried-forward build goes to the nearest earlier same-line record naming the CVE, never to its
/// own record when that record does not name the CVE; revision-less fixes stay with their record.
#[test]
fn fixes_are_attributed_to_records_naming_the_cve() {
    // Given the Jackson records (00005 names CVE-A, 00006 only CVE-B), a later 00009 that names
    // CVE-A again, and a revision-less fix naming CVE-A
    let evidence = evidence(vec![
        record(5, "2.17.3", "2.17.3.rhlw-00005", &["CVE-A"]),
        record(6, "2.17.3", "2.17.3.rhlw-00006", &["CVE-B"]),
        record(7, "2.17.3", "2.17.3.rhlw-00007", &["CVE-B"]),
        record(9, "2.17.3", "2.17.3.rhlw-00009", &["CVE-A"]),
        record(10, "2.17.3", "2.17.3-sp1", &["CVE-A"]),
    ]);
    let Resolution::Remaining { fixes } = evidence.resolve(PKG, "2.17.3", "CVE-A") else {
        panic!("2.17.3 stays affected");
    };

    // When attributing the remaining fixes of CVE-A
    let attributed = evidence.attribute(PKG, "CVE-A", fixes);

    // Then 00006 and 00007 carry 00005's fix, 00009 and the revision-less fix are their own
    let id = Uuid::from_u128;
    assert_eq!(
        attributed,
        vec![
            (id(10), "2.17.3-sp1".to_string()),
            (id(5), "2.17.3.rhlw-00005".to_string()),
            (id(5), "2.17.3.rhlw-00006".to_string()),
            (id(5), "2.17.3.rhlw-00007".to_string()),
            (id(9), "2.17.3.rhlw-00009".to_string()),
        ]
    );
    // And no record receives a fix for a CVE it does not name
    assert_eq!(
        evidence.attribute(PKG, "CVE-C", vec!["2.17.3.rhlw-00006".into()]),
        vec![]
    );
}

/// Verifies which versions are spelled as Lightwell builds: every spelling the Lightwell records
/// publish, and no ordinary release, vendor rebuild or marker without a revision.
#[rstest]
#[case("1.5.16.rhlw-00002", true)]
#[case("2.13.4.1-rhlw-00013", true)]
#[case("28.2.0.jre-rhlw-00001", true)]
#[case("30.1.1.android-rhlw-00001", true)]
#[case("4.1.13.Final-rhlw-00001", true)]
#[case("1.42.47+rhlw.1", true)]
#[case("1.5.16.RHLW-00099", true)]
#[case("v1.5.18.rhlw-00099", true)]
#[case("V1.5.18.rhlw-00099", true)]
#[case("1.5.19.rhlw-18446744073709551616", true)]
#[case("1.5.19.rhlw-1844674407370955161618446744073709551616", true)]
#[case("vx1.5.18.rhlw-00099", false)]
#[case("1.5.18.rhlw-00099x", false)]
#[case("1.5.18.rhlw-٠٠٩٩", false)]
#[case("1.5.16", false)]
#[case("1.5.17.redhat-00001", false)]
#[case("3.5.3.redhat-00001", false)]
#[case("1.5.16.rhlw", false)]
#[case("rhlw-00001", false)]
#[case("1.5.16.rhlw-00002.redhat-00001", false)]
fn lightwell_spelling(#[case] version: &str, #[case] spelled: bool) {
    assert_eq!(is_lightwell_spelling(version), spelled);
}

/// Verifies that a Lightwell-spelled or record-named build needs an active publication: the
/// spelling alone, or a record naming, is never evidence, and an exact active build is.
#[rstest]
#[case::spelled_unpublished(None, None, "1.5.16.rhlw-00099", true)]
#[case::spelled_published(None, Some("1.5.16.rhlw-00099"), "1.5.16.rhlw-00099", false)]
#[case::other_build_published(None, Some("1.5.16.rhlw-00003"), "1.5.16.rhlw-00099", true)]
#[case::named_unpublished(Some("1.5.16.lightwell-"), None, "1.5.16.lightwell-7", true)]
#[case::vendor_rebuild(Some("1.5.16.rhlw-"), None, "1.5.17.redhat-00001", false)]
#[case::release(None, None, "1.5.17", false)]
#[case::leading_v_unpublished(None, None, "v1.5.18.rhlw-00099", true)]
#[case::huge_revision_unpublished(None, None, "1.5.19.rhlw-18446744073709551616", true)]
#[case::huge_revision_published(
    None,
    Some("1.5.19.rhlw-18446744073709551616"),
    "1.5.19.rhlw-18446744073709551616",
    false
)]
fn unpublished_build(
    #[case] naming: Option<&str>,
    #[case] active: Option<&str>,
    #[case] version: &str,
    #[case] unpublished: bool,
) {
    let namings = naming.map(|naming| BTreeSet::from([naming.to_string()]));
    let active = active.map(|build| BTreeSet::from([build.to_string()]));
    assert_eq!(
        is_unpublished_build(namings.as_ref(), active.as_ref(), version),
        unpublished
    );
}
