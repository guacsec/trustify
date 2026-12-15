use super::{OrderedVersionKey, VersionKey, VersionKeyError, encode};
use crate::version_scheme::VersionScheme::{self, *};
use rstest::rstest;
use std::cmp::Ordering::{Equal, Less};

#[rstest]
#[case("pypi", Python, "1!2.0")]
#[case("gem", Gem, "1.2")]
#[case("maven", Maven, "2.2")]
fn an_explicit_semver_declaration_keeps_native_ordering_available(
    #[case] package: &str,
    #[case] native: VersionScheme,
    #[case] native_version: &str,
) {
    assert_eq!(super::advisory_scheme(package, Semver), Ok(Some(Semver)));
    assert_eq!(super::advisory_scheme(package, Custom), Ok(Some(native)));
    assert!(matches!(
        encode(native, native_version),
        Ok(VersionKey::Ordered(_))
    ));
    assert_eq!(
        encode(Semver, native_version),
        Err(VersionKeyError::InvalidVersion)
    );
}

fn key(scheme: VersionScheme, value: &str) -> OrderedVersionKey {
    match encode(scheme, value) {
        Ok(VersionKey::Ordered(key)) => key,
        other => panic!("expected ordered key for {scheme}: {value:?}, got {other:?}"),
    }
}

#[rstest]
fn scheme_accepts_concrete_version(
    #[values(
        Generic, Git, Semver, Rpm, Python, Maven, Golang, Npm, Packagist, NuGet, Gem, Hex, Swift,
        Pub, Cargo, Vls, Custom
    )]
    scheme: VersionScheme,
) {
    match scheme {
        Vls | Custom => assert_eq!(
            encode(scheme, "1.2.3"),
            Err(VersionKeyError::UnspecifiedScheme)
        ),
        Git => assert!(matches!(
            encode(scheme, &"a".repeat(40)),
            Ok(VersionKey::EqualityOnly(_))
        )),
        Generic => assert!(matches!(
            encode(scheme, "1.2.3"),
            Ok(VersionKey::EqualityOnly(_))
        )),
        Golang => {
            key(scheme, "v1.2.3");
        }
        Semver | Rpm | Python | Maven | Npm | Packagist | NuGet | Gem | Hex | Swift | Pub
        | Cargo => {
            key(scheme, "1.2.3");
        }
    }
}

#[test]
fn different_schemes_cannot_be_compared() {
    assert_eq!(
        key(Cargo, "1.2.3").compare(&key(Semver, "1.2.3")),
        Err(VersionKeyError::DifferentSchemes)
    );
}

#[test]
fn generic_keys_preserve_raw_identity() {
    assert_ne!(encode(Generic, "1.0"), encode(Generic, "1.0.0"));
}

#[test]
fn git_object_ids_ignore_hex_case() {
    assert_eq!(encode(Git, &"AB".repeat(32)), encode(Git, &"ab".repeat(32)));
}

#[test]
fn composer_named_branches_use_exact_match_keys() {
    assert!(matches!(
        encode(Packagist, "dev-my-branch"),
        Ok(VersionKey::EqualityOnly(_))
    ));
    assert_eq!(encode(Packagist, "master"), encode(Packagist, "dev-master"));
}

#[rstest]
#[case::numeric_before_text("1.0.0-1", "1.0.0-alpha")]
#[case::shorter_prerelease("1.0.0-alpha", "1.0.0-alpha.2")]
#[case::numeric_prerelease("1.0.0-alpha.2", "1.0.0-alpha.10")]
#[case::mixed_prerelease("1.0.0-alpha.10", "1.0.0-alpha.beta")]
#[case::hyphen_within_identifier("1.0.0-alpha.beta", "1.0.0-alpha-2")]
#[case::text_prerelease("1.0.0-alpha-2", "1.0.0-rc.1")]
#[case::final_release("1.0.0-rc.1", "1.0.0")]
#[case::core_before_prerelease("1.0.0", "1.9.9")]
#[case::numeric_core("1.9.9", "1.10.0")]
fn semantic_precedence(
    #[values(Semver, Cargo, Swift, Npm, Hex)] scheme: VersionScheme,
    #[case] lower: &str,
    #[case] higher: &str,
) {
    assert_eq!(key(scheme, lower).compare(&key(scheme, higher)), Ok(Less));
}

#[rstest]
fn semantic_invalid_syntax(
    #[values(Semver, Cargo, Swift, Npm, Hex)] scheme: VersionScheme,
    #[values("1.2", "1.02.3", "1.2.3-01", "1.2.3+", "1.2.3-.")] version: &str,
) {
    assert_eq!(
        encode(scheme, version),
        Err(VersionKeyError::InvalidVersion)
    );
}

#[rstest]
fn semantic_build_metadata_is_ignored(
    #[values(Semver, Cargo, Swift, Npm, Hex)] scheme: VersionScheme,
) {
    assert_eq!(key(scheme, "1.0.0+build.1"), key(scheme, "1.0.0+build.2"));
}

#[rstest]
#[case::unbounded_semver_component(
    Semver,
    "999999999999999999999.0.0",
    "1000000000000000000000.0.0"
)]
#[case::nuget_numeric_prerelease(NuGet, "1.2-alpha.9", "1.2-alpha.10")]
#[case::nuget_final_release(NuGet, "1.2-alpha.10", "1.2")]
#[case::nuget_revision(NuGet, "1.2", "1.2.0.1-alpha")]
#[case::pub_prerelease_build(Pub, "1.2.3-alpha", "1.2.3-alpha+1")]
#[case::pub_numeric_prerelease_build(Pub, "1.2.3-alpha+1", "1.2.3-alpha+2")]
#[case::pub_prerelease_before_build(Pub, "1.2.3-alpha+2", "1.2.3-alpha.1")]
#[case::pub_final_release(Pub, "1.2.3-alpha.1", "1.2.3")]
#[case::pub_final_build(Pub, "1.2.3", "1.2.3+2")]
#[case::pub_numeric_final_build(Pub, "1.2.3+2", "1.2.3+10")]
// PEP 440's suffix ordering table, with local versions and epochs added.
#[case::python_dev(Python, "1.0.dev1", "1.0a1.dev1")]
#[case::python_prerelease_dev(Python, "1.0a1.dev1", "1.0a1")]
#[case::python_prerelease_post(Python, "1.0a1", "1.0a1.post1.dev1")]
#[case::python_post_dev(Python, "1.0a1.post1.dev1", "1.0a1.post1")]
#[case::python_beta(Python, "1.0a1.post1", "1.0b1")]
#[case::python_release_candidate(Python, "1.0b1", "1.0rc1")]
#[case::python_final(Python, "1.0rc1", "1.0")]
#[case::python_local(Python, "1.0", "1.0+abc")]
#[case::python_local_segments(Python, "1.0+abc", "1.0+abc.2")]
#[case::python_numeric_local(Python, "1.0+abc.2", "1.0+abc.10")]
#[case::python_local_number_after_text(Python, "1.0+abc.10", "1.0+1")]
#[case::python_final_post(Python, "1.0+1", "1.0.post1.dev1")]
#[case::python_final_post_dev(Python, "1.0.post1.dev1", "1.0.post1")]
#[case::python_next_release(Python, "1.0.post1", "1.0.0.1")]
#[case::python_epoch(Python, "1.0.0.1", "1!0.0")]
// rpm-version(7) examples.
#[case::rpm_version_before_release(Rpm, "1.0-1", "2.0~beta1")]
#[case::rpm_tilde_suffix(Rpm, "2.0~beta1", "2.0~rc1")]
#[case::rpm_tilde_before_final(Rpm, "2.0~rc1", "2.0")]
#[case::rpm_release_presence(Rpm, "2.0", "2.0-1")]
#[case::rpm_caret_after_final(Rpm, "2.0-1", "2.0^150825")]
#[case::rpm_caret_before_next_version(Rpm, "2.0^150825", "2.0.1")]
#[case::rpm_patch_release(Rpm, "2.0.1", "2.0.1-9")]
#[case::rpm_numeric_release(Rpm, "2.0.1-9", "2.0.1-10")]
#[case::rpm_epoch(Rpm, "2.0.1-10", "1:1-1")]
#[case::rpm_text_after_end(Rpm, "1", "1.xyz")]
#[case::rpm_number_after_text(Rpm, "1.xyz", "1.0")]
#[case::gem_text_after_zero(Gem, "1.0.a.0.b", "1.0.a")]
#[case::gem_number_after_zero(Gem, "1.0.a", "1.0.a.0.1")]
#[case::gem_prerelease_zero(Gem, "1.0.a.0.1", "1.0.a.1")]
#[case::gem_hyphen_normalization(Gem, "1.0.a.1", "1.0-a")]
#[case::gem_prerelease_text(Gem, "1.0-a", "1.0-alpha")]
#[case::gem_final(Gem, "1.0-alpha", "1.0")]
#[case::gem_release_zero(Gem, "1.0", "1.0.0.1")]
#[case::gem_patch(Gem, "1.0.0.1", "1.0.1")]
#[case::gem_minor(Gem, "1.0.1", "1.1")]
#[case::composer_uppercase_stable(Packagist, "1.0-STABLE", "1.0-dev")]
#[case::composer_dev(Packagist, "1.0-dev", "1.0-alpha")]
#[case::composer_alpha_build(Packagist, "1.0-alpha", "1.0-alpha2-dev")]
#[case::composer_alpha_dev(Packagist, "1.0-alpha2-dev", "1.0-alpha2")]
#[case::composer_numeric_alpha(Packagist, "1.0-alpha2", "1.0-alpha10")]
#[case::composer_beta(Packagist, "1.0-alpha10", "1.0-beta")]
#[case::composer_release_candidate(Packagist, "1.0-beta", "1.0-RC")]
#[case::composer_final(Packagist, "1.0-RC", "1.0")]
#[case::composer_patch_suffix(Packagist, "1.0", "1.0-pl1")]
#[case::composer_next_release(Packagist, "1.0-pl1", "1.1")]
#[case::composer_numeric_branch(Packagist, "1.1", "1.x-dev")]
#[case::composer_next_major(Packagist, "1.x-dev", "2.0")]
#[case::composer_dates(Packagist, "2010-01-02", "2010-01-03")]
// Apache Maven 3.10.2 ComparableVersion.
#[case::maven_alpha_number(Maven, "1-alpha", "1-alpha1")]
#[case::maven_alpha_separator(Maven, "1-alpha1", "1-alpha.1")]
#[case::maven_beta(Maven, "1-alpha.1", "1-beta")]
#[case::maven_milestone(Maven, "1-beta", "1-milestone")]
#[case::maven_release_candidate(Maven, "1-milestone", "1-cr")]
#[case::maven_snapshot(Maven, "1-cr", "1-snapshot")]
#[case::maven_final(Maven, "1-snapshot", "1")]
#[case::maven_service_pack(Maven, "1", "1-sp")]
#[case::maven_custom_qualifier(Maven, "1-sp", "1-foo")]
#[case::maven_numeric_qualifier(Maven, "1-foo", "1-1")]
#[case::maven_dot_numeric(Maven, "1-1", "1.0.1")]
#[case::maven_minor(Maven, "1.0.1", "1.1")]
#[case::maven_base_before_redhat(Maven, "2.11.0", "2.11.0.redhat-00001")]
#[case::maven_build_number(Maven, "2.11.0.redhat-00002", "2.11.0.redhat-00010")]
#[case::maven_redhat_before_upstream_patch(Maven, "2.11.0.redhat-00010", "2.11.1")]
#[case::maven_vendor_preserves_core_zero(Maven, "1.2.redhat-1", "1.2.0.redhat-1")]
#[case::maven_final_before_vendor_build(Maven, "6.4.8.Final", "6.4.8.Final-redhat-00001")]
#[case::maven_vendor_build_number(Maven, "6.4.8.Final-acme-2", "6.4.8.Final-acme-10")]
#[case::maven_vendor_build_before_next_release(Maven, "6.4.8.Final-acme-10", "6.4.9")]
#[case::maven_prerelease_before_release_vendor(Maven, "1-alpha", "1.redhat-1")]
#[case::maven_snapshot_before_release_vendor(Maven, "1.snapshot", "1.redhat-1")]
#[case::maven_prerelease_before_vendor_build(Maven, "1.2.3-rc1", "1.2.3.RC1-acme-2")]
#[case::maven_prerelease_vendor_build_before_next_candidate(Maven, "1.2.3.RC1-acme-2", "1.2.3-rc2")]
#[case::maven_prerelease_vendor_build_before_release(Maven, "1.2.3.RC1-acme-2", "1.2.3")]
#[case::maven_service_pack_before_its_vendor_build(Maven, "6.0.23.SP2", "6.0.23.SP2-acme-1")]
#[case::maven_service_pack_vendor_build_number(Maven, "6.0.23.SP2-acme-2", "6.0.23.SP2-acme-10")]
#[case::maven_vendor_build_before_next_service_pack(Maven, "6.0.23.SP2-acme-10", "6.0.23.SP3")]
#[case::maven_platform_before_its_vendor_build(Maven, "32.0.1-jre", "32.0.1.jre-acme-1")]
#[case::maven_qualified_vendor_before_next_qualifier_number(
    Maven,
    "1.2.0.jre-acme-1",
    "1.2.0-jre1"
)]
#[case::maven_vendor_across_core_versions(Maven, "2.12.6.1-acme-3", "2.19.2.acme-3")]
#[case::rpm_base_before_redhat(Rpm, "2.11.0", "2.11.0.redhat-00001")]
#[case::rpm_build_number(Rpm, "2.11.0.redhat-00002", "2.11.0.redhat-00010")]
#[case::rpm_redhat_before_upstream_patch(Rpm, "2.11.0.redhat-00010", "2.11.1")]
fn ecosystem_precedence(#[case] scheme: VersionScheme, #[case] lower: &str, #[case] higher: &str) {
    assert_eq!(key(scheme, lower).compare(&key(scheme, higher)), Ok(Less));
}

#[rstest]
#[case::npm_v_prefix(Npm, "v1.2.3", "1.2.3")]
#[case::npm_javascript_integer_rounding(Npm, "1.2.3-9007199254740992", "1.2.3-9007199254740993")]
#[case::pub_leading_zeroes(Pub, "01.02.03-01.dev+pre.02", "1.2.3-1.dev+pre.2")]
#[case::go_short_version(Golang, "v1.2", "v1.2.0")]
#[case::go_build_metadata(Golang, "v1.2.0+incompatible", "v1.2.0")]
#[case::nuget_legacy_version(NuGet, "01.2.0.0-ALPHA+git", "1.2-alpha")]
#[case::python_rc_alias(Python, " V01.0.0-RC_01 ", "1rc1")]
#[case::python_implicit_post(Python, "0!1.0-1", "1.post01")]
#[case::python_local_canonicalization(Python, "1.0+ABC-02", "1+abc.2")]
#[case::rpm_leading_zeroes(Rpm, "0:abc0123-03", "abc.000123-3")]
#[case::rpm_separators(Rpm, "1+.+0", "1.0")]
#[case::gem_trailing_zeroes(Gem, "1.0.0", "1")]
#[case::gem_prerelease_zeroes(Gem, "1.0.0.a.0", "1.a")]
#[case::gem_zeroes_inside_prerelease(Gem, "1.a.0.b", "1.a.b")]
#[case::composer_beta_alias(Packagist, "v1.2-B2+abc", "1.2.0.0-beta.2")]
#[case::composer_stable_suffix(Packagist, "1.0-stable", "1.0")]
#[case::composer_branch_separator(Packagist, "1.xdev", "1.x-dev")]
#[case::maven_trailing_zeroes(Maven, "1.0.0", "1")]
#[case::maven_final_alias(Maven, "1-final", "1")]
#[case::maven_ga_alias(Maven, "1.0.ga", "1")]
#[case::maven_release_alias(Maven, "1-release", "1")]
#[case::maven_empty_revision(Maven, "1-0", "1")]
#[case::maven_alpha_alias(Maven, "1.0.a1", "1-ALPHA-1")]
#[case::maven_rc_alias(Maven, "1-rc", "1-CR")]
#[case::maven_vendor_build_padding(Maven, "1.2.0.redhat-00002", "1.2.0.redhat-2")]
#[case::maven_final_vendor_alias(Maven, "6.4.8.Final-redhat-00002", "6.4.8.redhat-2")]
#[case::maven_ga_vendor_alias(Maven, "6.4.8.GA-acme-00002", "6.4.8.acme-2")]
#[case::maven_release_vendor_alias(Maven, "6.4.8.release-acme-2", "6.4.8.acme-2")]
#[case::maven_vendor_separator(Maven, "2.12.6.1-acme-00003", "2.12.6.1.acme-3")]
#[case::maven_compound_vendor_separator(Maven, "6.0.23.SP2-acme-00001", "6.0.23-sp2-acme-1")]
fn equivalent_keys(#[case] scheme: VersionScheme, #[case] a: &str, #[case] b: &str) {
    let left = key(scheme, a);
    let right = key(scheme, b);
    assert_eq!(left.compare(&right), Ok(Equal));
    assert_eq!(left.tokens(), right.tokens());
}

#[test]
fn explicit_semver_ranges_for_go_use_the_go_version_prefix() {
    assert_eq!(super::advisory_scheme("golang", Semver), Ok(Some(Semver)));
    assert_eq!(
        super::encode_package_version("golang", Semver, "v1.2.3"),
        encode(Semver, "1.2.3")
    );
}

#[test]
fn rpm_order_for_maven_accepts_both_redhat_delimiters() {
    assert_eq!(
        super::encode_package_version("maven", Rpm, "4.2.16.Final-redhat-1"),
        encode(Rpm, "4.2.16.Final.redhat-1"),
    );
}

#[rstest]
#[case::generic_nul(Generic, "abc\0def", VersionKeyError::InvalidVersion)]
#[case::git_abbreviated_id(Git, "abcd123", VersionKeyError::UnsupportedOrdering)]
#[case::go_short_prerelease(Golang, "v1.2-rc.1", VersionKeyError::InvalidVersion)]
#[case::hex_long_component(Hex, "1.2.3-123456789012345", VersionKeyError::InvalidVersion)]
#[case::python_wildcard(Python, "1.0.*", VersionKeyError::InvalidVersion)]
#[case::rpm_missing_version(Rpm, "1:", VersionKeyError::InvalidVersion)]
#[case::gem_empty_component(Gem, "1..2", VersionKeyError::InvalidVersion)]
// 1-sp < 1-0-alpha < 1 < 1-sp in Maven 3.10.2. Other nested lists can also
// change relative precedence, so those versions stay outside the key domain.
#[case::maven_nested_prerelease(Maven, "1-0-alpha", VersionKeyError::UnsupportedOrdering)]
#[case::maven_dotted_prerelease(Maven, "1.alpha.1", VersionKeyError::UnsupportedOrdering)]
#[case::maven_qualified_release(Maven, "1-ga1", VersionKeyError::UnsupportedOrdering)]
#[case::maven_dotted_known_qualifier(Maven, "1.2.3.alpha-2", VersionKeyError::UnsupportedOrdering)]
fn versions_without_keys(
    #[case] scheme: VersionScheme,
    #[case] version: &str,
    #[case] error: VersionKeyError,
) {
    assert_eq!(encode(scheme, version), Err(error));
}
