use super::{MavenKeyDomain, VersionKeyError, canonical_number, number, tagged_number};
use regex::{Captures, Regex};
use std::sync::LazyLock;

// ComparableVersion 3.10.2 gives 1-sp < 1-0-alpha < 1 < 1-sp. Restrict encoding to
// dotted numeric releases with one qualifier and optional numeric qualifier suffix, or
// one hyphen-separated numeric revision. Outside this domain, use the existing matcher.
static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)\A (?<core>[0-9]+(?:\.[0-9]+)*)(?:
        -(?<revision>[0-9]+) |
        (?<separator>[.-]?)(?<qualifier>[a-z]+)(?:(?<number_sep>[.-]?)(?<number>[0-9]+))?
    )? \z",
    )
    .expect("Maven version key grammar")
});

// Trustify orders vendor builds after their upstream version, either a release or a
// qualifier. Release aliases do not change the upstream version.
static VENDOR_BUILD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)\A (?<core>[0-9]+(?:\.[0-9]+)*)
        (?:[.-](?<upstream>[a-z]+)(?<upstream_number>[0-9]*))?
        [.-](?<vendor>[a-z]+)-(?<build>[0-9]+) \z",
    )
    .expect("Maven vendor build grammar")
});

pub(super) fn encode(version: &str) -> Result<(Vec<String>, MavenKeyDomain), VersionKeyError> {
    let version = version.to_ascii_lowercase();
    if let Some(key) = VENDOR_BUILD.captures(&version).and_then(vendor_key) {
        return Ok(key);
    }
    let parts = VERSION
        .captures(&version)
        .ok_or(VersionKeyError::UnsupportedOrdering)?;
    let get = |name| parts.name(name).map(|part| part.as_str());
    let mut key = core_tokens(&parts["core"], true);
    if let Some(revision) = get("revision").filter(|p| canonical_number(p) != "0") {
        key.push(format!("18{}", number(revision)));
        return Ok((key, MavenKeyDomain::Qualified));
    }
    let number = get("number");
    let number_sep = get("number_sep").unwrap_or("");
    // With no initial hyphen, a second explicit separator can change the nesting level.
    if get("separator") != Some("-") && !number_sep.is_empty() {
        return Err(VersionKeyError::UnsupportedOrdering);
    }
    let qualifier = get("qualifier");
    if matches!(qualifier, Some("ga" | "final" | "release")) && number.is_some() {
        return Err(VersionKeyError::UnsupportedOrdering);
    }
    let short = number.is_some() && number_sep.is_empty();
    let rank = qualifier_rank(qualifier, short);
    let domain = if rank.as_str() < "15" {
        MavenKeyDomain::Qualified
    } else {
        MavenKeyDomain::Shared
    };
    key.push(rank);
    if let Some(number) = number.filter(|n| canonical_number(n) != "0") {
        key.push(tagged_number(
            if number_sep == "." { '2' } else { '1' },
            number,
        ));
    }
    Ok((key, domain))
}

fn vendor_key(parts: Captures<'_>) -> Option<(Vec<String>, MavenKeyDomain)> {
    let vendor = &parts["vendor"];
    if !qualifier_rank(Some(vendor), false).starts_with("17") {
        return None;
    }

    let upstream = parts.name("upstream").map(|part| part.as_str());
    let suffix = parts
        .name("upstream_number")
        .map_or("", |part| part.as_str());
    let rank = qualifier_rank(upstream, !suffix.is_empty());
    if rank == "15" && !suffix.is_empty() {
        return None;
    }

    // The rank retains the upstream ordering when this key is compared to an ordinary
    // version. Vendor keys from older projections keep their original domain until backfilled.
    let compound = rank != "15";
    let mut key = core_tokens(&parts["core"], compound);
    if compound {
        key.push(rank);
        if !suffix.is_empty() && canonical_number(suffix) != "0" {
            key.push(tagged_number('1', suffix));
        }
        // A build of e.g. SP sorts after SP and before SP1.
        key.push(format!("0{vendor}"));
    } else {
        key.push(format!("17{vendor}"));
    }
    key.push(tagged_number('1', &parts["build"]));
    Some((key, MavenKeyDomain::Shared))
}

fn core_tokens(core: &str, trim_trailing_zeroes: bool) -> Vec<String> {
    let release = core.split('.').collect::<Vec<_>>();
    let len = if trim_trailing_zeroes {
        release
            .iter()
            .rposition(|p| canonical_number(p) != "0")
            .map_or(0, |i| i + 1)
    } else {
        release.len()
    };
    release[..len]
        .iter()
        .map(|part| tagged_number('2', part))
        .collect()
}

fn qualifier_rank(qualifier: Option<&str>, short: bool) -> String {
    match qualifier {
        Some("alpha") => "10".into(),
        Some("beta") => "11".into(),
        Some("milestone") => "12".into(),
        Some("a") if short => "10".into(),
        Some("b") if short => "11".into(),
        Some("m") if short => "12".into(),
        Some("rc" | "cr") => "13".into(),
        Some("snapshot") => "14".into(),
        None | Some("ga" | "final" | "release") => "15".into(),
        Some("sp") => "16".into(),
        Some(other) => format!("17{other}"),
    }
}
