use super::{VersionKeyError, canonical_number, number, tagged_number};
use regex::Regex;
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

pub(super) fn encode(version: &str) -> Result<Vec<String>, VersionKeyError> {
    let version = version.to_ascii_lowercase();
    let parts = VERSION
        .captures(&version)
        .ok_or(VersionKeyError::UnsupportedOrdering)?;
    let get = |name| parts.name(name).map(|part| part.as_str());
    let release = parts["core"].split('.').collect::<Vec<_>>();
    let len = release
        .iter()
        .rposition(|p| canonical_number(p) != "0")
        .map_or(0, |i| i + 1);
    let mut key = release[..len]
        .iter()
        .map(|p| tagged_number('2', p))
        .collect::<Vec<_>>();
    if let Some(revision) = get("revision").filter(|p| canonical_number(p) != "0") {
        key.push(format!("18{}", number(revision)));
        return Ok(key);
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
    let rank = match qualifier {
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
    };
    key.push(rank);
    if let Some(number) = number.filter(|n| canonical_number(n) != "0") {
        key.push(tagged_number(
            if number_sep == "." { '2' } else { '1' },
            number,
        ));
    }
    Ok(key)
}
