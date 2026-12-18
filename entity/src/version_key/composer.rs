use super::{VersionKeyError, tagged_number};
use regex::Regex;
use std::sync::LazyLock;

// Composer first normalizes concrete tags and numeric branches, then compares them using
// PHP version_compare. Named dev branches only support exact comparisons.
static TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix-u)\A v? (?<core>[0-9]{1,5}(?:\.[0-9]+){0,3})
        [._-]?(?:(?<stability>stable|beta|b|rc|alpha|a|patch|pl|p)(?<suffix>(?:[.-]?[0-9]+)*))?
        (?:[.-]?(?<dev>dev))? \z",
    )
    .expect("Composer tag grammar")
});
static DATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix-u)\A v? (?<core>[0-9]{4}(?:[.:-]?[0-9]{2}){1,6}(?:[.:-]?[0-9]{1,3}){0,2})
        [._-]?(?:(?<stability>stable|beta|b|rc|alpha|a|patch|pl|p)(?<suffix>(?:[.-]?[0-9]+)*))?
        (?:[.-]?(?<dev>dev))? \z",
    )
    .expect("Composer date grammar")
});
static NUMERIC_BRANCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)\Av?(?<core>[0-9]+(?:\.(?:[0-9]+|x|\*)){0,3})[.-]?dev\z")
        .expect("Composer numeric branch grammar")
});

pub(super) fn branch(version: &str) -> Option<String> {
    let version = version.trim_ascii();
    match version {
        "master" | "trunk" | "default" => Some(format!("dev-{version}")),
        _ => version
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("dev-"))
            .and_then(|_| version.get(4..))
            .filter(|tail| !tail.is_empty() && !tail.contains(char::is_whitespace))
            .map(|tail| format!("dev-{tail}")),
    }
}

pub(super) fn encode(version: &str) -> Result<Vec<String>, VersionKeyError> {
    let version = match version.trim_ascii().split_once('+') {
        Some((head, metadata))
            if !metadata.is_empty() && !metadata.contains(char::is_whitespace) =>
        {
            head
        }
        Some(_) => return Err(VersionKeyError::InvalidVersion),
        None => version.trim_ascii(),
    };
    if let Some(parts) = TAG.captures(version) {
        let release = parts["core"]
            .split('.')
            .chain(std::iter::repeat("0"))
            .take(4);
        return Ok(tag_key(release, &parts));
    }
    if let Some(parts) = DATE.captures(version) {
        return Ok(tag_key(parts["core"].split(['.', ':', '-']), &parts));
    }
    if let Some(parts) = NUMERIC_BRANCH.captures(version) {
        let release = parts["core"]
            .split('.')
            .map(|part| match part {
                "x" | "X" | "*" => "9999999",
                _ => part,
            })
            .chain(std::iter::repeat("9999999"))
            .take(4);
        return Ok(release
            .map(|p| tagged_number('2', p))
            .chain(["00".into()])
            .collect());
    }
    Err(VersionKeyError::InvalidVersion)
}

fn tag_key<'a>(release: impl Iterator<Item = &'a str>, parts: &regex::Captures<'_>) -> Vec<String> {
    let mut key = release.map(|p| tagged_number('2', p)).collect::<Vec<_>>();
    let stability = parts.name("stability").map(|m| m.as_str());
    let stable = stability == Some("stable");
    let stability = stability.map(str::to_ascii_lowercase);
    let dev = parts.name("dev").is_some();
    let rank = match stability.as_deref() {
        // Composer strips literal `stable`. Other casings become a `stable` suffix,
        // which PHP version_compare ranks below its recognized stability markers.
        Some("stable") if !stable => "0",
        Some("alpha" | "a") => "01",
        Some("beta" | "b") => "02",
        Some("rc") => "03",
        Some("patch" | "pl" | "p") => "3",
        None if dev => "00",
        _ => "1",
    };
    key.push(rank.into());
    if stability.is_some() && !stable {
        if let Some(suffix) = parts.name("suffix") {
            key.extend(
                suffix
                    .as_str()
                    .split(['.', '-'])
                    .filter(|p| !p.is_empty())
                    .map(|p| tagged_number('2', p)),
            );
        }
        // A trailing dev marker precedes the same build with no trailing marker.
        key.push(if dev { "0" } else { "1" }.into());
    }
    key
}
