use super::{VersionKeyError, canonical_number, digits, tagged_number, tagged_text};
use regex::Regex;
use std::sync::LazyLock;

static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[0-9]+(?:\.[A-Za-z0-9]+)*(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?\z")
        .expect("RubyGems version grammar")
});
static SEGMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9]+|[A-Za-z]+").expect("segments"));
static TRAILING_ZEROES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([a-zA-Z.])[.0]+\z").expect("trailing zero segments"));
static PRERELEASE_ZEROES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(\A|\.)(?:[0.]+)([a-zA-Z])").expect("first zero run before a letter")
});

pub(super) fn encode(version: &str) -> Result<Vec<String>, VersionKeyError> {
    let version = version.trim_ascii();
    if !VERSION.is_match(version) {
        return Err(VersionKeyError::InvalidVersion);
    }
    let version = version.replace('-', ".pre.");
    // Match Gem::Version's canonicalization before comparing the segments. RubyGems 4.1
    // removes the first matching zero run before a letter, even inside a prerelease.
    let version = TRAILING_ZEROES.replace(&version, "${1}");
    let version = PRERELEASE_ZEROES.replace(&version, "${1}${2}");
    let mut segments = SEGMENT
        .find_iter(&version)
        .map(|m| m.as_str())
        .collect::<Vec<_>>();
    while segments.last().is_some_and(|p| canonical_number(p) == "0") {
        segments.pop();
    }
    let mut key = Vec::with_capacity(segments.len() + 1);
    // When one side ends, RubyGems skips remaining zero segments before deciding whether
    // the other version has another prerelease token (older) or a positive number (newer).
    let mut before_end = false;
    for segment in segments.into_iter().rev() {
        let token = if !digits(segment) {
            before_end = true;
            tagged_text('0', segment)
        } else if canonical_number(segment) == "0" {
            (if before_end { "1" } else { "3" }).into()
        } else {
            before_end = false;
            tagged_number('4', segment)
        };
        key.push(token);
    }
    key.reverse();
    key.push("2".into());
    Ok(key)
}
