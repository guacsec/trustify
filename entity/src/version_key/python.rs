use super::{VersionKeyError, canonical_number, digits, number, tagged_number, tagged_text};
use regex::Regex;
use std::sync::LazyLock;

// PEP 440's normalization grammar for a concrete version. Matching specifiers have their own rules.
static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix-u)\A v? (?:(?<epoch>[0-9]+)!)? (?<release>[0-9]+(?:\.[0-9]+)*)
        (?:[-_.]?(?<pre>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?<pre_n>[0-9]+)?)?
        (?:-(?<post_implicit>[0-9]+)|[-_.]?(?<post_label>post|rev|r)[-_.]?(?<post_n>[0-9]+)?)?
        (?:[-_.]?(?<dev_label>dev)[-_.]?(?<dev_n>[0-9]+)?)?
        (?:\+(?<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))? \z",
    )
    .expect("PEP 440 grammar")
});

pub(super) fn encode(version: &str) -> Result<Vec<String>, VersionKeyError> {
    let version = version.trim().to_ascii_lowercase();
    let parts = VERSION
        .captures(&version)
        .ok_or(VersionKeyError::InvalidVersion)?;
    let get = |name| parts.name(name).map(|m| m.as_str());
    let mut key = vec![number(get("epoch").unwrap_or("0"))];
    let release = parts["release"].split('.').collect::<Vec<_>>();
    let len = release
        .iter()
        .rposition(|p| canonical_number(p) != "0")
        .map_or(0, |i| i + 1);
    key.extend(release[..len].iter().map(|p| number(p)));
    key.push(String::new());
    let post =
        get("post_implicit").or_else(|| get("post_label").map(|_| get("post_n").unwrap_or("0")));
    let dev = get("dev_label").map(|_| get("dev_n").unwrap_or("0"));
    key.push(match get("pre") {
        Some("a" | "alpha") => tagged_number('1', get("pre_n").unwrap_or("0")),
        Some("b" | "beta") => tagged_number('2', get("pre_n").unwrap_or("0")),
        Some(_) => tagged_number('3', get("pre_n").unwrap_or("0")),
        None if post.is_none() && dev.is_some() => "0".into(),
        None => "4".into(),
    });
    key.push(post.map_or_else(|| "0".into(), |p| tagged_number('1', p)));
    key.push(dev.map_or_else(|| "1".into(), |p| tagged_number('0', p)));
    if let Some(local) = get("local") {
        key.extend(local.split(['.', '-', '_']).map(|p| {
            if digits(p) {
                tagged_number('1', p)
            } else {
                tagged_text('0', p)
            }
        }));
    }
    Ok(key)
}
