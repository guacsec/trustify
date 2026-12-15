//! Compile a stated range for storage or for comparing a key to a known range.
use super::{MavenKeyDomain, OrderedVersionKey, VersionKey, VersionKeyError, encode};
use crate::version_scheme::VersionScheme;
use semver::{Comparator, Op};
use std::{borrow::Cow, cmp::Ordering};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RangeKey {
    All,
    Empty,
    Exact(Vec<String>),
    Interval {
        lower: Option<OrderedVersionKey>,
        upper: Option<OrderedVersionKey>,
        low_inclusive: bool,
        high_inclusive: bool,
        domain: MavenKeyDomain,
    },
}

fn has_semver_bounds(scheme: VersionScheme) -> bool {
    matches!(
        scheme,
        VersionScheme::Semver | VersionScheme::Cargo | VersionScheme::Npm
    )
}

struct SemverPrefix<'a> {
    major: &'a str,
    minor: Option<&'a str>,
    wildcard: bool,
}

impl<'a> SemverPrefix<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        // Advisory bounds carry their comparison operator separately.
        if !value.as_bytes().first()?.is_ascii_digit() || value.trim_end() != value {
            return None;
        }
        let comparator = Comparator::parse(value)
            .or_else(|err| {
                if value.len() < 20 {
                    return Err(err);
                }
                // The key encoder supports components wider than u64. Validate
                // their syntax with placeholders and keep their original digits.
                let syntax = value
                    .split('.')
                    .map(|part| {
                        if part.len() >= 20 && super::digits(part) && !part.starts_with('0') {
                            "0"
                        } else {
                            part
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(".");
                Comparator::parse(&syntax)
            })
            .ok()?;
        // Ignore the parser's default caret operator. Only its parsed components
        // and explicit wildcard matter for an advisory prefix.
        let mut parts = value.split('.');
        comparator.patch.is_none().then_some(Self {
            major: parts.next()?,
            minor: comparator.minor.and_then(|_| parts.next()),
            wildcard: comparator.op == Op::Wildcard,
        })
    }

    fn first_release(&self) -> String {
        format!("{}.{}.0", self.major, self.minor.unwrap_or("0"))
    }

    fn next_release(&self) -> Option<String> {
        Some(match self.minor {
            Some(minor) => format!(
                "{}.{}.0",
                self.major,
                minor.parse::<u64>().ok()?.checked_add(1)?
            ),
            None => format!("{}.0.0", self.major.parse::<u64>().ok()?.checked_add(1)?),
        })
    }
}

// An explicit upper wildcard includes the whole release branch, ending just before
// the first prerelease of the next branch.
pub fn semver_prefix_limit(scheme: VersionScheme, wildcard: &str) -> Option<String> {
    let prefix = SemverPrefix::parse(wildcard)?;
    if !has_semver_bounds(scheme) || !prefix.wildcard {
        return None;
    }
    Some(format!("{}-0", prefix.next_release()?))
}

/// Earliest release of a numeric SemVer prefix used by inferred range rules.
pub fn semver_prefix_start(scheme: VersionScheme, value: &str) -> Option<String> {
    let prefix = SemverPrefix::parse(value)?;
    (has_semver_bounds(scheme) && !prefix.wildcard).then(|| prefix.first_release())
}

/// An abbreviated bound names a release series. The comparator determines which
/// edge of that series to use.
fn semver_bound(
    scheme: VersionScheme,
    value: &str,
    upper: bool,
    inclusive: bool,
) -> Result<(Cow<'_, str>, bool), VersionKeyError> {
    if has_semver_bounds(scheme)
        && let Some(prefix) = SemverPrefix::parse(value)
    {
        let next = || {
            prefix
                .next_release()
                .ok_or(VersionKeyError::UnsupportedOrdering)
        };
        let (version, inclusive) = match (upper, inclusive || upper && prefix.wildcard) {
            (false, true) => (prefix.first_release(), true),
            (false, false) => (next()?, true),
            (true, false) => (format!("{}-0", prefix.first_release()), false),
            (true, true) => (format!("{}-0", next()?), false),
        };
        return Ok((Cow::Owned(version), inclusive));
    }
    Ok((Cow::Borrowed(value), inclusive))
}

/// Compile a stored range. Unsupported syntax remains distinct from an empty interval.
pub fn compile(
    scheme: VersionScheme,
    low: Option<&str>,
    low_inclusive: bool,
    high: Option<&str>,
    high_inclusive: bool,
) -> Result<RangeKey, VersionKeyError> {
    // Stored CVE SemVer ranges use an inclusive zero start for "earliest".
    // Apply this sentinel only to an inclusive start with a different end.
    let low = low.filter(|value| {
        !(has_semver_bounds(scheme) && low_inclusive && *value == "0" && high != Some("0"))
    });
    let high = high.filter(|value| *value != "*");
    let prefix_limit = high
        .filter(|value| value.ends_with('*'))
        .map(|wildcard| {
            semver_prefix_limit(scheme, wildcard).ok_or(VersionKeyError::UnsupportedOrdering)
        })
        .transpose()?;
    let high_inclusive = high_inclusive && prefix_limit.is_none();
    let high = prefix_limit.as_deref().or(high);
    if low.is_none() && high.is_none() {
        return match scheme {
            VersionScheme::Vls | VersionScheme::Custom => Err(VersionKeyError::UnspecifiedScheme),
            _ => Ok(RangeKey::All),
        };
    }
    if scheme == VersionScheme::Generic {
        // Generic endpoints name exact versions independently of each other.
        let mut versions: Vec<_> = [
            low.filter(|_| low_inclusive),
            high.filter(|_| high_inclusive),
        ]
        .into_iter()
        .flatten()
        .map(str::to_owned)
        .collect();
        versions.sort_unstable();
        versions.dedup();
        return Ok(if versions.is_empty() {
            RangeKey::Empty
        } else {
            RangeKey::Exact(versions)
        });
    }
    if let Some(version) = low
        && high == Some(version)
        && let Ok(VersionKey::EqualityOnly(key)) = encode(scheme, version)
    {
        return Ok(if low_inclusive && high_inclusive {
            RangeKey::Exact(vec![key.value().to_owned()])
        } else {
            RangeKey::Empty
        });
    }
    let ordered = |value: &str, upper, inclusive| {
        let (value, inclusive) = semver_bound(scheme, value, upper, inclusive)?;
        match encode(scheme, &value)? {
            VersionKey::Ordered(key) => Ok((Some(key), inclusive)),
            VersionKey::EqualityOnly(_) => Err(VersionKeyError::UnsupportedOrdering),
        }
    };
    let (lower, low_inclusive) = low
        .map(|value| ordered(value, false, low_inclusive))
        .transpose()?
        .unwrap_or((None, low_inclusive));
    let (upper, high_inclusive) = high
        .map(|value| ordered(value, true, high_inclusive))
        .transpose()?
        .unwrap_or((None, high_inclusive));
    if let (Some(low), Some(high)) = (&lower, &upper) {
        match low.compare(high)? {
            Ordering::Greater => return Ok(RangeKey::Empty),
            Ordering::Equal if !(low_inclusive && high_inclusive) => return Ok(RangeKey::Empty),
            _ => {}
        }
    }
    let domain = lower
        .iter()
        .chain(&upper)
        .try_fold(MavenKeyDomain::Shared, |domain, key| {
            domain.intersect(key.maven_domain())
        })
        .ok_or(VersionKeyError::UnsupportedOrdering)?;
    Ok(RangeKey::Interval {
        lower,
        upper,
        low_inclusive,
        high_inclusive,
        domain,
    })
}

/// A query version can be compared under each explicitly identified scheme. Encode once
/// before joining it to projected ranges. Only successfully encoded keys are carried.
pub fn query_keys(package_type: Option<&str>, version: &str) -> serde_json::Value {
    use sea_orm::Iterable;
    serde_json::Value::Array(
        VersionScheme::iter()
            .filter_map(|scheme| {
                let key = match package_type {
                    Some(package_type) => {
                        super::encode_package_version(package_type, scheme, version)
                    }
                    None => encode(scheme, version),
                }
                .ok()?;
                Some(match key {
                    VersionKey::Ordered(key) => serde_json::json!({
                        "scheme": scheme.to_string(),
                        "order_key": key.tokens(),
                        "maven_domain": key.maven_domain() as i16,
                    }),
                    VersionKey::EqualityOnly(key) => serde_json::json!({
                        "scheme": scheme.to_string(), "exact_value": key.value(),
                    }),
                })
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use VersionScheme::{Generic, Semver};
    use rstest::rstest;

    #[rstest]
    #[case::series(
        Some("5.10"),
        true,
        Some("5.10"),
        true,
        Some("5.10.0"),
        Some("5.11.0-0")
    )]
    #[case::after_series(Some("5.10"), false, None, false, Some("5.11.0"), None)]
    #[case::before_series(None, false, Some("5.10"), false, None, Some("5.10.0-0"))]
    #[case::zero_start(Some("0"), true, Some("5.10"), false, None, Some("5.10.0-0"))]
    #[case::major_start(Some("1"), true, Some("2.0.0"), false, Some("1.0.0"), Some("2.0.0"))]
    #[case::major_series(Some("1"), true, Some("1"), true, Some("1.0.0"), Some("2.0.0-0"))]
    #[case::wildcard_start(Some("1.x"), true, Some("2.0.0"), false, Some("1.0.0"), Some("2.0.0"))]
    #[case::repeated_wildcard(
        Some("1.*.*"),
        true,
        Some("1.*.*"),
        true,
        Some("1.0.0"),
        Some("2.0.0-0")
    )]
    #[case::wide_prefix(
        Some("18446744073709551616.5"),
        true,
        Some("18446744073709551616.5.*"),
        true,
        Some("18446744073709551616.5.0"),
        Some("18446744073709551616.6.0-0")
    )]
    #[case::wildcard_end(None, false, Some("2.1.X"), false, None, Some("2.2.0-0"))]
    #[case::zero_series(Some("0"), true, Some("0"), true, Some("0.0.0"), Some("1.0.0-0"))]
    #[case::exclusive_zero(Some("0"), false, None, false, Some("1.0.0"), None)]
    fn semver_filter_bounds(
        #[case] low: Option<&str>,
        #[case] low_inclusive: bool,
        #[case] high: Option<&str>,
        #[case] high_inclusive: bool,
        #[case] expected_low: Option<&str>,
        #[case] expected_high: Option<&str>,
    ) {
        let RangeKey::Interval {
            lower,
            upper,
            low_inclusive,
            high_inclusive,
            ..
        } = compile(Semver, low, low_inclusive, high, high_inclusive).unwrap()
        else {
            panic!("expected an interval");
        };
        let key = |bound: &str| encode(Semver, bound).unwrap();
        assert_eq!(lower.map(VersionKey::Ordered), expected_low.map(key));
        assert_eq!(upper.map(VersionKey::Ordered), expected_high.map(key));
        assert!(expected_low.is_none() || low_inclusive);
        assert!(!high_inclusive);
    }

    #[rstest]
    #[case("01")]
    #[case("1.x.2")]
    #[case("1.2.3.4")]
    #[case("^1")]
    #[case(">=1")]
    #[case("1 ")]
    fn invalid_semver_prefixes_stay_unevaluable(#[case] low: &str) {
        assert_eq!(
            compile(Semver, Some(low), true, Some("5.10.1"), true),
            Err(VersionKeyError::InvalidVersion)
        );
    }

    #[rstest]
    #[case("1.2.*", "1.3.0-0")]
    #[case("2.*", "3.0.0-0")]
    fn semver_wildcard_ends_before_next_branch(#[case] wildcard: &str, #[case] limit: &str) {
        let RangeKey::Interval {
            upper,
            high_inclusive,
            ..
        } = compile(Semver, None, false, Some(wildcard), true).unwrap()
        else {
            panic!("expected an interval");
        };
        assert!(!high_inclusive);
        assert_eq!(
            upper.map(VersionKey::Ordered),
            Some(encode(Semver, limit).unwrap())
        );
    }

    #[rstest]
    #[case::unbounded(Semver, None, Some("*"), Ok(RangeKey::All))]
    #[case::generic_exact(Generic, Some("raw"), Some("raw"), Ok(RangeKey::Exact(vec!["raw".into()])))]
    #[case::semver_empty(Semver, Some("2.0.0"), Some("1.0.0"), Ok(RangeKey::Empty))]
    #[case::unsupported_wildcard(
        VersionScheme::Maven,
        Some("1.0.0"),
        Some("2.*"),
        Err(VersionKeyError::UnsupportedOrdering)
    )]
    fn compile_range_shapes(
        #[case] scheme: VersionScheme,
        #[case] low: Option<&str>,
        #[case] high: Option<&str>,
        #[case] expected: Result<RangeKey, VersionKeyError>,
    ) {
        assert_eq!(compile(scheme, low, true, high, true), expected);
    }
}
