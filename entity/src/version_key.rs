//! Version precedence keys for PostgreSQL range lookups. The scheme is part of the key's
//! identity. Project the tokens as a one-dimensional `text[]` using the `C` collation.
//! Check the Maven comparison domain before comparing raw tokens from Maven keys.
//!
//! A key orders concrete versions. Advisory syntax and dependency constraint rules are handled
//! separately. The original version remains the source of display text and package identity.
//!
//! The keys follow ecosystem precedence, which can differ from `version_matches()`. For example,
//! the existing SQL SemVer comparator treats an abbreviated `1.2` as equal to `1.2.0` and `1.2.1`,
//! and discards hyphen-delimited pieces after the first prerelease piece. The existing correlation
//! path should cover versions or bounds that cannot be represented without changing its results.

use crate::version_scheme::{PurlType, VersionScheme};
use std::cmp::Ordering;

mod composer;
mod maven;
mod python;
pub mod range;
mod rpm;
mod ruby;
mod semantic;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VersionKey {
    Ordered(OrderedVersionKey),
    EqualityOnly(ExactVersionKey),
}

/// Releases and supported post-release qualifiers are shared between the Maven qualifier and
/// vendor-build domains. Maven's nested qualifiers can otherwise introduce comparison cycles.
#[repr(i16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MavenKeyDomain {
    Qualified = 0,
    Shared = 1,
    Vendor = 2,
}

impl MavenKeyDomain {
    pub fn compatible(self, other: Self) -> bool {
        self == other || self == Self::Shared || other == Self::Shared
    }

    /// The intersection of the domains in which both endpoints can be used.
    pub fn intersect(self, other: Self) -> Option<Self> {
        self.compatible(other)
            .then_some(if self == Self::Shared { other } else { self })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderedVersionKey {
    scheme: VersionScheme,
    tokens: Vec<String>,
    maven_domain: MavenKeyDomain,
}

impl OrderedVersionKey {
    pub fn scheme(&self) -> VersionScheme {
        self.scheme
    }

    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    pub fn maven_domain(&self) -> MavenKeyDomain {
        self.maven_domain
    }

    /// Compares precedence within a scheme. An equal key can represent different raw versions.
    pub fn compare(&self, other: &Self) -> Result<Ordering, VersionKeyError> {
        if self.scheme != other.scheme {
            return Err(VersionKeyError::DifferentSchemes);
        }
        if !self.maven_domain.compatible(other.maven_domain) {
            return Err(VersionKeyError::UnsupportedOrdering);
        }
        Ok(self.tokens.cmp(&other.tokens))
    }
}

/// An equality key must be scoped to its package or, for Git, its repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExactVersionKey {
    scheme: VersionScheme,
    value: String,
}

impl ExactVersionKey {
    pub fn scheme(&self) -> VersionScheme {
        self.scheme
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VersionKeyError {
    #[error("invalid concrete version")]
    InvalidVersion,
    #[error("the range must be assigned a concrete version scheme")]
    UnspecifiedScheme,
    #[error("this version form has no supported sortable encoding")]
    UnsupportedOrdering,
    #[error("version keys use different schemes")]
    DifferentSchemes,
}

/// Encodes one concrete version under an explicitly chosen scheme.
///
/// `UnsupportedOrdering` leaves the decision to the caller's existing matcher. A Git ref or
/// abbreviated object ID requires a repository to resolve it before it can have an equality key.
pub fn encode(scheme: VersionScheme, version: &str) -> Result<VersionKey, VersionKeyError> {
    use VersionKeyError::{InvalidVersion, UnspecifiedScheme, UnsupportedOrdering};
    use VersionScheme::*;

    if matches!(scheme, Vls | Custom) {
        return Err(UnspecifiedScheme);
    }
    if version.trim().is_empty() || version.contains('\0') {
        return Err(InvalidVersion);
    }

    let mut maven_domain = MavenKeyDomain::Qualified;
    let tokens = match scheme {
        Generic => return Ok(exact(scheme, version.to_owned())),
        Git => {
            if !matches!(version.len(), 40 | 64) || !version.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(UnsupportedOrdering);
            }
            return Ok(exact(scheme, version.to_ascii_lowercase()));
        }
        Semver | Cargo | Swift | Npm | Golang | NuGet | Hex | Pub => {
            semantic::encode(scheme, version)?
        }
        Python => python::encode(version)?,
        Rpm => rpm::encode(version)?,
        Maven => {
            let (tokens, domain) = maven::encode(version)?;
            maven_domain = domain;
            tokens
        }
        Gem => ruby::encode(version)?,
        Packagist => {
            if let Some(branch) = composer::branch(version) {
                return Ok(exact(scheme, branch));
            }
            composer::encode(version)?
        }
        Vls | Custom => return Err(UnspecifiedScheme),
    };
    Ok(VersionKey::Ordered(OrderedVersionKey {
        scheme,
        tokens,
        maven_domain,
    }))
}

/// The comparison schemes available for a concrete version of a base PURL.
pub fn package_schemes(package_type: &str) -> impl Iterator<Item = VersionScheme> {
    let native = package_type
        .parse::<PurlType>()
        .ok()
        .map(VersionScheme::from);
    native
        .into_iter()
        .chain(
            matches!(
                native,
                Some(
                    VersionScheme::Cargo
                        | VersionScheme::Npm
                        | VersionScheme::Python
                        | VersionScheme::Gem
                        | VersionScheme::Maven
                        | VersionScheme::Golang
                )
            )
            .then_some(VersionScheme::Semver),
        )
        .chain((native == Some(VersionScheme::Maven)).then_some(VersionScheme::Rpm))
}

/// Resolve an advisory declaration against its PURL ecosystem. `Err` is a conflicting explicit
/// ordered scheme. `Ok(None)` leaves the assertion with the existing evaluator.
pub fn advisory_scheme(
    package_type: &str,
    declared: VersionScheme,
) -> Result<Option<VersionScheme>, VersionKeyError> {
    use VersionScheme::*;
    let mut schemes = package_schemes(package_type);
    let native = schemes.next();
    match (native, declared) {
        (_, Generic | Git) | (None, _) => Ok(None),
        (Some(native), Vls | Custom) => Ok(Some(native)),
        (Some(native), declared)
            if native == declared || schemes.any(|scheme| scheme == declared) =>
        {
            Ok(Some(declared))
        }
        _ => Err(VersionKeyError::DifferentSchemes),
    }
}

/// The base, delimiter and numeric build of a Red Hat Maven version.
pub fn redhat_maven_build(version: &str) -> Option<(&str, char, &str)> {
    let (base, separator, build) = version
        .rsplit_once("-redhat-")
        .map(|(base, build)| (base, '-', build))
        .or_else(|| {
            version
                .rsplit_once(".redhat-")
                .map(|(base, build)| (base, '.', build))
        })?;
    (!base.is_empty() && digits(build)).then_some((base, separator, build))
}

/// Encode the comparison version while preserving the original artifact name and version.
/// RPM treats the final number of a Red Hat Maven build as its release.
pub fn encode_package_version(
    package_type: &str,
    scheme: VersionScheme,
    version: &str,
) -> Result<VersionKey, VersionKeyError> {
    if package_type == "golang" && scheme == VersionScheme::Semver {
        return encode(scheme, version.strip_prefix('v').unwrap_or(version));
    }
    if package_type == "maven"
        && scheme == VersionScheme::Rpm
        && let Some((base, '-', build)) = redhat_maven_build(version)
    {
        return encode(scheme, &format!("{base}.redhat-{build}"));
    }
    encode(scheme, version)
}

fn exact(scheme: VersionScheme, value: String) -> VersionKey {
    VersionKey::EqualityOnly(ExactVersionKey { scheme, value })
}

fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn canonical_number(value: &str) -> &str {
    let significant = value.trim_start_matches('0');
    if significant.is_empty() {
        "0"
    } else {
        significant
    }
}

/// Length first, then digits. A fixed-width length can represent every possible string length
/// without converting the version component itself to a machine integer.
fn number(value: &str) -> String {
    let value = canonical_number(value);
    format!("{:016x}:{value}", value.len())
}

fn tagged_number(tag: char, value: &str) -> String {
    format!("{tag}{}", number(value))
}

fn tagged_text(tag: char, value: &str) -> String {
    format!("{tag}{value}")
}

fn split_optional(value: &str, separator: char) -> (&str, Option<&str>) {
    match value.split_once(separator) {
        Some((head, tail)) => (head, Some(tail)),
        None => (value, None),
    }
}

#[cfg(test)]
mod tests;
