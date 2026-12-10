//! Version precedence keys for PostgreSQL range lookups. The scheme is part of the key's
//! identity. Project the tokens as a one-dimensional `text[]` using the `C` collation.
//!
//! A key orders concrete versions. Advisory syntax and dependency constraint rules are handled
//! separately. The original version remains the source of display text and package identity.
//!
//! The keys follow ecosystem precedence, which can differ from `version_matches()`. For example,
//! the existing SQL SemVer comparator treats an abbreviated `1.2` as equal to `1.2.0` and `1.2.1`,
//! and discards hyphen-delimited pieces after the first prerelease piece. The existing correlation
//! path should cover versions or bounds that cannot be represented without changing its results.

use crate::version_scheme::VersionScheme;
use std::cmp::Ordering;

mod composer;
mod maven;
mod python;
mod rpm;
mod ruby;
mod semantic;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VersionKey {
    Ordered(OrderedVersionKey),
    EqualityOnly(ExactVersionKey),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderedVersionKey {
    scheme: VersionScheme,
    tokens: Vec<String>,
}

impl OrderedVersionKey {
    pub fn scheme(&self) -> VersionScheme {
        self.scheme
    }

    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    /// Compares precedence within a scheme. An equal key can represent different raw versions.
    pub fn compare(&self, other: &Self) -> Result<Ordering, VersionKeyError> {
        if self.scheme != other.scheme {
            return Err(VersionKeyError::DifferentSchemes);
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
        Maven => maven::encode(version)?,
        Gem => ruby::encode(version)?,
        Packagist => {
            if let Some(branch) = composer::branch(version) {
                return Ok(exact(scheme, branch));
            }
            composer::encode(version)?
        }
        Vls | Custom => return Err(UnspecifiedScheme),
    };
    Ok(VersionKey::Ordered(OrderedVersionKey { scheme, tokens }))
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
