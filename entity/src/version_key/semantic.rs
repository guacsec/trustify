use super::{VersionKeyError, digits, number, split_optional, tagged_number, tagged_text};
use crate::version_scheme::VersionScheme;

pub(super) fn encode(scheme: VersionScheme, version: &str) -> Result<Vec<String>, VersionKeyError> {
    use VersionScheme::*;

    if scheme == Npm && version.len() > 256 {
        return Err(VersionKeyError::InvalidVersion);
    }
    let version = match scheme {
        Golang => version
            .strip_prefix('v')
            .ok_or(VersionKeyError::InvalidVersion)?,
        Npm => version.trim().strip_prefix('v').unwrap_or(version.trim()),
        NuGet => version.trim(),
        _ => version,
    };
    let (release, build) = split_optional(version, '+');
    let (core, pre) = split_optional(release, '-');
    let mut parts = core.split('.').collect::<Vec<_>>();
    let width = if scheme == NuGet { 4 } else { 3 };
    let short = matches!(scheme, Golang | NuGet);
    if parts.len() > width
        || (!short && parts.len() != width)
        || (scheme == Golang && parts.len() < width && (pre.is_some() || build.is_some()))
        || !parts
            .iter()
            .all(|part| digits(part) && (matches!(scheme, NuGet | Pub) || no_leading_zero(part)))
        || (scheme == NuGet && parts.iter().any(|part| part.parse::<i32>().is_err()))
        || (scheme == Pub && parts.iter().any(|part| part.parse::<i64>().is_err()))
        || (scheme == Npm
            && parts.iter().any(|part| {
                part.parse::<u64>()
                    .map_or(true, |n| n > 9_007_199_254_740_991)
            }))
    {
        return Err(VersionKeyError::InvalidVersion);
    }
    parts.resize(width, "0");
    let mut key = parts.into_iter().map(number).collect::<Vec<_>>();
    if let Some(pre) = pre {
        key.push("0".into());
        for part in pre.split('.') {
            validate_identifier(part)?;
            if digits(part) {
                if !matches!(scheme, Pub) && !no_leading_zero(part) {
                    return Err(VersionKeyError::InvalidVersion);
                }
                // NuGet's comparer recognizes signed 32-bit integers in release labels.
                if scheme == Npm {
                    // node-semver compares numeric identifiers as JavaScript numbers.
                    let value = part
                        .parse::<f64>()
                        .map_err(|_| VersionKeyError::InvalidVersion)?;
                    key.push(format!("0{:016x}", value.to_bits()));
                } else if (scheme == NuGet && part.parse::<i32>().is_err())
                    || (scheme == Pub && part.parse::<i64>().is_err())
                {
                    key.push(tagged_text('1', part));
                } else {
                    key.push(tagged_number('0', part));
                }
            } else if scheme == NuGet {
                key.push(tagged_text('1', &part.to_ascii_lowercase()));
            } else {
                key.push(tagged_text('1', part));
            }
        }
    } else {
        key.push("1".into());
    }
    if let Some(build) = build {
        if scheme == Pub {
            // End the prerelease sequence before comparing Pub's build identifiers.
            key.push(String::new());
        }
        for part in build.split('.') {
            validate_identifier(part)?;
            if scheme == Pub {
                key.push(if digits(part) && part.parse::<i64>().is_ok() {
                    tagged_number('0', part)
                } else {
                    tagged_text('1', part)
                });
            }
        }
    }
    if scheme == Hex
        && core
            .split('.')
            .chain(pre.into_iter().flat_map(|p| p.split('.')))
            .any(|part| digits(part) && part.len() > 14)
    {
        return Err(VersionKeyError::InvalidVersion);
    }
    Ok(key)
}

fn no_leading_zero(part: &str) -> bool {
    part.len() == 1 || !part.starts_with('0')
}

fn validate_identifier(part: &str) -> Result<(), VersionKeyError> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(VersionKeyError::InvalidVersion);
    }
    Ok(())
}
