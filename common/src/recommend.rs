//! Shared helper for `TRUSTD_RECOMMEND_PATTERNS` validation.
//! Extracted from `server/src/profile/api.rs` to avoid private cross-crate import.
//! Used by trustd CLI and lightwell tests.

use regex::Regex;

/// Parse a single `TRUSTD_RECOMMEND_PATTERNS` entry.
/// Must compile and have exactly one capture group.
pub fn parse_recommend_pattern(s: &str) -> Result<Regex, String> {
    let re = Regex::new(s).map_err(|e| format!("invalid regex pattern {s:?}: {e}"))?;
    if re.captures_len() != 2 {
        return Err(format!(
            "pattern {s:?} must have exactly 1 capture group, found {}",
            re.captures_len() - 1
        ));
    }
    Ok(re)
}

/// Parse comma-separated list as trustd does.
pub fn parse_recommend_patterns(s: &str) -> Result<Vec<Regex>, String> {
    if s.trim().is_empty() {
        return Err("TRUSTD_RECOMMEND_PATTERNS is empty".to_string());
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        if part.is_empty() {
            return Err("empty recommendation pattern entry".into());
        }
        out.push(parse_recommend_pattern(part)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_patterns_cover_maven_and_pypi_forms() {
        let pat = "^(.+)[.+-]rhlw[.-][0-9]+$";
        let re = parse_recommend_pattern(pat).expect("valid");
        assert!(re.is_match("5.6.1.rhlw-00012"));
        assert!(re.is_match("5.6.1-rhlw-00012"));
        assert!(re.is_match("3.0.1+rhlw.1"));
        let caps = re.captures("5.6.1.rhlw-00012").unwrap();
        assert_eq!(caps.get(1).unwrap().as_str(), "5.6.1");
    }

    #[test]
    fn rejects_zero_or_two_capture_groups() {
        assert!(parse_recommend_pattern("^.+[.]rhlw-[0-9]+$").is_err());
        assert!(parse_recommend_pattern("^(.*)(rhlw-[0-9]+)$").is_err());
    }
}
