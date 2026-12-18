//! Helpers to try to divine pURLs from arbitrary bits of information.

use std::str::FromStr;

use cve::common::Product;
use trustify_common::purl::Purl;

pub fn divine_purl(product: &Product) -> Option<Purl> {
    divine_maven(product)
    // add more here as we determine the correct heuristics
}

/// A Maven Central package: `groupId:artifactId` in `https://repo.maven.apache.org/maven2`, with
/// or without a trailing slash (CVE records use both spellings of the same collection URL).
fn divine_maven(product: &Product) -> Option<Purl> {
    if matches!( &product.collection_url, Some(url) if url.trim_end_matches('/') == "https://repo.maven.apache.org/maven2" )
        && let Some(package_name) = &product.package_name
    {
        let parts = package_name.split(':').collect::<Vec<_>>();

        if parts.len() == 2 {
            let group_id = parts[0];
            let artifact_id = parts[1];
            return Purl::from_str(&format!("pkg:maven/{group_id}/{artifact_id}")).ok();
        }
    }
    None
}

#[cfg(test)]
mod test {
    use super::*;
    use rstest::rstest;

    fn product(collection_url: &str, package_name: &str) -> Product {
        serde_json::from_value(serde_json::json!({
            "collectionURL": collection_url,
            "packageName": package_name,
        }))
        .expect("valid product")
    }

    /// Verifies which `collectionURL`/`packageName` pairs map to a Maven PURL.
    #[rstest]
    #[case(
        "https://repo.maven.apache.org/maven2/",
        "org.apache.commons:commons-compress",
        Some("pkg:maven/org.apache.commons/commons-compress")
    )]
    #[case(
        "https://repo.maven.apache.org/maven2",
        "com.fasterxml.jackson.core:jackson-core",
        Some("pkg:maven/com.fasterxml.jackson.core/jackson-core")
    )]
    #[case("https://repo.maven.apache.org/maven2", "a:b:c", None)]
    #[case("https://wordpress.org/plugins", "akismet", None)]
    #[test]
    fn divine(
        #[case] collection_url: &str,
        #[case] package_name: &str,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(
            divine_purl(&product(collection_url, package_name)).map(|purl| purl.to_string()),
            expected.map(str::to_string)
        );
    }
}
