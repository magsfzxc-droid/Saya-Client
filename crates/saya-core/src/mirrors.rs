//! Tor Expert Bundle release metadata and download mirrors.
//!
//! Mirrors are ordered by reachability from restrictive networks (Sweden
//! mirror first, then SourceForge, torproject.org and eff.org).

/// Verified Tor Expert Bundle release used when mirror discovery is unavailable.
pub const PINNED_TOR_VERSION: &str = "16.0.4";

/// SHA-256 of `tor-expert-bundle-windows-x86_64-16.0.4.tar.gz`.
pub const PINNED_TOR_SHA256: &str =
    "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9";

/// Tor Expert Bundle mirror bases (Windows x86_64).
pub const MIRROR_BASES: [&str; 4] = [
    "https://ftp.academiccomputerclub.se/mirror/torproject.org/dist/torbrowser",
    "https://sourceforge.net/projects/tor-browser.mirror/files",
    "https://dist.torproject.org/torbrowser",
    "https://tor.eff.org/dist/torbrowser",
];

/// Windows x86_64 Tor Expert Bundle archive name for `version`.
pub fn artifact_name(version: &str) -> String {
    format!("tor-expert-bundle-windows-x86_64-{version}.tar.gz")
}

/// Download URLs for an exact Bundle version, in mirror order.
pub fn artifact_urls(version: &str) -> Vec<String> {
    let file = artifact_name(version);
    vec![
        format!("{}/{version}/{file}", MIRROR_BASES[0]),
        // SourceForge serves files via `/download` and redirects to a CDN.
        format!("{}/{version}/{file}/download", MIRROR_BASES[1]),
        format!("{}/{version}/{file}", MIRROR_BASES[2]),
        format!("{}/{version}/{file}", MIRROR_BASES[3]),
    ]
}

/// URLs of `sha256sums-signed-build.txt` listings.
pub fn checksum_urls(version: &str) -> Vec<String> {
    let file = "sha256sums-signed-build.txt";
    vec![
        format!("{}/{version}/{file}", MIRROR_BASES[0]),
        format!("{}/{version}/{file}", MIRROR_BASES[2]),
    ]
}

/// Mirror index pages used to discover the newest stable version.
pub fn listing_urls() -> Vec<String> {
    vec![
        format!("{}/", MIRROR_BASES[0]),
        format!("{}/", MIRROR_BASES[2]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_release_metadata_is_consistent() {
        assert_eq!(PINNED_TOR_SHA256.len(), 64);
        assert!(PINNED_TOR_SHA256.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            artifact_name("16.0.4"),
            "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz"
        );
        let urls = artifact_urls(PINNED_TOR_VERSION);
        assert_eq!(urls.len(), 4);
        assert!(urls[0].starts_with(MIRROR_BASES[0]));
        assert!(urls[1].ends_with("/download"));
        assert_eq!(checksum_urls(PINNED_TOR_VERSION).len(), 2);
        assert_eq!(listing_urls().len(), 2);
    }
}
