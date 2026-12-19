//! Tor Expert Bundle release metadata and download mirrors.
//!
//! Mirrors are ordered by reachability from restrictive networks (Sweden
//! mirror first, then SourceForge, torproject.org and eff.org).

/// Verified Tor Expert Bundle release used when mirror discovery is unavailable.
pub const PINNED_TOR_VERSION: &str = "16.0.4";

/// SHA-256 of `tor-expert-bundle-windows-x86_64-16.0.4.tar.gz`.
pub const PINNED_TOR_SHA256_WINDOWS_X64: &str =
    "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9";
/// SHA-256 of `tor-expert-bundle-linux-x86_64-16.0.4.tar.gz`.
pub const PINNED_TOR_SHA256_LINUX_X64: &str =
    "a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7";

/// Tor Expert Bundle platform triple used in release artifact names on
/// Windows.
#[cfg(windows)]
pub const BUNDLE_PLATFORM: &str = "windows-x86_64";
/// Tor Expert Bundle platform triple used in release artifact names on Linux.
#[cfg(target_os = "linux")]
pub const BUNDLE_PLATFORM: &str = "linux-x86_64";
/// Fallback platform triple for builds without a dedicated bundle target.
#[cfg(not(any(windows, target_os = "linux")))]
pub const BUNDLE_PLATFORM: &str = "windows-x86_64";

/// Tor Expert Bundle mirror bases.
pub const MIRROR_BASES: [&str; 4] = [
    "https://ftp.academiccomputerclub.se/mirror/torproject.org/dist/torbrowser",
    "https://sourceforge.net/projects/tor-browser.mirror/files",
    "https://dist.torproject.org/torbrowser",
    "https://tor.eff.org/dist/torbrowser",
];

/// Tor Expert Bundle archive name for `version` and `platform`.
pub fn artifact_name_for(platform: &str, version: &str) -> String {
    format!("tor-expert-bundle-{platform}-{version}.tar.gz")
}

/// Tor Expert Bundle archive name for `version` on this platform.
pub fn artifact_name(version: &str) -> String {
    artifact_name_for(BUNDLE_PLATFORM, version)
}

/// SHA-256 of the pinned bundle for this platform, when a pinned release
/// exists for it.
pub fn pinned_tor_sha256() -> Option<&'static str> {
    #[cfg(windows)]
    {
        Some(PINNED_TOR_SHA256_WINDOWS_X64)
    }
    #[cfg(target_os = "linux")]
    {
        Some(PINNED_TOR_SHA256_LINUX_X64)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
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
        for sha in [PINNED_TOR_SHA256_WINDOWS_X64, PINNED_TOR_SHA256_LINUX_X64] {
            assert_eq!(sha.len(), 64);
            assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert_eq!(
            artifact_name_for("windows-x86_64", "16.0.4"),
            "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz"
        );
        assert_eq!(
            artifact_name_for("linux-x86_64", "16.0.4"),
            "tor-expert-bundle-linux-x86_64-16.0.4.tar.gz"
        );
        assert_eq!(
            artifact_name("16.0.4"),
            artifact_name_for(BUNDLE_PLATFORM, "16.0.4")
        );
        #[cfg(windows)]
        assert_eq!(
            artifact_name("16.0.4"),
            "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            artifact_name("16.0.4"),
            "tor-expert-bundle-linux-x86_64-16.0.4.tar.gz"
        );
        #[cfg(any(windows, target_os = "linux"))]
        {
            let sha = pinned_tor_sha256().expect("pinned platform has a SHA-256");
            assert_eq!(sha.len(), 64);
        }
        let urls = artifact_urls(PINNED_TOR_VERSION);
        assert_eq!(urls.len(), 4);
        assert!(urls[0].starts_with(MIRROR_BASES[0]));
        assert!(urls[1].ends_with("/download"));
        assert_eq!(checksum_urls(PINNED_TOR_VERSION).len(), 2);
        assert_eq!(listing_urls().len(), 2);
    }
}
