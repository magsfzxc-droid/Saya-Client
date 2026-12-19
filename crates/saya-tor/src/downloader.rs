//! Tor Expert Bundle discovery, download, verification and installation.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use saya_core::{
    artifact_name, artifact_urls, checksum_urls, listing_urls, pinned_tor_sha256, AppPaths,
    PINNED_TOR_VERSION,
};
use saya_net::NetError;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::bundle::{
    make_install_from_root, resolve_install, version_key, TorInstall, TOR_EXE_FILE,
};
use crate::error::TorError;

const MAX_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;
const MIN_ARCHIVE_BYTES: u64 = 5 * 1024 * 1024;
const LISTING_MAX_BYTES: usize = 2 * 1024 * 1024;
const CHECKSUM_MAX_BYTES: usize = 2 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(8);
const CHECKSUM_TIMEOUT: Duration = Duration::from_secs(10);

/// Human-readable byte size using Russian unit suffixes (mirrors Python).
pub fn human_size(bytes: f64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= MIB {
        format!("{:.1} МБ", bytes / MIB)
    } else if bytes >= 1024.0 {
        format!("{:.0} КБ", bytes / 1024.0)
    } else {
        format!("{} Б", bytes.trunc() as i64)
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Extract `href="X.Y.Z/"` version tokens from a mirror listing page.
pub fn extract_listing_versions(html: &str) -> Vec<String> {
    let bytes = html.as_bytes();
    let needle = b"href=\"";
    let mut versions = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = find_subslice(&bytes[pos..], needle) {
        let start = pos + rel + needle.len();
        let mut i = start;
        let mut ok = true;
        // Three dot-separated non-empty runs of ASCII digits followed by `/"`.
        for segment in 0..3 {
            let digits_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i == digits_start {
                ok = false;
                break;
            }
            if segment < 2 {
                if i >= bytes.len() || bytes[i] != b'.' {
                    ok = false;
                    break;
                }
                i += 1;
            }
        }
        if ok && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'"' {
            versions.push(html[start..i].to_owned());
            pos = i + 2;
        } else {
            pos = start;
        }
    }
    versions
}

/// Discover the newest stable Tor Browser version from the configured mirrors.
///
/// Falls back to [`PINNED_TOR_VERSION`] when no mirror yields a version.
pub fn discover_latest_version() -> String {
    discover_latest_version_with(DISCOVERY_TIMEOUT)
}

/// [`discover_latest_version`] with an explicit HTTP timeout.
pub fn discover_latest_version_with(timeout: Duration) -> String {
    let mut versions: HashSet<String> = HashSet::new();
    for url in listing_urls() {
        let Ok(response) = saya_net::direct_get(&url, timeout, LISTING_MAX_BYTES) else {
            continue;
        };
        if response.status != 200 {
            continue;
        }
        let html = String::from_utf8_lossy(&response.body);
        versions.extend(extract_listing_versions(&html));
        if !versions.is_empty() {
            break;
        }
    }
    if versions.is_empty() {
        return PINNED_TOR_VERSION.to_owned();
    }
    versions
        .into_iter()
        .max_by(|a, b| version_key(a).cmp(&version_key(b)))
        .unwrap_or_else(|| PINNED_TOR_VERSION.to_owned())
}

/// Parse one line of `sha256sums-signed-build.txt` for `filename`.
///
/// Returns the lowercase SHA-256 hex digest when the line has the form
/// `<64 hex>\s+\*?<filename>\s*`.
pub fn parse_checksum_line(line: &str, filename: &str) -> Option<String> {
    if line.len() < 64 {
        return None;
    }
    let digest = &line[..64];
    if !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let rest = &line[64..];
    let first = rest.chars().next()?;
    if !first.is_whitespace() {
        return None;
    }
    let mut rest = rest.trim_start();
    if let Some(stripped) = rest.strip_prefix('*') {
        rest = stripped;
    }
    let name = rest.trim_end();
    if name.is_empty() || name != filename {
        return None;
    }
    Some(digest.to_ascii_lowercase())
}

fn fetch_expected_sha(version: &str, filename: &str, timeout: Duration) -> Option<String> {
    if version == PINNED_TOR_VERSION {
        if let Some(sha) = pinned_tor_sha256() {
            return Some(sha.to_owned());
        }
    }
    for url in checksum_urls(version) {
        let Ok(response) = saya_net::direct_get(&url, timeout, CHECKSUM_MAX_BYTES) else {
            continue;
        };
        if response.status != 200 {
            continue;
        }
        let text = String::from_utf8_lossy(&response.body);
        for line in text.lines() {
            if let Some(digest) = parse_checksum_line(line, filename) {
                return Some(digest);
            }
        }
    }
    None
}

fn sha256_file(path: &Path, cancel: Option<&AtomicBool>) -> Result<String, TorError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(TorError::Cancelled);
        }
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn download_error(message: impl Into<String>) -> TorError {
    TorError::Download(message.into())
}

fn map_net_download_error(err: NetError) -> TorError {
    match err {
        NetError::Cancelled => TorError::Cancelled,
        other => TorError::Download(other.to_string()),
    }
}

fn validate_archive_name(name: &str) -> Result<(), TorError> {
    if name.starts_with('/') {
        return Err(download_error("архив содержит абсолютный путь"));
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(download_error("архив содержит абсолютный путь"));
    }
    if name.split('/').any(|part| part == "..") {
        return Err(download_error(
            "архив содержит путь выхода за пределы папки",
        ));
    }
    Ok(())
}

fn first_pass_validate(archive_path: &Path) -> Result<(), TorError> {
    let file = File::open(archive_path)?;
    let decoder = GzDecoder::new(BufReader::new(file));
    let mut archive = tar::Archive::new(decoder);
    for entry in archive.entries()? {
        let entry = entry?;
        let raw_name = entry.path_bytes();
        let name = String::from_utf8_lossy(&raw_name).replace('\\', "/");
        validate_archive_name(&name)?;
        let entry_type = entry.header().entry_type();
        if !(entry_type.is_file() || entry_type.is_dir()) {
            return Err(download_error(
                "архив содержит недопустимые элементы (ссылки/устройства)",
            ));
        }
        for part in name.split('/') {
            if part.contains(':') || part.contains('\0') {
                return Err(download_error("архив содержит недопустимый путь"));
            }
        }
    }
    Ok(())
}

fn second_pass_extract(archive_path: &Path, target: &Path) -> Result<(), TorError> {
    let file = File::open(archive_path)?;
    let decoder = GzDecoder::new(BufReader::new(file));
    let mut archive = tar::Archive::new(decoder);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_name = entry.path_bytes();
        let name = String::from_utf8_lossy(&raw_name).replace('\\', "/");
        validate_archive_name(&name)?;
        let mut dest = target.to_path_buf();
        for part in name.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            dest.push(part);
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            fs::create_dir_all(&dest)?;
        } else if entry_type.is_file() {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&dest)?;
            io::copy(&mut entry, &mut out)?;
        } else {
            return Err(download_error(
                "архив содержит недопустимые элементы (ссылки/устройства)",
            ));
        }
    }
    Ok(())
}

/// Safely extract a `.tar.gz` archive, rejecting absolute paths, parent
/// traversal, links and device entries.
pub fn safe_extract(archive_path: &Path, target: &Path) -> Result<(), TorError> {
    fs::create_dir_all(target)?;
    first_pass_validate(archive_path)?;
    second_pass_extract(archive_path, target)
}

fn url_netloc(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..end].to_owned()
}

fn make_tmp_root(cache_dir: &Path, version: &str) -> io::Result<PathBuf> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    fs::create_dir_all(cache_dir)?;
    for _ in 0..10_000 {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = cache_dir.join(format!("tor-{version}-{}-{sequence}", std::process::id()));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate temporary directory",
    ))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let source = entry.path();
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&source, &target)?;
        } else {
            fs::copy(&source, &target)?;
        }
    }
    Ok(())
}

fn move_dir(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(rename_error) => {
            if fs::symlink_metadata(dst).is_ok() {
                return Err(rename_error);
            }
            copy_dir_recursive(src, dst)?;
            fs::remove_dir_all(src)?;
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn download_file<P>(
    url: &str,
    dest: &Path,
    version: &str,
    expected: Option<&str>,
    progress: &mut P,
    log: &mut dyn FnMut(&str, &str),
    cancel: Option<&AtomicBool>,
) -> Result<(), TorError>
where
    P: FnMut(u8, &str),
{
    let local_cancel = AtomicBool::new(false);
    let cancel_flag = cancel.unwrap_or(&local_cancel);
    let response = saya_net::direct_download(
        url,
        DOWNLOAD_TIMEOUT,
        MAX_ARCHIVE_BYTES,
        cancel_flag,
        |downloaded, total| {
            if downloaded == 0 {
                return;
            }
            let downloaded_f = downloaded as f64;
            let (percent, detail) = match total {
                Some(total_bytes) if total_bytes > 0 => {
                    let ratio = (downloaded as f64 / total_bytes as f64).clamp(0.0, 1.0);
                    let percent = (2.0 + 86.0 * ratio) as u8;
                    let detail = format!(
                        "Скачивание Tor {version}: {} из {}",
                        human_size(downloaded_f),
                        human_size(total_bytes as f64)
                    );
                    (percent.min(88), detail)
                }
                _ => (
                    40,
                    format!("Скачивание Tor {version}: {}", human_size(downloaded_f)),
                ),
            };
            progress(percent, &detail);
        },
    )
    .map_err(map_net_download_error)?;

    if response.status != 200 {
        return Err(download_error(format!("HTTP {}", response.status)));
    }
    if let Some(content_type) = response.headers.get("content-type") {
        if content_type.to_ascii_lowercase().contains("text/html") {
            return Err(download_error("зеркало вернуло HTML вместо архива"));
        }
    }
    let downloaded = response.body.len() as u64;
    let total = response
        .headers
        .get("content-length")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if downloaded < MIN_ARCHIVE_BYTES {
        return Err(download_error(format!(
            "файл слишком маленький ({})",
            human_size(downloaded as f64)
        )));
    }
    if total > 0 && downloaded != total {
        return Err(download_error("загрузка прервалась раньше времени"));
    }
    fs::write(dest, &response.body)?;

    progress(89, "Проверка контрольной суммы…");
    let actual = sha256_file(dest, cancel)?;
    if let Some(expected) = expected {
        if !actual.eq_ignore_ascii_case(expected) {
            let short = &actual[..actual.len().min(16)];
            return Err(download_error(format!(
                "контрольная сумма не совпала (получено {short}…)"
            )));
        }
    } else {
        log("info", &format!("SHA-256 архива: {actual}"));
    }
    Ok(())
}

#[derive(Serialize)]
struct InstallMarker<'a> {
    version: &'a str,
    sha256: &'a str,
    installed_at: u64,
    url: &'a str,
    runner: String,
}

#[allow(clippy::too_many_arguments)]
fn download_and_install_with_urls<P, L>(
    paths: &AppPaths,
    version: &str,
    filename: &str,
    urls: &[String],
    expected: Option<&str>,
    progress: &mut P,
    log: &mut L,
    cancel: Option<&AtomicBool>,
) -> Result<TorInstall, TorError>
where
    P: FnMut(u8, &str),
    L: FnMut(&str, &str),
{
    if let Some(expected) = expected {
        let short = &expected[..expected.len().min(16)];
        log("info", &format!("Ожидаемый SHA-256 архива: {short}…"));
    } else {
        log(
            "warn",
            "Не удалось получить контрольную сумму с зеркала — проверю целостность архива.",
        );
    }

    let final_dir = paths.tor_bundle_dir(version);
    let tmp_root = make_tmp_root(&paths.cache_dir(), version)?;
    let result = (|| -> Result<TorInstall, TorError> {
        let archive = tmp_root.join(filename);
        let mut last_error: Option<String> = None;
        let mut chosen_url: Option<String> = None;

        for (index, url) in urls.iter().enumerate() {
            if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Err(TorError::Cancelled);
            }
            let host = url_netloc(url);
            log(
                "info",
                &format!("Зеркало {}/{len}: {host}", index + 1, len = urls.len()),
            );
            progress(1, &format!("Подключение к зеркалу {host}…"));
            if archive.exists() {
                let _ = fs::remove_file(&archive);
            }
            match download_file(url, &archive, version, expected, progress, log, cancel) {
                Ok(()) => {
                    chosen_url = Some(url.clone());
                    log("ok", &format!("Архив получен с {host} и проверен."));
                    last_error = None;
                    break;
                }
                Err(err) if err.is_cancelled() => return Err(TorError::Cancelled),
                Err(err) => {
                    log("warn", &format!("Зеркало {host} не подошло: {err}"));
                    let _ = fs::remove_file(&archive);
                    last_error = Some(err.to_string());
                }
            }
        }

        let Some(chosen_url) = chosen_url else {
            return Err(download_error(format!(
                "Не удалось скачать Tor Expert Bundle: {}",
                last_error.unwrap_or_default()
            )));
        };

        progress(91, "Распаковка Tor…");
        let extract_dir = tmp_root.join("extract");
        safe_extract(&archive, &extract_dir)?;
        if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(TorError::Cancelled);
        }

        let extracted = make_install_from_root(&extract_dir, version, "managed")
            .filter(TorInstall::is_valid)
            .ok_or_else(|| download_error("в архиве не найден ожидаемый набор файлов Tor"))?;
        if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(TorError::Cancelled);
        }

        // Move the extracted bundle into a staging folder next to the target,
        // then replace any previous installation and rename into place.
        fs::create_dir_all(paths.bin_dir())?;
        let staging = paths
            .bin_dir()
            .join(format!(".installing-tor-{version}-{}", std::process::id()));
        if staging.exists() {
            let _ = fs::remove_dir_all(&staging);
        }
        move_dir(&extract_dir, &staging)?;
        if final_dir.exists() {
            fs::remove_dir_all(&final_dir).map_err(|err| {
                download_error(format!(
                    "Не удалось заменить старую версию Tor (возможно, он ещё запущен): {err}"
                ))
            })?;
        }
        fs::rename(&staging, &final_dir)?;

        let runner = extracted
            .tor_exe
            .strip_prefix(&extract_dir)
            .map(|relative| {
                relative
                    .to_string_lossy()
                    .replace('/', std::path::MAIN_SEPARATOR_STR)
            })
            .unwrap_or_else(|_| format!("tor{sep}{TOR_EXE_FILE}", sep = std::path::MAIN_SEPARATOR));
        let installed_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let marker = InstallMarker {
            version,
            sha256: expected.unwrap_or(""),
            installed_at,
            url: &chosen_url,
            runner,
        };
        if let Ok(text) = serde_json::to_string_pretty(&marker) {
            let _ = fs::write(final_dir.join("install.json"), text);
        }

        let installed = make_install_from_root(&final_dir, version, "managed")
            .filter(TorInstall::is_valid)
            .ok_or_else(|| download_error("Не удалось проверить установленный Tor"))?;
        progress(100, &format!("Tor {version} установлен"));
        log(
            "ok",
            &format!(
                "Tor Expert Bundle {version} установлен в {}",
                final_dir.display()
            ),
        );
        Ok(installed)
    })();

    let _ = fs::remove_dir_all(&tmp_root);
    result
}

/// Download, verify, extract and install an exact bundle version.
#[allow(clippy::too_many_arguments)]
pub fn download_and_install<P, L>(
    paths: &AppPaths,
    version: &str,
    progress: P,
    log: L,
    cancel: Option<&AtomicBool>,
) -> Result<TorInstall, TorError>
where
    P: FnMut(u8, &str),
    L: FnMut(&str, &str),
{
    let filename = artifact_name(version);
    let urls = artifact_urls(version);
    let expected = fetch_expected_sha(version, &filename, CHECKSUM_TIMEOUT);
    let mut progress = progress;
    let mut log = log;
    download_and_install_with_urls(
        paths,
        version,
        &filename,
        &urls,
        expected.as_deref(),
        &mut progress,
        &mut log,
        cancel,
    )
}

/// Return a ready-to-run Tor installation, downloading/updating when needed.
pub fn ensure_bundle<P, L>(
    paths: &AppPaths,
    progress: P,
    log: L,
    manual_dir: &str,
    cancel: Option<&AtomicBool>,
    force_update: bool,
) -> Result<TorInstall, TorError>
where
    P: FnMut(u8, &str),
    L: FnMut(&str, &str),
{
    let mut progress = progress;
    let mut log = log;

    let installed = resolve_install(paths, manual_dir);
    if let Some(installed) = &installed {
        if !force_update {
            log(
                "info",
                &format!(
                    "Используется Tor {} ({})",
                    installed.version,
                    installed.root.display()
                ),
            );
            return Ok(installed.clone());
        }
        if installed.source == "manual" {
            log(
                "info",
                "Ручная установка Tor не обновляется автоматически. Используется она.",
            );
            return Ok(installed.clone());
        }
    }

    progress(0, "Проверка версии Tor…");
    let latest = discover_latest_version();
    log(
        "info",
        &format!("Доступная версия Tor Expert Bundle: {latest}"),
    );

    if force_update {
        if let Some(installed) = &installed {
            if version_key(&installed.version) >= version_key(&latest) {
                log(
                    "ok",
                    &format!("Установлена актуальная версия Tor ({}).", installed.version),
                );
                progress(100, "Обновление не требуется");
                return Ok(installed.clone());
            }
            log(
                "info",
                &format!("Обновление Tor {} → {latest}…", installed.version),
            );
        }
    }

    download_and_install(paths, &latest, progress, log, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::LYREBIRD_EXE_FILE;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::OnceLock;
    use std::thread;

    #[test]
    fn human_size_formats_like_python() {
        assert_eq!(human_size(0.0), "0 Б");
        assert_eq!(human_size(500.9), "500 Б");
        assert_eq!(human_size(1024.0), "1 КБ");
        assert_eq!(human_size(1536.0), "2 КБ");
        assert_eq!(human_size(1024.0 * 1024.0), "1.0 МБ");
        assert_eq!(human_size(1.5 * 1024.0 * 1024.0), "1.5 МБ");
    }

    #[test]
    fn extracts_listing_versions_and_skips_non_versions() {
        let html = r#"
            <a href="16.0.4/">16.0.4</a>
            <a href="9.1.2/">9.1.2</a>
            <a href="16.0.4.1/">four parts not matched</a>
            <a href="16.0/">two parts</a>
            <a href="16.0.5">no slash</a>
            <a href="a16.0.6/">letter prefix</a>
            <a href="16.0.7/sub">sub path</a>
            <a href="17.1.8/">latest</a>
        "#;
        let versions = extract_listing_versions(html);
        assert_eq!(versions, vec!["16.0.4", "9.1.2", "17.1.8"]);
        assert_eq!(extract_listing_versions(""), Vec::<String>::new());
    }

    #[test]
    fn parses_checksum_lines() {
        let sha = "A".repeat(64);
        let line = format!("{sha}  tor-expert-bundle-windows-x86_64-16.0.4.tar.gz");
        assert_eq!(
            parse_checksum_line(&line, "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz").unwrap(),
            "a".repeat(64)
        );
        let star = format!("{sha} *tor-expert-bundle-windows-x86_64-16.0.4.tar.gz  ");
        assert_eq!(
            parse_checksum_line(&star, "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz").unwrap(),
            "a".repeat(64)
        );
        assert!(parse_checksum_line(&line, "other.tar.gz").is_none());
        assert!(parse_checksum_line(
            &format!("{sha}tor-expert-bundle-windows-x86_64-16.0.4.tar.gz"),
            "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz"
        )
        .is_none());
        assert!(parse_checksum_line("abc  file.tar.gz", "file.tar.gz").is_none());
        let non_hex = format!("{}  file.tar.gz", "g".repeat(64));
        assert!(parse_checksum_line(&non_hex, "file.tar.gz").is_none());
    }

    #[test]
    fn pinned_version_uses_pinned_sha_without_network() {
        let filename = artifact_name(PINNED_TOR_VERSION);
        let expected = pinned_tor_sha256().map(str::to_owned);
        assert_eq!(
            fetch_expected_sha(PINNED_TOR_VERSION, &filename, DISCOVERY_TIMEOUT),
            expected
        );
        #[cfg(any(windows, target_os = "linux"))]
        assert!(expected.is_some());
    }

    #[test]
    fn netloc_extraction_matches_urlparse() {
        assert_eq!(
            url_netloc("https://ftp.academiccomputerclub.se/mirror/tor/file.tar.gz"),
            "ftp.academiccomputerclub.se"
        );
        assert_eq!(
            url_netloc("https://sourceforge.net/projects/x/files/1.0/a.tar.gz/download"),
            "sourceforge.net"
        );
        assert_eq!(url_netloc("http://127.0.0.1:8080/a"), "127.0.0.1:8080");
    }

    fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            for (name, data) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, name, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        encoder.finish().unwrap()
    }

    fn write_archive(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    /// Build a `.tar.gz` with raw headers so names rejected by safe builders
    /// (`..`, absolute paths, drive prefixes) can be tested.
    fn raw_tar_gz(entries: &[(&str, &[u8], u8, &str)]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, data, typeflag, linkname) in entries {
            let mut block = [0u8; 512];
            let name_bytes = name.as_bytes();
            let name_len = name_bytes.len().min(100);
            block[..name_len].copy_from_slice(&name_bytes[..name_len]);
            block[100..108].copy_from_slice(b"0000644\0");
            block[108..116].copy_from_slice(b"0000000\0");
            block[116..124].copy_from_slice(b"0000000\0");
            let size_field = format!("{:011o}\0", data.len());
            block[124..136].copy_from_slice(size_field.as_bytes());
            block[136..148].copy_from_slice(b"00000000000\0");
            block[148..156].copy_from_slice(b"        ");
            block[156] = *typeflag;
            let link_bytes = linkname.as_bytes();
            let link_len = link_bytes.len().min(100);
            block[157..157 + link_len].copy_from_slice(&link_bytes[..link_len]);
            block[257..263].copy_from_slice(b"ustar\0");
            block[263..265].copy_from_slice(b"00");
            let sum: u32 = block.iter().map(|&byte| byte as u32).sum();
            let checksum = format!("{sum:06o}\0 ");
            block[148..156].copy_from_slice(checksum.as_bytes());
            tar.extend_from_slice(&block);
            tar.extend_from_slice(data);
            let remainder = data.len() % 512;
            if remainder != 0 {
                tar.resize(tar.len() + (512 - remainder), 0);
            }
        }
        tar.resize(tar.len() + 1024, 0);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&tar).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn safe_extract_writes_files_and_rejects_dangerous_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let tor_entry = format!("tor/{TOR_EXE_FILE}");
        let lyre_entry = format!("tor/pluggable_transports/{LYREBIRD_EXE_FILE}");
        let valid = build_tar_gz(&[
            (&tor_entry, b"MZtor"),
            (&lyre_entry, b"MZlyre"),
            ("data/geoip", b"geoip"),
            ("data/geoip6", b"geoip6"),
        ]);
        let archive = write_archive(tmp.path(), "ok.tar.gz", &valid);
        let target = tmp.path().join("out");
        safe_extract(&archive, &target).unwrap();
        assert_eq!(fs::read(target.join(&tor_entry)).unwrap(), b"MZtor");
        assert_eq!(fs::read(target.join(&lyre_entry)).unwrap(), b"MZlyre");
        assert_eq!(fs::read(target.join("data/geoip")).unwrap(), b"geoip");

        for (index, (name, expected)) in [
            ("../evil.txt", "путь выхода за пределы папки"),
            ("a/../../evil.txt", "путь выхода за пределы папки"),
            ("/absolute.txt", "абсолютный путь"),
            ("C:\\absolute.txt", "абсолютный путь"),
            ("C:/absolute.txt", "абсолютный путь"),
        ]
        .into_iter()
        .enumerate()
        {
            let bad = raw_tar_gz(&[("ok.txt", b"ok", b'0', ""), (name, b"bad", b'0', "")]);
            let archive = write_archive(tmp.path(), &format!("bad-{index}.tar.gz"), &bad);
            let target = tmp.path().join(format!("out-bad-{index}"));
            let err = safe_extract(&archive, &target).unwrap_err().to_string();
            assert!(
                err.contains(expected),
                "name {name}: unexpected error {err}"
            );
            assert!(!target.join("ok.txt").exists());
        }

        // Symlink entry is rejected before anything is extracted.
        let bad_link = raw_tar_gz(&[
            ("first.txt", b"ok", b'0', ""),
            ("evil-link", b"", b'2', "first.txt"),
        ]);
        let archive = write_archive(tmp.path(), "link.tar.gz", &bad_link);
        let target = tmp.path().join("out-link");
        let err = safe_extract(&archive, &target).unwrap_err().to_string();
        assert!(err.contains("недопустимые элементы"), "unexpected {err}");
        assert!(!target.join("first.txt").exists());
    }

    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for chunk in out.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = state.to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(bytes) {
                *dst = src;
            }
        }
        out
    }

    fn large_bundle_archive() -> &'static (Vec<u8>, String) {
        static ARCHIVE: OnceLock<(Vec<u8>, String)> = OnceLock::new();
        ARCHIVE.get_or_init(|| {
            let payload = pseudo_random_bytes(5 * 1024 * 1024);
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            {
                let mut builder = tar::Builder::new(&mut encoder);
                let tor_entry = format!("tor/{TOR_EXE_FILE}");
                let lyre_entry = format!("tor/pluggable_transports/{LYREBIRD_EXE_FILE}");
                for (name, data) in [
                    (tor_entry.as_str(), b"MZtor".as_slice()),
                    (lyre_entry.as_str(), b"MZlyre".as_slice()),
                    ("data/geoip", b"geoip".as_slice()),
                    ("data/geoip6", b"geoip6".as_slice()),
                    ("payload.bin", payload.as_slice()),
                ] {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(data.len() as u64);
                    header.set_mode(0o644);
                    header.set_cksum();
                    builder.append_data(&mut header, name, data).unwrap();
                }
                builder.finish().unwrap();
            }
            let bytes = encoder.finish().unwrap();
            assert!(
                bytes.len() as u64 >= MIN_ARCHIVE_BYTES,
                "test archive is too small: {}",
                bytes.len()
            );
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let digest = hex::encode(hasher.finalize());
            (bytes, digest)
        })
    }

    fn serve_once(
        body: &'static [u8],
        content_type: &'static str,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = sock.read(&mut request);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes());
            let _ = sock.write_all(body);
        });
        (
            format!("http://127.0.0.1:{port}/tor-expert-bundle-windows-x86_64-test.tar.gz"),
            handle,
        )
    }

    fn test_paths(tmp: &tempfile::TempDir) -> AppPaths {
        AppPaths::new(tmp.path().join("Saya"))
    }

    #[test]
    fn download_and_install_full_pipeline_against_local_http_mock() {
        let (archive, digest) = large_bundle_archive();
        let (url, handle) = serve_once(archive.as_slice(), "application/octet-stream");
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(&tmp);
        let mut progress_calls: Vec<(u8, String)> = Vec::new();
        let mut log_calls: Vec<(String, String)> = Vec::new();
        let installed = download_and_install_with_urls(
            &paths,
            "1.2.3",
            "tor-expert-bundle-windows-x86_64-1.2.3.tar.gz",
            std::slice::from_ref(&url),
            Some(digest.as_str()),
            &mut |pct, detail| progress_calls.push((pct, detail.to_owned())),
            &mut |level, text| log_calls.push((level.to_owned(), text.to_owned())),
            None,
        )
        .unwrap();
        handle.join().unwrap();

        assert_eq!(installed.version, "1.2.3");
        assert_eq!(installed.source, "managed");
        assert_eq!(installed.root, paths.tor_bundle_dir("1.2.3"));
        assert!(installed.is_valid());
        assert!(installed.tor_exe.is_file());
        assert!(installed.lyrebird_exe.is_file());

        let percents: Vec<u8> = progress_calls.iter().map(|(pct, _)| *pct).collect();
        assert_eq!(percents.first(), Some(&1));
        assert!(percents.contains(&89));
        assert!(percents.contains(&91));
        assert_eq!(percents.last(), Some(&100));
        assert!(progress_calls.iter().any(|(pct, detail)| *pct >= 2
            && *pct <= 88
            && detail.contains("Скачивание Tor 1.2.3")));
        assert!(log_calls
            .iter()
            .any(|(level, text)| level == "ok" && text.contains("Архив получен")));
        assert!(progress_calls
            .iter()
            .any(|(_, detail)| detail == "Tor 1.2.3 установлен"));

        let marker: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(paths.tor_bundle_dir("1.2.3").join("install.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(marker["version"], "1.2.3");
        assert_eq!(marker["sha256"], digest.as_str());
        assert_eq!(marker["url"], url.as_str());
        assert_eq!(
            marker["runner"],
            format!("tor{sep}{TOR_EXE_FILE}", sep = std::path::MAIN_SEPARATOR)
        );
        assert!(marker["installed_at"].as_u64().unwrap() > 0);

        let found = crate::bundle::find_installed(&paths).unwrap();
        assert_eq!(found.version, "1.2.3");
        // Temporary download directory was removed.
        let leftovers: Vec<_> = fs::read_dir(paths.cache_dir())
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("tor-"))
                    .collect()
            })
            .unwrap_or_default();
        assert!(leftovers.is_empty(), "temp dirs left behind: {leftovers:?}");
    }

    #[test]
    fn checksum_mismatch_aborts_without_installing() {
        let (archive, _digest) = large_bundle_archive();
        let (url, handle) = serve_once(archive.as_slice(), "application/octet-stream");
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(&tmp);
        let err = download_and_install_with_urls(
            &paths,
            "1.2.3",
            "artifact.tar.gz",
            &[url],
            Some(&"0".repeat(64)),
            &mut |_, _| {},
            &mut |_, _| {},
            None,
        )
        .unwrap_err();
        handle.join().unwrap();
        let message = err.to_string();
        assert!(
            message.contains("контрольная сумма не совпала"),
            "unexpected error: {message}"
        );
        assert!(!paths.tor_bundle_dir("1.2.3").exists());
        assert!(!paths.fresh_bridges_file().exists());
    }

    #[test]
    fn html_response_and_tiny_files_are_rejected_before_install() {
        static HTML: &[u8] = b"<html>blocked</html>";
        let (url, handle) = serve_once(HTML, "text/html; charset=utf-8");
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(&tmp);
        let err = download_and_install_with_urls(
            &paths,
            "1.2.3",
            "artifact.tar.gz",
            &[url],
            None,
            &mut |_, _| {},
            &mut |_, _| {},
            None,
        )
        .unwrap_err();
        handle.join().unwrap();
        let message = err.to_string();
        assert!(
            message.contains("зеркало вернуло HTML вместо архива"),
            "unexpected error: {message}"
        );
        assert!(message.contains("Не удалось скачать Tor Expert Bundle"));

        static TINY: &[u8] = b"tiny";
        let (url, handle) = serve_once(TINY, "application/octet-stream");
        let err = download_and_install_with_urls(
            &paths,
            "1.2.3",
            "artifact.tar.gz",
            &[url],
            None,
            &mut |_, _| {},
            &mut |_, _| {},
            None,
        )
        .unwrap_err();
        handle.join().unwrap();
        assert!(
            err.to_string().contains("файл слишком маленький (4 Б)"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn ensure_bundle_offline_short_circuits_manual_and_installed() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(&tmp);

        // Existing managed installation is returned without network access.
        let managed = paths.tor_bundle_dir("16.0.4");
        fs::create_dir_all(managed.join("tor/pluggable_transports")).unwrap();
        fs::create_dir_all(managed.join("data")).unwrap();
        for file in [
            format!("tor/{TOR_EXE_FILE}"),
            format!("tor/pluggable_transports/{LYREBIRD_EXE_FILE}"),
            "data/geoip".to_owned(),
            "data/geoip6".to_owned(),
        ] {
            fs::write(managed.join(file), b"x").unwrap();
        }
        let result = ensure_bundle(&paths, |_, _| {}, |_, _| {}, "", None, false).unwrap();
        assert_eq!(result.version, "16.0.4");
        assert_eq!(result.source, "managed");

        // Manual installation wins and never auto-updates.
        let manual = tmp.path().join("manual-tor");
        fs::create_dir_all(manual.join("tor/pluggable_transports")).unwrap();
        fs::create_dir_all(manual.join("data")).unwrap();
        for file in [
            format!("tor/{TOR_EXE_FILE}"),
            format!("tor/pluggable_transports/{LYREBIRD_EXE_FILE}"),
            "data/geoip".to_owned(),
            "data/geoip6".to_owned(),
        ] {
            fs::write(manual.join(file), b"x").unwrap();
        }
        let mut logs = Vec::new();
        let result = ensure_bundle(
            &paths,
            |_, _| {},
            |level, text| logs.push((level.to_owned(), text.to_owned())),
            manual.to_str().unwrap(),
            None,
            false,
        )
        .unwrap();
        assert_eq!(result.source, "manual");
        assert_eq!(result.version, "manual");
        assert!(logs[0].1.starts_with("Используется Tor manual"));

        logs.clear();
        let result = ensure_bundle(
            &paths,
            |_, _| {},
            |level, text| logs.push((level.to_owned(), text.to_owned())),
            manual.to_str().unwrap(),
            None,
            true,
        )
        .unwrap();
        assert_eq!(result.source, "manual");
        assert!(logs
            .iter()
            .any(|(_, text)| text.contains("Ручная установка Tor не обновляется")));
    }

    #[test]
    fn discover_latest_version_network_opt_in() {
        if std::env::var("SAYA_TEST_NETWORK").as_deref() != Ok("1") {
            return;
        }
        let version = discover_latest_version();
        assert!(!version.is_empty());
    }
}
