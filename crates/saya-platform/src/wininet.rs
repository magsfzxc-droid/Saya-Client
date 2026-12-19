//! Windows system proxy (WinINET) management with backup and restore.
//!
//! The registry backend is abstracted behind [`RegistryBackend`] so backup,
//! restore and bypass-merging logic can be unit-tested without touching the
//! real `HKCU\...\Internet Settings` key.

use std::collections::BTreeMap;
use std::path::Path;

use saya_core::wininet_bypass;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::PlatformError;

/// Registry path under `HKEY_CURRENT_USER` holding WinINET settings.
pub const KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// Registry value names backed up and restored.
pub const VALUE_NAMES: [&str; 4] = [
    "ProxyEnable",
    "ProxyServer",
    "ProxyOverride",
    "AutoConfigURL",
];

/// Registry string type.
pub const REG_SZ: u32 = 1;
/// Registry expandable string type.
pub const REG_EXPAND_SZ: u32 = 2;
/// Registry 32-bit integer type.
pub const REG_DWORD: u32 = 4;

#[cfg(windows)]
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
#[cfg(windows)]
const INTERNET_OPTION_REFRESH: u32 = 37;

/// A single registry value in JSON-friendly form.
#[derive(Debug, Clone, PartialEq)]
pub struct RegistryValue {
    pub value: Value,
    pub value_type: u32,
}

impl RegistryValue {
    pub fn dword(value: u32) -> Self {
        Self {
            value: json!(value),
            value_type: REG_DWORD,
        }
    }

    pub fn sz(value: impl Into<String>) -> Self {
        Self {
            value: Value::String(value.into()),
            value_type: REG_SZ,
        }
    }
}

/// Backup entry for one registry value, matching the Python JSON format.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryValueSnapshot {
    #[serde(default)]
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<u32>,
}

/// Current Windows proxy parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySettings {
    pub enabled: bool,
    pub server: String,
    #[serde(rename = "override")]
    pub override_list: String,
    pub pac: String,
}

/// Minimal registry operations needed for proxy backup/restore.
pub trait RegistryBackend {
    fn read(&self, name: &str) -> Result<Option<RegistryValue>, PlatformError>;
    fn write(&self, name: &str, value: &RegistryValue) -> Result<(), PlatformError>;
    fn delete(&self, name: &str) -> Result<(), PlatformError>;
}

/// Real registry backend for `HKCU\Software\...\Internet Settings`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsRegistry;

impl RegistryBackend for WindowsRegistry {
    #[cfg(windows)]
    fn read(&self, name: &str) -> Result<Option<RegistryValue>, PlatformError> {
        windows_impl::read(name)
    }

    #[cfg(not(windows))]
    fn read(&self, _name: &str) -> Result<Option<RegistryValue>, PlatformError> {
        Err(PlatformError::Unsupported(
            "Windows registry is only available on Windows".into(),
        ))
    }

    #[cfg(windows)]
    fn write(&self, name: &str, value: &RegistryValue) -> Result<(), PlatformError> {
        windows_impl::write(name, value)
    }

    #[cfg(not(windows))]
    fn write(&self, _name: &str, _value: &RegistryValue) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "Windows registry is only available on Windows".into(),
        ))
    }

    #[cfg(windows)]
    fn delete(&self, name: &str) -> Result<(), PlatformError> {
        windows_impl::delete(name)
    }

    #[cfg(not(windows))]
    fn delete(&self, _name: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "Windows registry is only available on Windows".into(),
        ))
    }
}

/// Whether the system proxy integration is available on this platform.
///
/// On Linux this means GNOME's GSettings schema is reachable through the
/// `gsettings` tool.
pub fn is_supported() -> bool {
    #[cfg(windows)]
    {
        true
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::gsettings_available()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

fn json_to_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        other => other.to_string(),
    }
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|v| v != 0.0).unwrap_or(false),
        Value::String(text) => !text.is_empty(),
        _ => true,
    }
}

fn snapshot_of(value: Option<RegistryValue>) -> RegistryValueSnapshot {
    match value {
        Some(value) => RegistryValueSnapshot {
            exists: true,
            value: Some(value.value),
            value_type: Some(value.value_type),
        },
        None => RegistryValueSnapshot {
            exists: false,
            value: None,
            value_type: None,
        },
    }
}

fn read_all<B: RegistryBackend>(
    backend: &B,
) -> Result<BTreeMap<String, RegistryValueSnapshot>, PlatformError> {
    let mut result = BTreeMap::new();
    for name in VALUE_NAMES {
        result.insert(name.to_owned(), snapshot_of(backend.read(name)?));
    }
    Ok(result)
}

/// Read the current proxy parameters using an explicit backend.
pub fn get_current_with<B: RegistryBackend>(backend: &B) -> Result<ProxySettings, PlatformError> {
    let enable = backend.read("ProxyEnable")?;
    let server = backend.read("ProxyServer")?;
    let override_list = backend.read("ProxyOverride")?;
    let pac = backend.read("AutoConfigURL")?;
    Ok(ProxySettings {
        enabled: enable
            .as_ref()
            .map(|v| is_truthy(&v.value))
            .unwrap_or(false),
        server: server
            .as_ref()
            .map(|v| json_to_string(&v.value))
            .unwrap_or_default(),
        override_list: override_list
            .as_ref()
            .map(|v| json_to_string(&v.value))
            .unwrap_or_default(),
        pac: pac
            .as_ref()
            .map(|v| json_to_string(&v.value))
            .unwrap_or_default(),
    })
}

/// Read the current system proxy parameters (empty defaults when unavailable).
pub fn get_current() -> Result<ProxySettings, PlatformError> {
    #[cfg(windows)]
    {
        get_current_with(&WindowsRegistry)
    }
    #[cfg(target_os = "linux")]
    {
        if !crate::linux::gsettings_available() {
            return Ok(ProxySettings::default());
        }
        crate::linux::read_gsettings_proxy().map(|snapshot| snapshot.to_proxy_settings())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok(ProxySettings::default())
    }
}

/// Whether a proxy backup file exists.
pub fn has_backup(backup_file: &Path) -> bool {
    backup_file.is_file()
}

/// Parsed contents of a proxy backup file, if valid JSON object.
pub fn backup_info(backup_file: &Path) -> Option<Value> {
    if !backup_file.is_file() {
        return None;
    }
    let text = std::fs::read_to_string(backup_file).ok()?;
    let data: Value = serde_json::from_str(&text).ok()?;
    if data.is_object() {
        Some(data)
    } else {
        None
    }
}

/// Atomically write `bytes` to `backup_file` (temp file in the same directory
/// followed by a rename).
pub(crate) fn write_backup_bytes(backup_file: &Path, bytes: &[u8]) -> Result<(), PlatformError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let parent = backup_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".proxy-backup-{}-{}.tmp",
        std::process::id(),
        unique
    ));
    std::fs::write(&tmp, bytes)?;
    if let Err(err) = std::fs::rename(&tmp, backup_file) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

fn write_backup(
    backup_file: &Path,
    data: &BTreeMap<String, RegistryValueSnapshot>,
) -> Result<(), PlatformError> {
    let bytes =
        serde_json::to_vec_pretty(data).map_err(|err| PlatformError::Registry(err.to_string()))?;
    write_backup_bytes(backup_file, &bytes)
}

fn merged_bypass(existing: &str) -> String {
    let mut parts: Vec<String> = existing
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    for part in wininet_bypass().split(';') {
        if !part.is_empty() && !parts.iter().any(|p| p == part) {
            parts.push(part.to_owned());
        }
    }
    parts.join(";")
}

/// Enable the system proxy using an explicit backend.
///
/// Backs up the original registry values once (only if the backup file does
/// not exist yet), merges the existing bypass list with Russian/local
/// exclusions and removes `AutoConfigURL` while the proxy is active.
pub fn enable_with<B: RegistryBackend>(
    backend: &B,
    http_port: u16,
    socks_port: u16,
    backup_file: &Path,
    bypass: Option<&str>,
) -> Result<ProxySettings, PlatformError> {
    let bypass = match bypass {
        Some(custom) => custom.to_owned(),
        None => {
            let existing = match backend.read("ProxyOverride")? {
                Some(value) if is_truthy(&value.value) => json_to_string(&value.value),
                _ => String::new(),
            };
            merged_bypass(&existing)
        }
    };

    if !backup_file.is_file() {
        let original = read_all(backend)?;
        write_backup(backup_file, &original)?;
    }

    let proxy_server = format!(
        "http=127.0.0.1:{http_port};https=127.0.0.1:{http_port};socks=127.0.0.1:{socks_port}"
    );
    backend.write("ProxyEnable", &RegistryValue::dword(1))?;
    backend.write("ProxyServer", &RegistryValue::sz(proxy_server))?;
    backend.write("ProxyOverride", &RegistryValue::sz(bypass))?;
    // PAC script has priority over manual settings, remove it temporarily.
    backend.delete("AutoConfigURL")?;
    get_current_with(backend)
}

/// Restore proxy settings from a backup using an explicit backend.
///
/// Returns `Ok(false)` if the backup file is absent. Corrupt backups are
/// removed without touching the registry and return `Ok(true)`, matching the
/// Python reference. Per-value registry errors are ignored.
pub fn restore_with<B: RegistryBackend>(
    backend: &B,
    backup_file: &Path,
) -> Result<bool, PlatformError> {
    if !backup_file.is_file() {
        return Ok(false);
    }
    let backup: Option<Value> = std::fs::read_to_string(backup_file)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok());
    if let Some(Value::Object(obj)) = backup {
        for name in VALUE_NAMES {
            let item = obj.get(name).and_then(Value::as_object);
            let exists = item
                .and_then(|m| m.get("exists"))
                .map(is_truthy)
                .unwrap_or(false);
            if exists {
                let raw_type = item
                    .and_then(|m| m.get("type"))
                    .and_then(|v| {
                        v.as_u64()
                            .map(|n| n as u32)
                            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u32>().ok()))
                    })
                    .unwrap_or(REG_SZ);
                let value_type = if matches!(raw_type, REG_SZ | REG_EXPAND_SZ | REG_DWORD) {
                    raw_type
                } else {
                    REG_SZ
                };
                let value = item
                    .and_then(|m| m.get("value"))
                    .cloned()
                    .unwrap_or(Value::String(String::new()));
                let _ = backend.write(name, &RegistryValue { value, value_type });
            } else {
                let _ = backend.delete(name);
            }
        }
    }
    let _ = std::fs::remove_file(backup_file);
    Ok(true)
}

/// Restore stale proxy backup on startup using an explicit backend.
pub fn restore_stale_with<B: RegistryBackend>(backend: &B, backup_file: &Path) -> bool {
    if !has_backup(backup_file) {
        return false;
    }
    restore_with(backend, backup_file).unwrap_or(false)
}

#[cfg(windows)]
fn broadcast() {
    use windows_sys::Win32::Networking::WinInet::InternetSetOptionW;
    unsafe {
        InternetSetOptionW(
            std::ptr::null(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }
}

/// Enable the system proxy (WinINET registry on Windows, GNOME GSettings on
/// Linux).
pub fn enable_system_proxy(
    http_port: u16,
    socks_port: u16,
    backup_file: &Path,
    bypass: Option<&str>,
) -> Result<ProxySettings, PlatformError> {
    #[cfg(windows)]
    {
        let current = enable_with(&WindowsRegistry, http_port, socks_port, backup_file, bypass)?;
        broadcast();
        Ok(current)
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::enable_gsettings_proxy(http_port, socks_port, backup_file, bypass)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (http_port, socks_port, backup_file, bypass);
        Err(PlatformError::Unsupported(
            "system proxy is not supported on this platform".into(),
        ))
    }
}

/// Restore system proxy settings saved in `backup_file`.
///
/// Returns `true` when a backup was present and processing was attempted.
pub fn restore_system_proxy(backup_file: &Path) -> bool {
    #[cfg(windows)]
    {
        match restore_with(&WindowsRegistry, backup_file) {
            Ok(true) => {
                broadcast();
                true
            }
            _ => false,
        }
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::restore_gsettings_proxy(backup_file)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = backup_file;
        false
    }
}

/// Restore a leftover proxy backup from a previous crashed run.
pub fn restore_stale_proxy(backup_file: &Path) -> bool {
    if !is_supported() || !has_backup(backup_file) {
        return false;
    }
    restore_system_proxy(backup_file)
}

#[cfg(windows)]
mod windows_impl {
    use super::{PlatformError, RegistryValue, Value, KEY_PATH, REG_DWORD, REG_EXPAND_SZ, REG_SZ};
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE,
    };

    fn to_wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_key(write: bool) -> Result<HKEY, PlatformError> {
        let path = to_wide(KEY_PATH);
        let access = if write {
            KEY_READ | KEY_SET_VALUE
        } else {
            KEY_READ
        };
        let mut hkey: HKEY = std::ptr::null_mut();
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, access, &mut hkey) };
        if status != ERROR_SUCCESS {
            return Err(PlatformError::Registry(format!(
                "RegOpenKeyExW failed: {status}"
            )));
        }
        Ok(hkey)
    }

    fn decode_utf16(data: &[u8]) -> String {
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let mut text = String::from_utf16_lossy(&units);
        while text.ends_with('\0') {
            text.pop();
        }
        text
    }

    fn encode_utf16(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|unit| unit.to_le_bytes())
            .collect()
    }

    pub fn read(name: &str) -> Result<Option<RegistryValue>, PlatformError> {
        let hkey = open_key(false)?;
        let name_w = to_wide(name);
        let mut value_type: u32 = 0;
        let mut size: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            unsafe { RegCloseKey(hkey) };
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            unsafe { RegCloseKey(hkey) };
            return Err(PlatformError::Registry(format!(
                "RegQueryValueExW size query failed: {status}"
            )));
        }
        let mut data = vec![0u8; size as usize];
        let mut actual_size = size;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                data.as_mut_ptr(),
                &mut actual_size,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if status != ERROR_SUCCESS {
            return Err(PlatformError::Registry(format!(
                "RegQueryValueExW failed: {status}"
            )));
        }
        data.truncate(actual_size as usize);
        let (value_type, value) = match value_type {
            REG_DWORD => {
                let mut bytes = [0u8; 4];
                let n = data.len().min(4);
                bytes[..n].copy_from_slice(&data[..n]);
                (value_type, Value::from(u32::from_le_bytes(bytes)))
            }
            REG_SZ | REG_EXPAND_SZ => (value_type, Value::String(decode_utf16(&data))),
            _ => (REG_SZ, Value::String(decode_utf16(&data))),
        };
        Ok(Some(RegistryValue { value, value_type }))
    }

    fn encode_value(value: &RegistryValue) -> (u32, Vec<u8>) {
        match value.value_type {
            REG_DWORD => {
                let number = value
                    .value
                    .as_u64()
                    .map(|n| n as u32)
                    .or_else(|| value.value.as_i64().map(|n| n as u32))
                    .or_else(|| {
                        value
                            .value
                            .as_str()
                            .and_then(|s| s.trim().parse::<u32>().ok())
                    })
                    .unwrap_or(0);
                (REG_DWORD, number.to_le_bytes().to_vec())
            }
            REG_EXPAND_SZ => (REG_EXPAND_SZ, encode_utf16(&json_string(&value.value))),
            _ => (REG_SZ, encode_utf16(&json_string(&value.value))),
        }
    }

    fn json_string(value: &Value) -> String {
        match value {
            Value::String(text) => text.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        }
    }

    pub fn write(name: &str, value: &RegistryValue) -> Result<(), PlatformError> {
        let hkey = open_key(true)?;
        let name_w = to_wide(name);
        let (value_type, bytes) = encode_value(value);
        let status = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                value_type,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if status != ERROR_SUCCESS {
            return Err(PlatformError::Registry(format!(
                "RegSetValueExW failed: {status}"
            )));
        }
        Ok(())
    }

    pub fn delete(name: &str) -> Result<(), PlatformError> {
        let hkey = open_key(true)?;
        let name_w = to_wide(name);
        let status = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
        unsafe { RegCloseKey(hkey) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(PlatformError::Registry(format!(
                "RegDeleteValueW failed: {status}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct MockRegistry {
        values: RefCell<BTreeMap<String, RegistryValue>>,
    }

    impl MockRegistry {
        fn with(entries: &[(&str, RegistryValue)]) -> Self {
            let mut map = BTreeMap::new();
            for (name, value) in entries {
                map.insert((*name).to_owned(), value.clone());
            }
            Self {
                values: RefCell::new(map),
            }
        }

        fn get(&self, name: &str) -> Option<RegistryValue> {
            self.values.borrow().get(name).cloned()
        }
    }

    impl RegistryBackend for MockRegistry {
        fn read(&self, name: &str) -> Result<Option<RegistryValue>, PlatformError> {
            Ok(self.values.borrow().get(name).cloned())
        }

        fn write(&self, name: &str, value: &RegistryValue) -> Result<(), PlatformError> {
            self.values
                .borrow_mut()
                .insert(name.to_owned(), value.clone());
            Ok(())
        }

        fn delete(&self, name: &str) -> Result<(), PlatformError> {
            self.values.borrow_mut().remove(name);
            Ok(())
        }
    }

    #[test]
    fn snapshot_json_matches_python_backup_format() {
        let missing = RegistryValueSnapshot {
            exists: false,
            value: None,
            value_type: None,
        };
        assert_eq!(
            serde_json::to_value(&missing).unwrap(),
            json!({"exists": false})
        );
        let present = RegistryValueSnapshot {
            exists: true,
            value: Some(json!("hello")),
            value_type: Some(REG_SZ),
        };
        assert_eq!(
            serde_json::to_value(&present).unwrap(),
            json!({"exists": true, "value": "hello", "type": 1})
        );
        let parsed: RegistryValueSnapshot =
            serde_json::from_value(json!({"exists": false})).unwrap();
        assert!(!parsed.exists);
        assert_eq!(parsed.value, None);
    }

    #[test]
    fn get_current_reads_values_and_defaults() {
        let mock = MockRegistry::with(&[
            ("ProxyEnable", RegistryValue::dword(1)),
            ("ProxyServer", RegistryValue::sz("corp:3128")),
            ("ProxyOverride", RegistryValue::sz("localhost")),
            (
                "AutoConfigURL",
                RegistryValue::sz("http://pac.local/proxy.pac"),
            ),
        ]);
        let current = get_current_with(&mock).unwrap();
        assert!(current.enabled);
        assert_eq!(current.server, "corp:3128");
        assert_eq!(current.override_list, "localhost");
        assert_eq!(current.pac, "http://pac.local/proxy.pac");

        let empty = MockRegistry::default();
        assert_eq!(get_current_with(&empty).unwrap(), ProxySettings::default());
    }

    #[test]
    fn enable_backs_up_once_and_merges_bypass() {
        let tmp = tempfile::tempdir().unwrap();
        let backup = tmp.path().join("state").join("proxy_backup.json");
        let mock = MockRegistry::with(&[
            ("ProxyEnable", RegistryValue::dword(0)),
            ("ProxyServer", RegistryValue::sz("corp:3128")),
            ("ProxyOverride", RegistryValue::sz("localhost;corp.local")),
            (
                "AutoConfigURL",
                RegistryValue::sz("http://pac.local/proxy.pac"),
            ),
        ]);

        let current = enable_with(&mock, 9080, 9150, &backup, None).unwrap();
        assert!(current.enabled);
        assert_eq!(
            current.server,
            "http=127.0.0.1:9080;https=127.0.0.1:9080;socks=127.0.0.1:9150"
        );
        assert!(current.override_list.starts_with("localhost;corp.local;"));
        assert_eq!(
            current
                .override_list
                .split(';')
                .filter(|part| *part == "*.ru")
                .count(),
            1
        );
        assert!(current.override_list.contains("*.su"));
        assert_eq!(current.pac, "");
        assert!(has_backup(&backup));

        let raw_backup: Value =
            serde_json::from_str(&std::fs::read_to_string(&backup).unwrap()).unwrap();
        assert_eq!(
            raw_backup["ProxyEnable"],
            json!({"exists": true, "value": 0, "type": 4})
        );
        assert_eq!(
            raw_backup["ProxyServer"],
            json!({"exists": true, "value": "corp:3128", "type": 1})
        );
        assert_eq!(
            raw_backup["AutoConfigURL"],
            json!({"exists": true, "value": "http://pac.local/proxy.pac", "type": 1})
        );

        // Second enable must not overwrite the original backup and must not
        // duplicate bypass entries.
        let second = enable_with(&mock, 9081, 9152, &backup, None).unwrap();
        assert!(second.server.contains("9081"));
        assert_eq!(second.override_list, current.override_list);
        let raw_backup_again: Value =
            serde_json::from_str(&std::fs::read_to_string(&backup).unwrap()).unwrap();
        assert_eq!(raw_backup_again, raw_backup);

        let custom = enable_with(&mock, 9082, 9153, &backup, Some("only.local")).unwrap();
        assert_eq!(custom.override_list, "only.local");
        assert!(backup_info(&backup).unwrap().is_object());
    }

    #[test]
    fn restore_brings_back_original_values_and_deletes_added_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let backup = tmp.path().join("proxy_backup.json");
        let mock = MockRegistry::with(&[
            ("ProxyEnable", RegistryValue::dword(0)),
            ("ProxyServer", RegistryValue::sz("corp:3128")),
            ("ProxyOverride", RegistryValue::sz("localhost;corp.local")),
            (
                "AutoConfigURL",
                RegistryValue::sz("http://pac.local/proxy.pac"),
            ),
        ]);
        enable_with(&mock, 9080, 9150, &backup, None).unwrap();
        assert!(restore_with(&mock, &backup).unwrap());
        assert!(!backup.exists());
        assert_eq!(mock.get("ProxyEnable"), Some(RegistryValue::dword(0)));
        assert_eq!(
            mock.get("ProxyServer"),
            Some(RegistryValue::sz("corp:3128"))
        );
        assert_eq!(
            mock.get("ProxyOverride"),
            Some(RegistryValue::sz("localhost;corp.local"))
        );
        assert_eq!(
            mock.get("AutoConfigURL"),
            Some(RegistryValue::sz("http://pac.local/proxy.pac"))
        );

        // Missing backup -> Ok(false).
        assert!(!restore_with(&mock, &backup).unwrap());
        assert!(!restore_stale_with(&mock, &backup));

        // Values that did not exist originally are deleted on restore.
        let backup2 = tmp.path().join("proxy_backup2.json");
        let mock2 = MockRegistry::with(&[("ProxyEnable", RegistryValue::dword(1))]);
        enable_with(&mock2, 9080, 9150, &backup2, None).unwrap();
        assert!(restore_stale_with(&mock2, &backup2));
        assert_eq!(mock2.get("ProxyEnable"), Some(RegistryValue::dword(1)));
        assert_eq!(mock2.get("ProxyServer"), None);
        assert_eq!(mock2.get("ProxyOverride"), None);
        assert_eq!(mock2.get("AutoConfigURL"), None);
    }

    #[test]
    fn corrupt_backup_is_removed_without_registry_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let backup = tmp.path().join("proxy_backup.json");
        std::fs::write(&backup, b"not json").unwrap();
        let mock = MockRegistry::with(&[("ProxyServer", RegistryValue::sz("keep:1"))]);
        assert!(restore_with(&mock, &backup).unwrap());
        assert!(!backup.exists());
        assert_eq!(mock.get("ProxyServer"), Some(RegistryValue::sz("keep:1")));
        assert!(backup_info(&backup).is_none());
    }

    #[test]
    fn unsupported_platform_behavior_is_consistent() {
        if !is_supported() {
            assert_eq!(get_current().unwrap(), ProxySettings::default());
            assert!(!restore_system_proxy(Path::new("nonexistent.json")));
        }
    }
}
