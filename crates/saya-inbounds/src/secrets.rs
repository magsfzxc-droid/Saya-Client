//! Persistent inbound secrets (`state/inbounds.json`).
//!
//! Keys/passwords are generated on first use and never logged. On Windows the
//! file ACL is restricted to the current user (`icacls`, best effort); DPAPI
//! encryption of the file content is scheduled for M6.

use std::fs;
use std::path::Path;

use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::shadowsocks::SsError;

/// Secrets for inbound VPN modes. Serialized to `state/inbounds.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InboundSecrets {
    /// Shadowsocks password (legacy AEAD methods derive the key from it).
    pub shadowsocks_password: String,
    /// WireGuard server private key (base64, 32 bytes).
    pub wireguard_private_key: String,
    /// WireGuard server public key (base64, 32 bytes).
    pub wireguard_public_key: String,
    /// Optional WireGuard pre-shared key (base64, 32 bytes).
    pub wireguard_preshared_key: String,
    /// WireGuard client private key for the exported config (base64).
    pub wireguard_client_private_key: String,
    /// WireGuard client public key (base64).
    pub wireguard_client_public_key: String,
}

fn generate_keypair() -> (String, String) {
    use boringtun::x25519::{PublicKey, StaticSecret};
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    (
        base64::engine::general_purpose::STANDARD.encode(secret.to_bytes()),
        base64::engine::general_purpose::STANDARD.encode(public.to_bytes()),
    )
}

/// Random 32-byte secret encoded as URL-safe base64 without padding.
pub fn generate_password() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Load `state/inbounds.json`, creating it with generated secrets when missing.
pub fn load_or_create_secrets(path: &Path) -> Result<InboundSecrets, SsError> {
    const DPAPI_PREFIX: &[u8] = b"SAYA-DPAPI-V1\n";
    let mut secrets = match fs::read(path) {
        Ok(raw) => {
            let bytes: Vec<u8> = if let Some(b64) = raw.strip_prefix(DPAPI_PREFIX) {
                let encoded = std::str::from_utf8(b64).unwrap_or("").trim();
                let blob = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .unwrap_or_default();
                saya_platform::unprotect(&blob).unwrap_or_default()
            } else {
                raw.clone()
            };
            let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
            serde_json::from_slice::<InboundSecrets>(bytes).unwrap_or_default()
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => InboundSecrets::default(),
        Err(err) => return Err(SsError::Io(err)),
    };
    let mut changed = false;
    if secrets.shadowsocks_password.is_empty() {
        secrets.shadowsocks_password = generate_password();
        changed = true;
    }
    if secrets.wireguard_private_key.is_empty()
        || secrets.wireguard_public_key.is_empty()
        || secrets.wireguard_preshared_key.is_empty()
        || secrets.wireguard_client_private_key.is_empty()
        || secrets.wireguard_client_public_key.is_empty()
    {
        let (server_priv, server_pub) = generate_keypair();
        let (client_priv, client_pub) = generate_keypair();
        secrets.wireguard_private_key = server_priv;
        secrets.wireguard_public_key = server_pub;
        secrets.wireguard_client_private_key = client_priv;
        secrets.wireguard_client_public_key = client_pub;
        if secrets.wireguard_preshared_key.is_empty() {
            let mut psk = [0u8; 32];
            OsRng.fill_bytes(&mut psk);
            secrets.wireguard_preshared_key = base64::engine::general_purpose::STANDARD.encode(psk);
        }
        changed = true;
    }
    if changed || !path.exists() {
        save_secrets(path, &secrets)?;
    }
    Ok(secrets)
}

/// Atomically write the secrets file and restrict its ACL on Windows.
pub fn save_secrets(path: &Path, secrets: &InboundSecrets) -> Result<(), SsError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(secrets)
        .map_err(|err| SsError::Protocol(format!("secrets serialization failed: {err}")))?;
    #[cfg(windows)]
    let bytes = {
        let blob = saya_platform::protect(&json)
            .map_err(|err| SsError::Protocol(format!("DPAPI protect failed: {err}")))?;
        let mut out = b"SAYA-DPAPI-V1\n".to_vec();
        out.extend_from_slice(
            base64::engine::general_purpose::STANDARD
                .encode(&blob)
                .as_bytes(),
        );
        out.push(b'\n');
        out
    };
    #[cfg(not(windows))]
    let bytes = json;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &bytes)?;
    fs::rename(&tmp, path)?;
    restrict_file_acl(path);
    Ok(())
}

#[cfg(windows)]
fn restrict_file_acl(path: &Path) {
    use std::os::windows::process::CommandExt;
    let Some(user) = std::env::var("USERNAME").ok().filter(|v| !v.is_empty()) else {
        return;
    };
    let mut cmd = std::process::Command::new("icacls");
    cmd.arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("{user}:F")])
        .creation_flags(0x0800_0000);
    let _ = cmd.output();
}

#[cfg(not(windows))]
fn restrict_file_acl(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_missing_secrets_and_reloads_the_same_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("inbounds.json");
        let first = load_or_create_secrets(&path).unwrap();
        assert!(first.shadowsocks_password.len() >= 32);
        let second = load_or_create_secrets(&path).unwrap();
        assert_eq!(first.shadowsocks_password, second.shadowsocks_password);
        assert_ne!(generate_password(), generate_password());
    }

    #[test]
    fn tolerates_corrupt_secret_file_by_regenerating() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inbounds.json");
        std::fs::write(&path, b"not json").unwrap();
        let secrets = load_or_create_secrets(&path).unwrap();
        assert!(!secrets.shadowsocks_password.is_empty());
    }
}
