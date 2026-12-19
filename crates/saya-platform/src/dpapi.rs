//! Windows DPAPI helpers for secrets at rest (`state/inbounds.json`).
//!
//! On non-Windows platforms the functions pass data through unchanged (Linux
//! file permissions 0600 are used instead).

use crate::error::PlatformError;

/// Encrypt `plaintext` for the current Windows user (DPAPI, no UI prompt).
#[cfg(windows)]
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: `input` points to a valid slice for the duration of the call;
    // DPAPI allocates `output.pbData`, freed below with LocalFree.
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(PlatformError::Other(format!(
            "DPAPI protect failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let result =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        windows_sys::Win32::Foundation::LocalFree(output.pbData.cast());
    }
    Ok(result)
}

/// Decrypt a DPAPI blob previously produced by [`protect`].
#[cfg(windows)]
pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: same contract as in `protect`; description pointer is null.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(PlatformError::Other(format!(
            "DPAPI unprotect failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let result =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        windows_sys::Win32::Foundation::LocalFree(output.pbData.cast());
    }
    Ok(result)
}

/// Non-Windows pass-through (file ACL 0600 is enforced by the caller).
#[cfg(not(windows))]
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    Ok(plaintext.to_vec())
}

/// Non-Windows pass-through.
#[cfg(not(windows))]
pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, PlatformError> {
    Ok(ciphertext.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_unprotect_roundtrip() {
        let data = b"secret shadowsocks password";
        let blob = protect(data).unwrap();
        #[cfg(windows)]
        assert_ne!(blob, data);
        assert_eq!(unprotect(&blob).unwrap(), data);
    }

    #[cfg(windows)]
    #[test]
    fn tampered_blob_fails() {
        let mut blob = protect(b"x").unwrap();
        blob[0] ^= 0xFF;
        assert!(unprotect(&blob).is_err());
    }
}
