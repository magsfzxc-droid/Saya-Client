//! Wintun adapter and packet device.
//!
//! Wintun is the official layer-3 TUN driver used on Windows. Its signed DLL
//! is loaded dynamically at runtime (see `assets/wintun/` and the fetch script)
//! so the build does not depend on the driver being present.
//!
//! All unsafe code stays in this module; the pure helpers (DLL lookup, GUID
//! derivation, prefix→mask) are unit-tested on every platform.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::PlatformError;

/// Wintun ring buffer capacity (must be a multiple of 64 KiB, ≤ 64 MiB).
pub const SESSION_CAPACITY: u32 = 0x40_0000;

/// Environment variable overriding the `wintun.dll` location.
pub const ENV_WINTUN_DLL: &str = "SAYA_WINTUN_DLL";

/// Abstract packet device read/written by the netstack.
pub trait TunDevice: Send {
    /// Receive one IP packet, waiting up to `timeout`.
    fn read_packet(&self, timeout: Duration) -> Option<Vec<u8>>;
    /// Send one IP packet; returns `false` when it could not be queued.
    fn write_packet(&self, packet: &[u8]) -> bool;
    /// Adapter name.
    fn name(&self) -> &str;
}

/// Candidate locations for `wintun.dll`, in priority order.
pub fn wintun_dll_candidates(
    exe_dir: Option<&Path>,
    saya_bin: Option<&Path>,
    system32: Option<&Path>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = exe_dir {
        candidates.push(dir.join("wintun.dll"));
        candidates.push(
            dir.join("assets")
                .join("wintun")
                .join("amd64")
                .join("wintun.dll"),
        );
        candidates.push(dir.join("assets").join("wintun").join("wintun.dll"));
        candidates.push(dir.join("wintun").join("wintun.dll"));
    }
    if let Some(bin) = saya_bin {
        candidates.push(bin.join("wintun.dll"));
    }
    if let Some(system) = system32 {
        candidates.push(system.join("wintun.dll"));
    }
    candidates
}

/// First existing candidate path.
pub fn find_wintun_dll(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|path| path.is_file()).cloned()
}

/// Resolve `wintun.dll` from an explicit override (`SAYA_WINTUN_DLL`) or the
/// standard candidate locations.
pub fn locate_wintun_dll(
    env_override: Option<&Path>,
    exe_dir: Option<&Path>,
    saya_bin: Option<&Path>,
    system32: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = env_override.filter(|path| path.is_file()) {
        return Some(path.to_path_buf());
    }
    find_wintun_dll(&wintun_dll_candidates(exe_dir, saya_bin, system32))
}

/// Runtime variant of [`locate_wintun_dll`] reading `SAYA_WINTUN_DLL` and
/// well-known directories from the environment.
pub fn locate_wintun_runtime(saya_bin: Option<&Path>) -> Option<PathBuf> {
    let env_override = std::env::var_os(ENV_WINTUN_DLL).map(PathBuf::from);
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf));
    let cwd = std::env::current_dir().ok();
    let system_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from);
    let system32 = system_root.as_ref().map(|root| root.join("System32"));

    if let Some(path) = locate_wintun_dll(
        env_override.as_deref(),
        exe_dir.as_deref(),
        saya_bin,
        system32.as_deref(),
    ) {
        return Some(path);
    }
    // When running from the workspace root (`cargo run`), the fetched DLL sits
    // under `assets/wintun/amd64/`.
    let relative = Path::new("assets")
        .join("wintun")
        .join("amd64")
        .join("wintun.dll");
    for base in [cwd.as_deref(), exe_dir.as_deref()].into_iter().flatten() {
        let candidate = base.join(&relative);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Deterministic 16-byte identifier for an adapter name (FNV-1a based).
///
/// A stable GUID lets Windows reuse the same adapter (and its settings) across
/// runs instead of creating a new one every start.
pub fn adapter_guid(name: &str) -> [u8; 16] {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut second: u64 = hash ^ 0x9e37_79b9_7f4a_7c15;
    second = second.rotate_left(17) ^ 0xbf58_476d_1ce4_e5b9;
    let mut guid = [0u8; 16];
    guid[..8].copy_from_slice(&hash.to_be_bytes());
    guid[8..].copy_from_slice(&second.to_be_bytes());
    guid
}

/// Convert an IPv4 prefix length to a dotted netmask.
pub fn prefix_to_mask(prefix: u8) -> Option<String> {
    if prefix > 32 {
        return None;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Some(format!(
        "{}.{}.{}.{}",
        (mask >> 24) & 0xFF,
        (mask >> 16) & 0xFF,
        (mask >> 8) & 0xFF,
        mask & 0xFF
    ))
}

/// Configure the adapter address and MTU with `netsh`.
pub fn configure_adapter(
    name: &str,
    address: &str,
    mask: &str,
    mtu: u32,
) -> Result<(), PlatformError> {
    #[cfg(windows)]
    {
        run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={name}"),
            "static",
            address,
            mask,
        ])?;
        run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &format!("name={name}"),
            &format!("mtu={mtu}"),
            "store=persistent",
        ])?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::configure_link(name, address, mask, mtu)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (name, address, mask, mtu);
        Err(PlatformError::Unsupported(
            "TUN adapter configuration is not supported on this platform".into(),
        ))
    }
}

#[cfg(windows)]
fn run_netsh(args: &[&str]) -> Result<(), PlatformError> {
    let mut cmd = std::process::Command::new("netsh");
    cmd.args(args);
    crate::process::configure_hidden(&mut cmd);
    let status = cmd.status().map_err(PlatformError::Io)?;
    if status.success() {
        Ok(())
    } else {
        Err(PlatformError::Other(format!(
            "netsh {} failed with {status}",
            args.join(" ")
        )))
    }
}

// -------------------------------------------------------------------- Wintun

#[cfg(windows)]
mod imp {
    use std::path::Path;
    use std::time::Duration;

    use core::ffi::c_void;

    use libloading::Library;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    use super::{TunDevice, SESSION_CAPACITY};
    use crate::error::PlatformError;

    type CreateAdapterFn =
        unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> *mut c_void;
    type CloseAdapterFn = unsafe extern "system" fn(*mut c_void);
    type StartSessionFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
    type EndSessionFn = unsafe extern "system" fn(*mut c_void);
    type GetReadWaitEventFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    type ReceivePacketFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8;
    type ReleaseReceivePacketFn = unsafe extern "system" fn(*mut c_void, *const u8);
    type AllocateSendPacketFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
    type SendPacketFn = unsafe extern "system" fn(*mut c_void, *const u8);
    type GetAdapterLuidFn = unsafe extern "system" fn(*mut c_void, *mut u64);

    fn to_wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn guid_from_bytes(bytes: [u8; 16]) -> GUID {
        GUID {
            data1: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            data2: u16::from_be_bytes([bytes[4], bytes[5]]),
            data3: u16::from_be_bytes([bytes[6], bytes[7]]),
            data4: [
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ],
        }
    }

    /// Loaded `wintun.dll` with the function pointers we use.
    pub struct WintunApi {
        _library: Library,
        create_adapter: CreateAdapterFn,
        close_adapter: CloseAdapterFn,
        start_session: StartSessionFn,
        end_session: EndSessionFn,
        get_read_wait_event: GetReadWaitEventFn,
        receive_packet: ReceivePacketFn,
        release_receive_packet: ReleaseReceivePacketFn,
        allocate_send_packet: AllocateSendPacketFn,
        send_packet: SendPacketFn,
        #[allow(dead_code)]
        get_adapter_luid: GetAdapterLuidFn,
    }

    impl WintunApi {
        /// Load `wintun.dll` from `path` and resolve the required symbols.
        pub fn load(path: &Path) -> Result<Self, PlatformError> {
            unsafe {
                let library = Library::new(path).map_err(|err| {
                    PlatformError::Other(format!("wintun.dll load failed: {err}"))
                })?;
                macro_rules! sym {
                    ($name:literal, $ty:ty) => {{
                        *library.get::<$ty>($name).map_err(|err| {
                            PlatformError::Other(format!(
                                "wintun symbol {} missing: {err}",
                                String::from_utf8_lossy(&$name[..$name.len() - 1])
                            ))
                        })?
                    }};
                }
                Ok(Self {
                    create_adapter: sym!(b"WintunCreateAdapter\0", CreateAdapterFn),
                    close_adapter: sym!(b"WintunCloseAdapter\0", CloseAdapterFn),
                    start_session: sym!(b"WintunStartSession\0", StartSessionFn),
                    end_session: sym!(b"WintunEndSession\0", EndSessionFn),
                    get_read_wait_event: sym!(b"WintunGetReadWaitEvent\0", GetReadWaitEventFn),
                    receive_packet: sym!(b"WintunReceivePacket\0", ReceivePacketFn),
                    release_receive_packet: sym!(
                        b"WintunReleaseReceivePacket\0",
                        ReleaseReceivePacketFn
                    ),
                    allocate_send_packet: sym!(b"WintunAllocateSendPacket\0", AllocateSendPacketFn),
                    send_packet: sym!(b"WintunSendPacket\0", SendPacketFn),
                    get_adapter_luid: sym!(b"WintunGetAdapterLUID\0", GetAdapterLuidFn),
                    _library: library,
                })
            }
        }
    }

    /// A live Wintun adapter with an open session.
    pub struct WintunAdapter {
        api: WintunApi,
        adapter: *mut c_void,
        session: *mut c_void,
        name: String,
    }

    // The Wintun handles are only ever used from the single thread that owns
    // the device; moving that ownership between threads is safe.
    unsafe impl Send for WintunAdapter {}

    impl WintunAdapter {
        /// Create (or reuse) the adapter and open a session.
        pub fn open(name: &str, dll: &Path) -> Result<Self, PlatformError> {
            let api = WintunApi::load(dll)?;
            let name_w = to_wide(name);
            let tunnel_w = to_wide("Saya");
            let guid = guid_from_bytes(super::adapter_guid(name));
            unsafe {
                let adapter = (api.create_adapter)(name_w.as_ptr(), tunnel_w.as_ptr(), &guid);
                if adapter.is_null() {
                    return Err(last_error("WintunCreateAdapter"));
                }
                let session = (api.start_session)(adapter, SESSION_CAPACITY);
                if session.is_null() {
                    (api.close_adapter)(adapter);
                    return Err(last_error("WintunStartSession"));
                }
                Ok(Self {
                    api,
                    adapter,
                    session,
                    name: name.to_owned(),
                })
            }
        }
    }

    impl Drop for WintunAdapter {
        fn drop(&mut self) {
            unsafe {
                if !self.session.is_null() {
                    (self.api.end_session)(self.session);
                }
                if !self.adapter.is_null() {
                    (self.api.close_adapter)(self.adapter);
                }
            }
        }
    }

    impl TunDevice for WintunAdapter {
        fn read_packet(&self, timeout: Duration) -> Option<Vec<u8>> {
            unsafe {
                let event = (self.api.get_read_wait_event)(self.session);
                if event.is_null() {
                    return None;
                }
                let millis = timeout.as_millis().min(u32::MAX as u128) as u32;
                if WaitForSingleObject(event, millis) != WAIT_OBJECT_0 {
                    return None;
                }
                let mut size: u32 = 0;
                let packet = (self.api.receive_packet)(self.session, &mut size);
                if packet.is_null() || size == 0 {
                    return None;
                }
                let data = std::slice::from_raw_parts(packet, size as usize).to_vec();
                (self.api.release_receive_packet)(self.session, packet);
                Some(data)
            }
        }

        fn write_packet(&self, packet: &[u8]) -> bool {
            if packet.is_empty() || packet.len() > u32::MAX as usize {
                return false;
            }
            unsafe {
                let ptr = (self.api.allocate_send_packet)(self.session, packet.len() as u32);
                if ptr.is_null() {
                    return false;
                }
                std::ptr::copy_nonoverlapping(packet.as_ptr(), ptr, packet.len());
                (self.api.send_packet)(self.session, ptr);
                true
            }
        }

        fn name(&self) -> &str {
            &self.name
        }
    }

    fn last_error(what: &str) -> PlatformError {
        PlatformError::Other(format!(
            "{what} failed: {}",
            std::io::Error::last_os_error()
        ))
    }

    /// Locate `wintun.dll` at runtime and open the Saya adapter with a session.
    pub fn open_wintun_adapter(
        name: &str,
        saya_bin: Option<&Path>,
    ) -> Result<super::WintunAdapter, PlatformError> {
        let dll = super::locate_wintun_runtime(saya_bin).ok_or_else(|| {
            PlatformError::Other(
                "wintun.dll не найден: выполните scripts/fetch-wintun.ps1 или задайте SAYA_WINTUN_DLL"
                    .into(),
            )
        })?;
        super::WintunAdapter::open(name, &dll)
    }
}

#[cfg(windows)]
pub use imp::{open_wintun_adapter, WintunAdapter, WintunApi};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dll_candidates_order_and_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("exe");
        let bin = dir.path().join("bin");
        let sys = dir.path().join("sys");
        let candidates = wintun_dll_candidates(Some(&exe), Some(&bin), Some(&sys));
        assert_eq!(candidates[0], exe.join("wintun.dll"));
        assert!(candidates
            .iter()
            .any(|p| p.ends_with("assets/wintun/amd64/wintun.dll")));
        assert!(candidates
            .iter()
            .any(|p| p.ends_with("assets\\wintun\\wintun.dll")
                || p.ends_with("assets/wintun/wintun.dll")));
        assert_eq!(candidates.last().unwrap(), &sys.join("wintun.dll"));

        assert!(find_wintun_dll(&candidates).is_none());
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("wintun.dll"), b"stub").unwrap();
        assert_eq!(
            find_wintun_dll(&candidates).unwrap(),
            bin.join("wintun.dll")
        );
    }

    #[test]
    fn locate_wintun_prefers_existing_env_override() {
        let dir = tempfile::tempdir().unwrap();
        let override_path = dir.path().join("custom-wintun.dll");
        std::fs::write(&override_path, b"dll").unwrap();
        let exe = dir.path().join("exe");
        std::fs::create_dir_all(&exe).unwrap();
        std::fs::write(exe.join("wintun.dll"), b"exe").unwrap();

        let found = locate_wintun_dll(Some(&override_path), Some(&exe), None, None).unwrap();
        assert_eq!(found, override_path);
        // A missing override falls through to the exe directory candidate.
        let missing = dir.path().join("missing.dll");
        let found = locate_wintun_dll(Some(&missing), Some(&exe), None, None).unwrap();
        assert_eq!(found, exe.join("wintun.dll"));
        // Without any DLL present the lookup returns None.
        assert!(locate_wintun_dll(None, Some(&dir.path().join("empty")), None, None).is_none());
    }

    #[test]
    fn adapter_guid_is_stable_and_name_dependent() {
        let a = adapter_guid("Saya");
        let b = adapter_guid("Saya");
        let c = adapter_guid("Other");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, [0u8; 16]);
    }

    #[test]
    fn prefix_to_mask_matches_expected() {
        assert_eq!(prefix_to_mask(24).unwrap(), "255.255.255.0");
        assert_eq!(prefix_to_mask(16).unwrap(), "255.255.0.0");
        assert_eq!(prefix_to_mask(0).unwrap(), "0.0.0.0");
        assert_eq!(prefix_to_mask(32).unwrap(), "255.255.255.255");
        assert_eq!(prefix_to_mask(15).unwrap(), "255.254.0.0");
        assert!(prefix_to_mask(33).is_none());
    }

    struct MockTun {
        queue: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
        sent: std::sync::Mutex<Vec<Vec<u8>>>,
        name: String,
    }

    impl TunDevice for MockTun {
        fn read_packet(&self, _timeout: Duration) -> Option<Vec<u8>> {
            self.queue.lock().unwrap().pop_front()
        }
        fn write_packet(&self, packet: &[u8]) -> bool {
            self.sent.lock().unwrap().push(packet.to_vec());
            true
        }
        fn name(&self) -> &str {
            &self.name
        }
    }

    #[test]
    fn mock_device_implements_the_trait() {
        let device = MockTun {
            queue: std::sync::Mutex::new([vec![1u8, 2, 3]].into_iter().collect()),
            sent: std::sync::Mutex::new(Vec::new()),
            name: "Saya".into(),
        };
        assert_eq!(device.name(), "Saya");
        assert_eq!(
            device.read_packet(Duration::from_millis(0)),
            Some(vec![1, 2, 3])
        );
        assert_eq!(device.read_packet(Duration::from_millis(0)), None);
        assert!(device.write_packet(&[9, 8]));
        assert_eq!(*device.sent.lock().unwrap(), vec![vec![9, 8]]);
    }
}
