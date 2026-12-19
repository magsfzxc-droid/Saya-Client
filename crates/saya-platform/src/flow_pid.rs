//! Mapping of local TCP/UDP endpoints to owning process IDs (Windows).
//!
//! Split tunneling needs to know which process owns a guest flow. On Windows
//! the connection tables from `iphlpapi.dll` are used:
//!
//! * `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` — TCP rows with local/
//!   remote addresses, ports, state and PID;
//! * `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` — UDP rows with local address,
//!   port and PID;
//! * `QueryFullProcessImageNameW` — full executable path for a PID (name match
//!   is derived from it).
//!
//! The pure byte parsers and PID selection logic are unit-tested with
//! synthetic tables; on Windows tests also verify real table lookups against
//! sockets opened by the test process.

use std::net::Ipv4Addr;

/// Owner of a local flow as seen in the OS connection tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowOwner {
    /// Process identifier.
    pub pid: u32,
    /// Full path to the executable, when the process can be queried.
    pub path: Option<String>,
    /// Executable file name derived from `path`.
    pub name: Option<String>,
}

impl FlowOwner {
    /// Build an owner record for `pid`, querying its image path.
    pub fn from_pid(pid: u32) -> Self {
        let path = process_image_path(pid);
        let name = path
            .as_deref()
            .and_then(file_name_from_path)
            .map(str::to_owned);
        Self { pid, path, name }
    }

    /// Constructor for tests / platforms with an already known path.
    pub fn with_path(pid: u32, path: Option<String>) -> Self {
        let name = path
            .as_deref()
            .and_then(file_name_from_path)
            .map(str::to_owned);
        Self { pid, path, name }
    }

    /// Human-readable label for events/logs (never a destination address).
    pub fn label(&self) -> String {
        if let Some(path) = self.path.as_deref() {
            return path.to_owned();
        }
        if let Some(name) = self.name.as_deref() {
            return name.to_owned();
        }
        format!("pid:{}", self.pid)
    }
}

fn file_name_from_path(path: &str) -> Option<&str> {
    let trimmed = path.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return None;
    }
    let name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    (!name.is_empty()).then_some(name)
}

/// One decoded TCP table row (`MIB_TCPROW_OWNER_PID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpOwnerRow {
    /// Local IPv4 address.
    pub local_addr: Ipv4Addr,
    /// Local port (host order).
    pub local_port: u16,
    /// Remote IPv4 address.
    pub remote_addr: Ipv4Addr,
    /// Remote port (host order).
    pub remote_port: u16,
    /// TCP state (`MIB_TCP_STATE`, 1..=12).
    pub state: u32,
    /// Owning process ID.
    pub pid: u32,
}

/// One decoded UDP table row (`MIB_UDPROW_OWNER_PID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpOwnerRow {
    /// Local IPv4 address.
    pub local_addr: Ipv4Addr,
    /// Local port (host order).
    pub local_port: u16,
    /// Owning process ID.
    pub pid: u32,
}

/// Decode a port stored in the Windows IP helper tables (network byte order in
/// the low 16 bits of a `u32`).
pub fn decode_port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

/// Decode an IPv4 address stored in network byte order in a `u32`.
pub fn decode_addr(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from_be(raw))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let chunk = bytes.get(offset..offset + 4)?;
    Some(u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}

/// Parse a raw `MIB_TCPTABLE_OWNER_PID` buffer.
pub fn parse_tcp_table(bytes: &[u8]) -> Vec<TcpOwnerRow> {
    let Some(count) = read_u32(bytes, 0) else {
        return Vec::new();
    };
    let count = count as usize;
    let mut rows = Vec::with_capacity(count.min(bytes.len() / 24));
    for index in 0..count {
        let base = 4 + index * 24;
        if base + 24 > bytes.len() {
            break;
        }
        let (
            Some(state),
            Some(local_addr),
            Some(local_port),
            Some(remote_addr),
            Some(remote_port),
            Some(pid),
        ) = (
            read_u32(bytes, base),
            read_u32(bytes, base + 4),
            read_u32(bytes, base + 8),
            read_u32(bytes, base + 12),
            read_u32(bytes, base + 16),
            read_u32(bytes, base + 20),
        )
        else {
            break;
        };
        rows.push(TcpOwnerRow {
            local_addr: decode_addr(local_addr),
            local_port: decode_port(local_port),
            remote_addr: decode_addr(remote_addr),
            remote_port: decode_port(remote_port),
            state,
            pid,
        });
    }
    rows
}

/// Parse a raw `MIB_UDPTABLE_OWNER_PID` buffer.
pub fn parse_udp_table(bytes: &[u8]) -> Vec<UdpOwnerRow> {
    let Some(count) = read_u32(bytes, 0) else {
        return Vec::new();
    };
    let count = count as usize;
    let mut rows = Vec::with_capacity(count.min(bytes.len() / 12));
    for index in 0..count {
        let base = 4 + index * 12;
        if base + 12 > bytes.len() {
            break;
        }
        let (Some(local_addr), Some(local_port), Some(pid)) = (
            read_u32(bytes, base),
            read_u32(bytes, base + 4),
            read_u32(bytes, base + 8),
        ) else {
            break;
        };
        rows.push(UdpOwnerRow {
            local_addr: decode_addr(local_addr),
            local_port: decode_port(local_port),
            pid,
        });
    }
    rows
}

fn tcp_state_is_active(state: u32) -> bool {
    // SYN_SENT=3 ..= CLOSED? Windows MIB_TCP_STATE: ESTABLISHED=5,
    // SYN_SENT=3, SYN_RCVD=4, FIN_WAIT1/2=6/7, CLOSE_WAIT=8, CLOSING=9,
    // LAST_ACK=10. TIME_WAIT=11 and CLOSED=1 are stale for attribution.
    matches!(state, 3..=10)
}

/// Pick the owning PID for a TCP flow from decoded rows.
///
/// Preference: exact 4-tuple in an active state, then exact 4-tuple, then
/// matching local endpoint (including a wildcard `0.0.0.0` bind), active
/// states first.
pub fn select_tcp_pid(
    rows: &[TcpOwnerRow],
    local_addr: Ipv4Addr,
    local_port: u16,
    remote_addr: Ipv4Addr,
    remote_port: u16,
) -> Option<u32> {
    let usable = |row: &&TcpOwnerRow| row.pid != 0;
    let exact = |row: &&TcpOwnerRow| {
        row.local_addr == local_addr
            && row.local_port == local_port
            && row.remote_addr == remote_addr
            && row.remote_port == remote_port
    };
    if let Some(row) = rows
        .iter()
        .filter(usable)
        .filter(exact)
        .filter(|row| tcp_state_is_active(row.state))
        .min_by_key(|row| row.pid)
    {
        return Some(row.pid);
    }
    if let Some(row) = rows.iter().filter(usable).find(|row| exact(row)) {
        return Some(row.pid);
    }

    let local_only = |row: &&TcpOwnerRow| {
        row.local_port == local_port
            && (row.local_addr == local_addr || row.local_addr.is_unspecified())
    };
    if let Some(row) = rows
        .iter()
        .filter(usable)
        .filter(local_only)
        .filter(|row| tcp_state_is_active(row.state))
        .min_by_key(|row| row.pid)
    {
        return Some(row.pid);
    }
    rows.iter()
        .filter(usable)
        .find(|row| local_only(row))
        .map(|row| row.pid)
}

/// Pick the owning PID for a UDP endpoint from decoded rows.
pub fn select_udp_pid(rows: &[UdpOwnerRow], local_addr: Ipv4Addr, local_port: u16) -> Option<u32> {
    rows.iter()
        .find(|row| row.pid != 0 && row.local_port == local_port && row.local_addr == local_addr)
        .map(|row| row.pid)
        .or_else(|| {
            rows.iter()
                .find(|row| {
                    row.pid != 0 && row.local_port == local_port && row.local_addr.is_unspecified()
                })
                .map(|row| row.pid)
        })
}

#[cfg(windows)]
mod imp {
    use super::*;

    const AF_INET: u32 = 2;

    fn tcp_table_bytes() -> Option<Vec<u8>> {
        use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL,
        };

        let mut size: u32 = 0;
        let status = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
            return None;
        }
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u32; (size as usize).div_ceil(4)];
        let status = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status != NO_ERROR {
            return None;
        }
        let bytes = unsafe {
            std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size as usize).to_vec()
        };
        Some(bytes)
    }

    fn udp_table_bytes() -> Option<Vec<u8>> {
        use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedUdpTable, UDP_TABLE_OWNER_PID,
        };

        let mut size: u32 = 0;
        let status = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
            return None;
        }
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u32; (size as usize).div_ceil(4)];
        let status = unsafe {
            GetExtendedUdpTable(
                buffer.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status != NO_ERROR {
            return None;
        }
        let bytes = unsafe {
            std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size as usize).to_vec()
        };
        Some(bytes)
    }

    /// Full image path for a PID (`None` for PID 0, dead or protected processes).
    pub fn process_image_path(pid: u32) -> Option<String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        if pid == 0 {
            return None;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok == 0 || len == 0 {
                return None;
            }
            buf.truncate(len as usize);
            Some(String::from_utf16_lossy(&buf))
        }
    }

    /// PID owning a TCP flow `local -> remote`.
    pub fn find_tcp_owner_pid(
        local_addr: Ipv4Addr,
        local_port: u16,
        remote_addr: Ipv4Addr,
        remote_port: u16,
    ) -> Option<u32> {
        let bytes = tcp_table_bytes()?;
        let rows = parse_tcp_table(&bytes);
        select_tcp_pid(&rows, local_addr, local_port, remote_addr, remote_port)
    }

    /// PID owning a UDP endpoint (used for DNS attribution/diagnostics).
    pub fn find_udp_owner_pid(local_addr: Ipv4Addr, local_port: u16) -> Option<u32> {
        let bytes = udp_table_bytes()?;
        let rows = parse_udp_table(&bytes);
        select_udp_pid(&rows, local_addr, local_port)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::linux::{parse_proc_net_table, select_proc_tcp_inode, ProcNetRow};

    /// Read `/proc/<pid>/exe` symlink.
    pub fn process_image_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|path| path.display().to_string())
    }

    /// Find the PID that owns a socket inode by scanning `/proc/<pid>/fd`.
    fn pid_for_inode(inode: u64) -> Option<u32> {
        if inode == 0 {
            return None;
        }
        let target = format!("socket:[{inode}]");
        let entries = std::fs::read_dir("/proc").ok()?;
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(link) = std::fs::read_link(fd.path()) {
                    if link.to_string_lossy() == target {
                        return Some(pid);
                    }
                }
            }
        }
        None
    }

    fn tcp_rows() -> Vec<ProcNetRow> {
        std::fs::read_to_string("/proc/net/tcp")
            .map(|text| parse_proc_net_table(&text))
            .unwrap_or_default()
    }

    fn udp_rows() -> Vec<ProcNetRow> {
        std::fs::read_to_string("/proc/net/udp")
            .map(|text| parse_proc_net_table(&text))
            .unwrap_or_default()
    }

    pub fn find_tcp_owner_pid(
        local_addr: Ipv4Addr,
        local_port: u16,
        remote_addr: Ipv4Addr,
        remote_port: u16,
    ) -> Option<u32> {
        let rows = tcp_rows();
        let inode = select_proc_tcp_inode(&rows, local_addr, local_port, remote_addr, remote_port)?;
        pid_for_inode(inode)
    }

    pub fn find_udp_owner_pid(local_addr: Ipv4Addr, local_port: u16) -> Option<u32> {
        let rows = udp_rows();
        let row = rows.iter().find(|row| {
            row.local_port == local_port
                && (row.local_addr == local_addr || row.local_addr.is_unspecified())
        })?;
        pid_for_inode(row.inode)
    }
}

#[cfg(all(not(windows), not(target_os = "linux")))]
mod imp {
    use super::*;

    /// Non-Windows/Linux stub.
    pub fn process_image_path(_pid: u32) -> Option<String> {
        None
    }

    /// Non-Windows/Linux stub.
    pub fn find_tcp_owner_pid(
        _local_addr: Ipv4Addr,
        _local_port: u16,
        _remote_addr: Ipv4Addr,
        _remote_port: u16,
    ) -> Option<u32> {
        None
    }

    /// Non-Windows/Linux stub.
    pub fn find_udp_owner_pid(_local_addr: Ipv4Addr, _local_port: u16) -> Option<u32> {
        None
    }
}

pub use imp::{find_tcp_owner_pid, find_udp_owner_pid, process_image_path};

/// Full owner record (PID + image path + file name) for a TCP flow.
pub fn lookup_tcp_owner(
    local_addr: Ipv4Addr,
    local_port: u16,
    remote_addr: Ipv4Addr,
    remote_port: u16,
) -> Option<FlowOwner> {
    find_tcp_owner_pid(local_addr, local_port, remote_addr, remote_port).map(FlowOwner::from_pid)
}

/// Full owner record (PID + image path + file name) for a UDP endpoint.
pub fn lookup_udp_owner(local_addr: Ipv4Addr, local_port: u16) -> Option<FlowOwner> {
    find_udp_owner_pid(local_addr, local_port).map(FlowOwner::from_pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_addr(ip: [u8; 4]) -> [u8; 4] {
        ip
    }

    fn raw_port(port: u16) -> [u8; 4] {
        let net = port.to_be_bytes();
        [net[0], net[1], 0, 0]
    }

    fn push_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_ne_bytes());
    }

    fn sample_tcp_table() -> Vec<u8> {
        let mut buf = Vec::new();
        push_u32(&mut buf, 2);
        for (state, local, lport, remote, rport, pid) in [
            (5u32, [10, 66, 0, 1], 40000u16, [1, 2, 3, 4], 80u16, 111u32),
            (11, [10, 66, 0, 1], 40001, [1, 2, 3, 4], 443, 222),
        ] {
            push_u32(&mut buf, state);
            buf.extend_from_slice(&raw_addr(local));
            buf.extend_from_slice(&raw_port(lport));
            buf.extend_from_slice(&raw_addr(remote));
            buf.extend_from_slice(&raw_port(rport));
            push_u32(&mut buf, pid);
        }
        buf
    }

    fn sample_udp_table() -> Vec<u8> {
        let mut buf = Vec::new();
        push_u32(&mut buf, 1);
        buf.extend_from_slice(&raw_addr([10, 66, 0, 1]));
        buf.extend_from_slice(&raw_port(55000));
        push_u32(&mut buf, 333);
        buf
    }

    #[test]
    fn synthetic_tcp_table_parses_addresses_ports_and_pids() {
        let rows = parse_tcp_table(&sample_tcp_table());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].local_addr, Ipv4Addr::new(10, 66, 0, 1));
        assert_eq!(rows[0].local_port, 40000);
        assert_eq!(rows[0].remote_addr, Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(rows[0].remote_port, 80);
        assert_eq!(rows[0].state, 5);
        assert_eq!(rows[0].pid, 111);
        assert_eq!(rows[1].pid, 222);

        let pid = select_tcp_pid(
            &rows,
            Ipv4Addr::new(10, 66, 0, 1),
            40000,
            Ipv4Addr::new(1, 2, 3, 4),
            80,
        );
        assert_eq!(pid, Some(111));
    }

    #[test]
    fn tcp_selection_prefers_active_exact_tuple_and_skips_zero_pid() {
        let rows = vec![
            TcpOwnerRow {
                local_addr: Ipv4Addr::new(10, 66, 0, 1),
                local_port: 50000,
                remote_addr: Ipv4Addr::new(9, 9, 9, 9),
                remote_port: 443,
                state: 11, // TIME_WAIT
                pid: 10,
            },
            TcpOwnerRow {
                local_addr: Ipv4Addr::new(10, 66, 0, 1),
                local_port: 50000,
                remote_addr: Ipv4Addr::new(9, 9, 9, 9),
                remote_port: 443,
                state: 5, // ESTABLISHED
                pid: 20,
            },
            TcpOwnerRow {
                local_addr: Ipv4Addr::new(10, 66, 0, 1),
                local_port: 50000,
                remote_addr: Ipv4Addr::new(9, 9, 9, 9),
                remote_port: 443,
                state: 5,
                pid: 0,
            },
        ];
        assert_eq!(
            select_tcp_pid(
                &rows,
                Ipv4Addr::new(10, 66, 0, 1),
                50000,
                Ipv4Addr::new(9, 9, 9, 9),
                443
            ),
            Some(20)
        );
    }

    #[test]
    fn tcp_selection_falls_back_to_local_endpoint_including_wildcard() {
        let rows = vec![TcpOwnerRow {
            local_addr: Ipv4Addr::UNSPECIFIED,
            local_port: 50001,
            remote_addr: Ipv4Addr::UNSPECIFIED,
            remote_port: 0,
            state: 5,
            pid: 77,
        }];
        assert_eq!(
            select_tcp_pid(
                &rows,
                Ipv4Addr::new(10, 66, 0, 1),
                50001,
                Ipv4Addr::new(1, 1, 1, 1),
                443
            ),
            Some(77)
        );
        // Port mismatch -> None.
        assert_eq!(
            select_tcp_pid(
                &rows,
                Ipv4Addr::new(10, 66, 0, 1),
                50002,
                Ipv4Addr::new(1, 1, 1, 1),
                443
            ),
            None
        );
    }

    #[test]
    fn synthetic_udp_table_parses_and_selects_owner() {
        let rows = parse_udp_table(&sample_udp_table());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].local_port, 55000);
        assert_eq!(rows[0].pid, 333);
        assert_eq!(
            select_udp_pid(&rows, Ipv4Addr::new(10, 66, 0, 1), 55000),
            Some(333)
        );
        assert_eq!(
            select_udp_pid(&rows, Ipv4Addr::new(10, 66, 0, 1), 55001),
            None
        );
    }

    #[test]
    fn parse_handles_truncated_and_empty_buffers() {
        assert!(parse_tcp_table(&[]).is_empty());
        assert!(parse_udp_table(&[]).is_empty());
        let mut truncated = sample_tcp_table();
        truncated.truncate(10);
        assert!(parse_tcp_table(&truncated).is_empty());
        let mut claimed_many = vec![0u8; 8];
        claimed_many[..4].copy_from_slice(&99u32.to_ne_bytes());
        assert!(parse_tcp_table(&claimed_many).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn real_tcp_and_udp_lookup_find_the_current_process() {
        use std::net::{TcpListener, TcpStream, UdpSocket};

        let pid = std::process::id();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let server_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(server_addr).unwrap();
        let client_addr = client.local_addr().unwrap();
        let client_ip = match client_addr.ip() {
            std::net::IpAddr::V4(ip) => ip,
            std::net::IpAddr::V6(_) => panic!("expected IPv4 loopback"),
        };
        let (_accepted, _) = listener.accept().unwrap();

        let owner = lookup_tcp_owner(
            client_ip,
            client_addr.port(),
            Ipv4Addr::new(127, 0, 0, 1),
            server_addr.port(),
        );
        let owner = owner.expect("own TCP connection must be attributed");
        assert_eq!(owner.pid, pid);
        assert!(owner.path.as_deref().is_some_and(|p| !p.is_empty()));

        let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let udp_port = socket.local_addr().unwrap().port();
        let udp_pid = find_udp_owner_pid(Ipv4Addr::new(127, 0, 0, 1), udp_port);
        assert_eq!(udp_pid, Some(pid));

        let image = process_image_path(pid).expect("own image path must be readable");
        assert!(image.to_ascii_lowercase().ends_with(".exe"), "{image}");
    }
}
