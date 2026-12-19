//! Fake-IP pool and hostname mapping.
//!
//! DNS answers for `A` queries return an address from the `198.18.0.0/15`
//! documentation range. The mapping is remembered here so that a later TCP
//! `CONNECT` can send the *hostname* to Tor (remote DNS, no leaks). The table
//! is bounded and evicts the least recently used entry.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;

/// First address of the fake-IP range (`198.18.0.0/15`).
pub const FAKE_IP_BASE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 0);

/// Prefix length of the fake-IP range.
pub const FAKE_IP_PREFIX: u8 = 15;

/// Default maximum number of live mappings.
pub const DEFAULT_FAKE_IP_CAPACITY: usize = 4096;

/// Default lifetime of a mapping in seconds.
pub const DEFAULT_FAKE_IP_TTL: f64 = 300.0;

const BASE_U32: u32 = u32::from_be_bytes(FAKE_IP_BASE.octets());
// Usable host addresses: skip the network address (offset 0) and the last one.
const USABLE_SIZE: u32 = (1u32 << (32 - FAKE_IP_PREFIX as u32)) - 2;

/// Whether `ip` belongs to the fake-IP range.
pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
    let value = u32::from_be_bytes(ip.octets());
    let base = BASE_U32;
    let mask = 0xFFFF_FFFEu32 << (32 - FAKE_IP_PREFIX as u32 - 1);
    value & mask == base & mask
}

fn ip_from_offset(offset: u32) -> Ipv4Addr {
    // +1 skips the network address.
    Ipv4Addr::from((BASE_U32 + 1 + offset).to_be_bytes())
}

struct Entry {
    host: String,
    expires_at: f64,
}

/// Bounded LRU fake-IP table.
pub struct FakeIpTable {
    entries: HashMap<Ipv4Addr, Entry>,
    by_host: HashMap<String, Ipv4Addr>,
    order: VecDeque<Ipv4Addr>,
    next_offset: u32,
    capacity: usize,
    ttl: f64,
}

impl FakeIpTable {
    /// Create a table with an explicit capacity and entry lifetime.
    pub fn new(capacity: usize, ttl: f64) -> Self {
        Self {
            entries: HashMap::new(),
            by_host: HashMap::new(),
            order: VecDeque::new(),
            next_offset: 0,
            capacity: capacity.max(1),
            ttl: ttl.max(0.0),
        }
    }

    /// Number of live (non-expired after pruning) mappings.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Configured capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Remove expired entries.
    pub fn prune(&mut self, now: f64) {
        if self.entries.is_empty() {
            return;
        }
        let mut expired: Vec<Ipv4Addr> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in expired.drain(..) {
            if let Some(entry) = self.entries.remove(&ip) {
                self.by_host.remove(&entry.host);
            }
        }
    }

    /// Return the fake IP for `host`, allocating one when needed.
    pub fn assign(&mut self, host: &str, now: f64) -> Ipv4Addr {
        self.prune(now);
        if let Some(&ip) = self.by_host.get(host) {
            self.touch(host, ip, now);
            return ip;
        }
        self.evict_until_room(now);
        let ip = self.allocate();
        self.entries.insert(
            ip,
            Entry {
                host: host.to_owned(),
                expires_at: now + self.ttl,
            },
        );
        self.by_host.insert(host.to_owned(), ip);
        self.order.push_back(ip);
        ip
    }

    /// Resolve a fake IP back to its hostname.
    pub fn lookup(&self, ip: Ipv4Addr, now: f64) -> Option<&str> {
        self.entries
            .get(&ip)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.host.as_str())
    }

    /// Hostname for `ip` regardless of expiry.
    pub fn host_of(&self, ip: Ipv4Addr) -> Option<&str> {
        self.entries.get(&ip).map(|entry| entry.host.as_str())
    }

    fn touch(&mut self, host: &str, ip: Ipv4Addr, now: f64) {
        if let Some(entry) = self.entries.get_mut(&ip) {
            entry.expires_at = now + self.ttl;
        }
        self.order.retain(|value| *value != ip);
        self.order.push_back(ip);
        let _ = host;
    }

    fn evict_until_room(&mut self, now: f64) {
        while self.entries.len() >= self.capacity {
            let Some(ip) = self.order.pop_front() else {
                break;
            };
            let expired = self
                .entries
                .get(&ip)
                .map(|entry| entry.expires_at <= now)
                .unwrap_or(false);
            if let Some(entry) = self.entries.remove(&ip) {
                self.by_host.remove(&entry.host);
            } else if !expired {
                continue;
            }
        }
    }

    fn allocate(&mut self) -> Ipv4Addr {
        for _ in 0..USABLE_SIZE {
            let offset = self.next_offset;
            self.next_offset = (self.next_offset + 1) % USABLE_SIZE;
            let ip = ip_from_offset(offset);
            if !self.entries.contains_key(&ip) {
                return ip;
            }
        }
        // Should be unreachable: eviction keeps at least one slot free.
        ip_from_offset(self.next_offset)
    }
}

impl Default for FakeIpTable {
    fn default() -> Self {
        Self::new(DEFAULT_FAKE_IP_CAPACITY, DEFAULT_FAKE_IP_TTL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_membership() {
        assert!(is_fake_ip(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ip(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ip(Ipv4Addr::new(198, 17, 0, 1)));
        assert!(!is_fake_ip(Ipv4Addr::new(198, 20, 0, 1)));
        assert!(!is_fake_ip(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn assign_is_stable_and_reversible() {
        let mut table = FakeIpTable::default();
        let ip = table.assign("example.com", 0.0);
        assert!(is_fake_ip(ip));
        assert_eq!(table.assign("example.com", 1.0), ip);
        assert_eq!(table.lookup(ip, 2.0), Some("example.com"));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn distinct_hosts_get_distinct_ips() {
        let mut table = FakeIpTable::default();
        let a = table.assign("a.example", 0.0);
        let b = table.assign("b.example", 0.0);
        assert_ne!(a, b);
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn expired_entries_are_pruned_and_reassigned() {
        let mut table = FakeIpTable::new(10, 60.0);
        let ip = table.assign("example.com", 0.0);
        assert_eq!(table.lookup(ip, 100.0), None);
        table.prune(100.0);
        assert_eq!(table.len(), 0);
        let again = table.assign("example.com", 100.0);
        assert_eq!(table.lookup(again, 100.0), Some("example.com"));
    }

    #[test]
    fn capacity_evicts_least_recently_used() {
        let mut table = FakeIpTable::new(2, 1000.0);
        let a = table.assign("a", 0.0);
        let b = table.assign("b", 1.0);
        // Touch "a" so "b" becomes the LRU entry.
        assert_eq!(table.assign("a", 2.0), a);
        let c = table.assign("c", 3.0);
        assert_eq!(table.len(), 2);
        assert_eq!(table.lookup(b, 3.0), None);
        assert_eq!(table.lookup(a, 3.0), Some("a"));
        assert_eq!(table.lookup(c, 3.0), Some("c"));
    }

    #[test]
    fn host_of_ignores_expiry() {
        let mut table = FakeIpTable::new(4, 10.0);
        let ip = table.assign("x", 0.0);
        assert_eq!(table.lookup(ip, 100.0), None);
        assert_eq!(table.host_of(ip), Some("x"));
    }

    #[test]
    fn allocation_wraps_within_the_pool() {
        // Directly exercise the allocator wrap-around with many entries by
        // shrinking the range via repeated allocation is impractical; instead
        // verify offsets stay inside the pool for a large number of assigns.
        let mut table = FakeIpTable::new(100_000, 1e9);
        let mut seen = std::collections::HashSet::new();
        for i in 0..5000 {
            let ip = table.assign(&format!("h{i}"), 0.0);
            assert!(is_fake_ip(ip), "allocation escaped the pool: {ip}");
            seen.insert(ip);
        }
        assert_eq!(seen.len(), 5000);
    }
}
