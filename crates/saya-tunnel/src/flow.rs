//! Flow table for tracked TCP/UDP connections, with idle timeouts and a global
//! connection limit.

use std::collections::HashMap;
use std::net::IpAddr;

/// Transport protocol of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    /// TCP flow.
    Tcp,
    /// UDP flow (only DNS is currently supported).
    Udp,
}

/// Connection 5-tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// Transport protocol.
    pub proto: Proto,
    /// Source address.
    pub src: IpAddr,
    /// Source port.
    pub src_port: u16,
    /// Destination address.
    pub dst: IpAddr,
    /// Destination port.
    pub dst_port: u16,
}

/// Lifecycle state of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowState {
    /// SYN seen / just created.
    New,
    /// Data relayed.
    Established,
    /// FIN seen, waiting for the peer.
    Closing,
    /// Fully closed.
    Closed,
}

/// A tracked flow.
#[derive(Debug, Clone)]
pub struct Flow {
    /// Connection tuple.
    pub key: FlowKey,
    /// Current state.
    pub state: FlowState,
    /// Creation time (monotonic seconds).
    pub created: f64,
    /// Last activity time (monotonic seconds).
    pub last_activity: f64,
    /// Original hostname when the destination was a fake IP.
    pub host: Option<String>,
}

/// Table limits.
#[derive(Debug, Clone, Copy)]
pub struct FlowLimits {
    /// Maximum number of concurrent flows.
    pub max_flows: usize,
    /// TCP idle timeout in seconds.
    pub tcp_idle: f64,
    /// UDP idle timeout in seconds.
    pub udp_idle: f64,
}

impl Default for FlowLimits {
    fn default() -> Self {
        Self {
            max_flows: 512,
            tcp_idle: 120.0,
            udp_idle: 30.0,
        }
    }
}

/// Flow-table errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowError {
    /// The global connection limit has been reached.
    AtCapacity,
}

/// Bounded table of active flows.
pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    limits: FlowLimits,
}

impl FlowTable {
    /// Create a table with the given limits.
    pub fn new(limits: FlowLimits) -> Self {
        Self {
            flows: HashMap::new(),
            limits,
        }
    }

    /// Number of tracked flows.
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Configured limits.
    pub fn limits(&self) -> FlowLimits {
        self.limits
    }

    /// Idle timeout for a protocol.
    pub fn idle_timeout(&self, proto: Proto) -> f64 {
        match proto {
            Proto::Tcp => self.limits.tcp_idle,
            Proto::Udp => self.limits.udp_idle,
        }
    }

    /// Open (or fetch) a flow, failing when the table is full.
    pub fn open(&mut self, key: FlowKey, now: f64) -> Result<&mut Flow, FlowError> {
        if !self.flows.contains_key(&key) && self.flows.len() >= self.limits.max_flows {
            return Err(FlowError::AtCapacity);
        }
        Ok(self.flows.entry(key).or_insert(Flow {
            key,
            state: FlowState::New,
            created: now,
            last_activity: now,
            host: None,
        }))
    }

    /// Immutable access to a flow.
    pub fn get(&self, key: &FlowKey) -> Option<&Flow> {
        self.flows.get(key)
    }

    /// Mutable access that also refreshes the activity timestamp.
    pub fn get_mut(&mut self, key: &FlowKey, now: f64) -> Option<&mut Flow> {
        let flow = self.flows.get_mut(key)?;
        flow.last_activity = now;
        Some(flow)
    }

    /// Refresh the activity timestamp without other changes.
    pub fn touch(&mut self, key: &FlowKey, now: f64) -> bool {
        match self.flows.get_mut(key) {
            Some(flow) => {
                flow.last_activity = now;
                true
            }
            None => false,
        }
    }

    /// Set the state of a flow.
    pub fn set_state(&mut self, key: &FlowKey, state: FlowState) -> bool {
        match self.flows.get_mut(key) {
            Some(flow) => {
                flow.state = state;
                true
            }
            None => false,
        }
    }

    /// Remove a flow.
    pub fn close(&mut self, key: &FlowKey) -> bool {
        self.flows.remove(key).is_some()
    }

    /// Remove flows idle for longer than their protocol timeout; returns the
    /// number removed.
    pub fn prune(&mut self, now: f64) -> usize {
        let tcp = self.limits.tcp_idle;
        let udp = self.limits.udp_idle;
        let before = self.flows.len();
        self.flows.retain(|_, flow| {
            let idle = match flow.key.proto {
                Proto::Tcp => tcp,
                Proto::Udp => udp,
            };
            now - flow.last_activity <= idle
        });
        before - self.flows.len()
    }
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new(FlowLimits::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(proto: Proto, src_port: u16, dst_port: u16) -> FlowKey {
        FlowKey {
            proto,
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port,
            dst: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            dst_port,
        }
    }

    #[test]
    fn open_get_and_close() {
        let mut table = FlowTable::default();
        let k = key(Proto::Tcp, 50000, 443);
        let flow = table.open(k, 0.0).unwrap();
        assert_eq!(flow.state, FlowState::New);
        assert_eq!(table.len(), 1);
        assert!(table.get(&k).is_some());
        assert!(table.close(&k));
        assert!(!table.close(&k));
        assert!(table.is_empty());
    }

    #[test]
    fn capacity_is_enforced() {
        let mut table = FlowTable::new(FlowLimits {
            max_flows: 2,
            ..FlowLimits::default()
        });
        table.open(key(Proto::Tcp, 1, 1), 0.0).unwrap();
        table.open(key(Proto::Tcp, 2, 2), 0.0).unwrap();
        assert!(matches!(
            table.open(key(Proto::Tcp, 3, 3), 0.0),
            Err(FlowError::AtCapacity)
        ));
        // Re-opening an existing flow is always allowed.
        assert!(table.open(key(Proto::Tcp, 1, 1), 0.0).is_ok());
    }

    #[test]
    fn per_protocol_idle_timeouts_differ() {
        let table = FlowTable::default();
        assert!(table.idle_timeout(Proto::Tcp) > table.idle_timeout(Proto::Udp));
    }

    #[test]
    fn prune_removes_idle_flows() {
        let mut table = FlowTable::new(FlowLimits {
            max_flows: 8,
            tcp_idle: 100.0,
            udp_idle: 10.0,
        });
        table.open(key(Proto::Tcp, 1, 1), 0.0).unwrap();
        table.open(key(Proto::Udp, 2, 2), 0.0).unwrap();
        // 50s later only the UDP flow is idle.
        assert_eq!(table.prune(50.0), 1);
        assert_eq!(table.len(), 1);
        assert!(table.get(&key(Proto::Tcp, 1, 1)).is_some());
    }

    #[test]
    fn touch_and_get_mut_refresh_activity() {
        let mut table = FlowTable::default();
        let k = key(Proto::Tcp, 1, 1);
        table.open(k, 0.0).unwrap();
        table.touch(&k, 50.0);
        assert_eq!(table.get(&k).unwrap().last_activity, 50.0);
        table.get_mut(&k, 60.0).unwrap();
        assert_eq!(table.get(&k).unwrap().last_activity, 60.0);
        assert!(!table.touch(&key(Proto::Tcp, 9, 9), 60.0));
    }

    #[test]
    fn state_transitions() {
        let mut table = FlowTable::default();
        let k = key(Proto::Tcp, 1, 1);
        table.open(k, 0.0).unwrap();
        assert!(table.set_state(&k, FlowState::Established));
        assert_eq!(table.get(&k).unwrap().state, FlowState::Established);
        assert!(!table.set_state(&key(Proto::Tcp, 2, 2), FlowState::Closed));
    }
}
