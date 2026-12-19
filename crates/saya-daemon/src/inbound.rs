//! Inbound VPN service abstraction for the daemon (Shadowsocks now, WireGuard in M5+).

use std::net::SocketAddr;
use std::sync::Arc;

use saya_core::ShadowsocksMethod;
use saya_inbounds::{ShadowsocksInbound, ShadowsocksStatus, SsError};
use saya_platform::PlatformError;

/// Snapshot emitted through the daemon event bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundStatusSnapshot {
    pub running: bool,
    pub listen: String,
    pub connections: u32,
}

/// Status callback supplied by the daemon.
pub type InboundStatusSink = Arc<dyn Fn(InboundStatusSnapshot) + Send + Sync>;

/// Parameters for starting the Shadowsocks inbound.
pub struct ShadowsocksStartContext {
    pub listen: SocketAddr,
    pub method: ShadowsocksMethod,
    pub password: String,
    pub socks_port: u16,
    pub status_sink: InboundStatusSink,
}

/// A running inbound service.
pub trait InboundHandle: Send {
    fn set_socks_port(&self, port: u16);
    fn stop(self: Box<Self>);
}

/// Factory for inbound services (fakeable in tests).
pub trait InboundBackend: Send + Sync {
    fn start_shadowsocks(
        &self,
        ctx: ShadowsocksStartContext,
    ) -> Result<Box<dyn InboundHandle>, PlatformError>;
}

/// Real Shadowsocks inbound backed by `saya-inbounds`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformInboundBackend;

struct PlatformShadowsocksHandle {
    service: Arc<ShadowsocksInbound>,
}

impl InboundHandle for PlatformShadowsocksHandle {
    fn set_socks_port(&self, port: u16) {
        self.service.set_socks_port(port);
    }

    fn stop(self: Box<Self>) {
        self.service.stop();
    }
}

impl InboundBackend for PlatformInboundBackend {
    fn start_shadowsocks(
        &self,
        ctx: ShadowsocksStartContext,
    ) -> Result<Box<dyn InboundHandle>, PlatformError> {
        let service =
            ShadowsocksInbound::new(ctx.listen, ctx.method, &ctx.password, ctx.socks_port)
                .map_err(|err: SsError| PlatformError::Other(err.to_string()))?;
        let sink = ctx.status_sink;
        service.set_status_sink(Arc::new(move |status: ShadowsocksStatus| {
            sink(InboundStatusSnapshot {
                running: status.running,
                listen: status.listen,
                connections: status.connections,
            });
        }));
        service
            .start()
            .map_err(|err| PlatformError::Other(err.to_string()))?;
        Ok(Box::new(PlatformShadowsocksHandle {
            service: Arc::new(service),
        }))
    }
}
