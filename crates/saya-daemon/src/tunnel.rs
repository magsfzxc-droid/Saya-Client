//! TUN tunnel backend abstraction used by the daemon.
//!
//! The daemon talks to a [`TunnelBackend`] so the lifecycle logic (start on
//! `Connected`, fail-closed during Tor recovery, restore on disconnect/quit)
//! is testable with a fake. [`PlatformTunnel`] is the real Windows
//! implementation: Wintun adapter + [`saya_platform::TunGuard`] + the
//! `saya-tunnel` data-path thread.

use std::path::{Path, PathBuf};

use saya_core::SplitTunnelingSettings;
use saya_platform::PlatformError;
use saya_tunnel::RuleEventSink;

/// Parameters for starting the TUN tunnel.
pub struct TunnelStartContext {
    /// Tor SOCKS5 port the data path connects through.
    pub socks_port: u16,
    /// Path of `state\tun_backup.json` for crash recovery.
    pub backup_path: PathBuf,
    /// `%SAYA_HOME%\bin` directory to search for `wintun.dll`.
    pub saya_bin: Option<PathBuf>,
    /// Split-tunneling configuration (`Some` for `tun-split`, `None` for `tun`).
    pub split_tunneling: Option<SplitTunnelingSettings>,
    /// Sink for `RuleMatched` notifications.
    pub rule_sink: Option<RuleEventSink>,
}

/// A running tunnel (adapter + data path + route/DNS guard).
pub trait TunnelHandle: Send {
    /// Update the Tor SOCKS5 port used for new connections (Tor recovery may
    /// allocate different ports).
    fn set_socks_port(&self, port: u16);
    /// Stop the data path, close the adapter and restore routes/DNS.
    fn stop(self: Box<Self>) -> Result<(), PlatformError>;
}

/// Factory for tunnel instances; injected into [`crate::SayaDaemon`].
pub trait TunnelBackend: Send + Sync {
    /// Restore routes/DNS left over from a crashed run. Returns `true` when a
    /// backup was found and processed.
    fn recover_stale(&self, backup: &Path) -> bool;
    /// Start the TUN tunnel.
    fn start(&self, ctx: TunnelStartContext) -> Result<Box<dyn TunnelHandle>, PlatformError>;
}

/// Real platform tunnel backend (Windows: Wintun + data path + guard).
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformTunnel;

impl TunnelBackend for PlatformTunnel {
    fn recover_stale(&self, backup: &Path) -> bool {
        saya_platform::recover_stale_tunnel(&saya_platform::CommandRouteBackend, backup)
    }

    #[cfg(windows)]
    fn start(&self, ctx: TunnelStartContext) -> Result<Box<dyn TunnelHandle>, PlatformError> {
        use std::sync::atomic::{AtomicBool, AtomicU16};
        use std::sync::Arc;
        use std::thread;

        use saya_platform::{
            all_tun_routes, configure_adapter, locate_wintun_runtime, prefix_to_mask,
            CommandRouteBackend, TunGuard, WintunAdapter, TUN_ADAPTER_NAME, TUN_DNS_ADDRESS,
            TUN_IPV4_ADDRESS, TUN_IPV4_PREFIX,
        };
        use saya_tunnel::{run_tunnel_with_options, TunnelConfig, TUN_MTU};

        let TunnelStartContext {
            socks_port: requested_port,
            backup_path,
            saya_bin,
            split_tunneling,
            rule_sink,
        } = ctx;

        let dll = locate_wintun_runtime(saya_bin.as_deref()).ok_or_else(|| {
            PlatformError::Other(
                "wintun.dll не найден: выполните scripts/fetch-wintun.ps1 или задайте SAYA_WINTUN_DLL"
                    .into(),
            )
        })?;
        let device = WintunAdapter::open(TUN_ADAPTER_NAME, &dll).map_err(|err| {
            PlatformError::Other(format!(
                "не удалось открыть Wintun-адаптер (нужны права администратора): {err}"
            ))
        })?;
        let mask = prefix_to_mask(TUN_IPV4_PREFIX)
            .ok_or_else(|| PlatformError::Other("invalid TUN IPv4 prefix".to_owned()))?;
        configure_adapter(TUN_ADAPTER_NAME, TUN_IPV4_ADDRESS, &mask, TUN_MTU as u32)?;

        let routes = all_tun_routes(TUN_IPV4_ADDRESS, TUN_ADAPTER_NAME);
        let dns = [TUN_DNS_ADDRESS.to_owned()];
        let guard = TunGuard::apply(
            CommandRouteBackend,
            backup_path,
            TUN_ADAPTER_NAME,
            &routes,
            &dns,
        )
        .map_err(|err| {
            PlatformError::Other(format!(
                "не удалось применить маршруты/DNS TUN (нужны права администратора): {err}"
            ))
        })?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let socks_port = Arc::new(AtomicU16::new(requested_port));
        let config = TunnelConfig {
            socks_port: requested_port,
            socks_isolation: true,
            split_tunneling,
            ..TunnelConfig::default()
        };
        let port_thread = Arc::clone(&socks_port);
        let shutdown_thread = Arc::clone(&shutdown);
        let thread = thread::Builder::new()
            .name("saya-tun".to_owned())
            .spawn(move || {
                let _ = run_tunnel_with_options(
                    Box::new(device),
                    config,
                    port_thread,
                    shutdown_thread,
                    rule_sink,
                );
            })
            .map_err(PlatformError::Io)?;

        Ok(Box::new(PlatformTunnelHandle {
            shutdown,
            socks_port,
            thread: Some(thread),
            guard: Some(guard),
        }))
    }

    #[cfg(target_os = "linux")]
    fn start(&self, ctx: TunnelStartContext) -> Result<Box<dyn TunnelHandle>, PlatformError> {
        use std::sync::atomic::{AtomicBool, AtomicU16};
        use std::sync::Arc;
        use std::thread;

        use saya_platform::{
            configure_adapter, linux_tun_routes, prefix_to_mask, CommandRouteBackend, LinuxTun,
            TunGuard, TUN_DNS_ADDRESS, TUN_IPV4_ADDRESS, TUN_IPV4_PREFIX,
        };
        use saya_tunnel::{run_tunnel_with_options, TunnelConfig, TUN_MTU};

        let iface = saya_platform::linux::LINUX_TUN_NAME;
        let TunnelStartContext {
            socks_port: requested_port,
            backup_path,
            split_tunneling,
            rule_sink,
            ..
        } = ctx;
        let device = LinuxTun::open(iface)?;
        let mask = prefix_to_mask(TUN_IPV4_PREFIX)
            .ok_or_else(|| PlatformError::Other("invalid TUN IPv4 prefix".to_owned()))?;
        configure_adapter(iface, TUN_IPV4_ADDRESS, &mask, TUN_MTU as u32)?;

        let routes = linux_tun_routes(iface);
        let dns = [TUN_DNS_ADDRESS.to_owned()];
        let guard = TunGuard::apply(CommandRouteBackend, backup_path, iface, &routes, &dns)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let socks_port = Arc::new(AtomicU16::new(requested_port));
        let config = TunnelConfig {
            socks_port: requested_port,
            socks_isolation: true,
            split_tunneling,
            ..TunnelConfig::default()
        };
        let port_thread = Arc::clone(&socks_port);
        let shutdown_thread = Arc::clone(&shutdown);
        let thread = thread::Builder::new()
            .name("saya-tun".to_owned())
            .spawn(move || {
                let _ = run_tunnel_with_options(
                    Box::new(device),
                    config,
                    port_thread,
                    shutdown_thread,
                    rule_sink,
                );
            })
            .map_err(PlatformError::Io)?;
        Ok(Box::new(PlatformTunnelHandle {
            shutdown,
            socks_port,
            thread: Some(thread),
            guard: Some(guard),
        }))
    }

    #[cfg(all(not(windows), not(target_os = "linux")))]
    fn start(&self, _ctx: TunnelStartContext) -> Result<Box<dyn TunnelHandle>, PlatformError> {
        Err(PlatformError::Unsupported(
            "режим TUN недоступен на этой платформе".into(),
        ))
    }
}

#[cfg(any(windows, target_os = "linux"))]
struct PlatformTunnelHandle {
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    socks_port: std::sync::Arc<std::sync::atomic::AtomicU16>,
    thread: Option<std::thread::JoinHandle<()>>,
    guard: Option<saya_platform::TunGuard<saya_platform::CommandRouteBackend>>,
}

#[cfg(any(windows, target_os = "linux"))]
impl TunnelHandle for PlatformTunnelHandle {
    fn set_socks_port(&self, port: u16) {
        self.socks_port
            .store(port, std::sync::atomic::Ordering::Relaxed);
    }

    fn stop(mut self: Box<Self>) -> Result<(), PlatformError> {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Some(mut guard) = self.guard.take() {
            guard.restore()?;
        }
        Ok(())
    }
}

#[cfg(any(windows, target_os = "linux"))]
impl Drop for PlatformTunnelHandle {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(mut guard) = self.guard.take() {
            let _ = guard.restore();
        }
    }
}
