use std::collections::BTreeMap;
use std::net::SocketAddr;
#[cfg(not(target_os = "android"))]
use std::path::PathBuf;
use std::time::Duration;

// The test-harness seams hand the backend a socket without the transport
// protect step. They must never reach an Android build.
#[cfg(all(target_os = "android", feature = "test-harness"))]
compile_error!(
    "the test-harness feature must not be enabled on Android: its test seams bypass transport protection"
);

use rustynet_backend_api::{
    AuthoritativeTransportIdentity, AuthoritativeTransportResponse, BackendCapabilities,
    BackendError, ExitMode, NodeId, PeerConfig, Route, RuntimeContext, SocketEndpoint,
    TunnelBackend, TunnelStats,
};

#[cfg(not(target_os = "android"))]
use crate::linux_command::WireguardCommandRunner;
#[cfg(not(target_os = "android"))]
use crate::linux_command::validate_private_key_path;
use crate::linux_command::{validate_interface_name, validate_listen_port};

pub(crate) mod engine;
pub(crate) mod handshake;
mod runtime;
// `pub(crate)` so the macOS arm shares the transport provider seam below.
pub(crate) mod socket;
mod tun;

use engine::UserspaceEngine;
use runtime::{RunningUserspaceRuntime, RuntimeControl};
use socket::{
    AuthoritativeSocket, DefaultSocketProtector, DefaultTransportSocketProvider, SocketProtector,
    TransportSocketProvider,
};
#[cfg(all(any(test, feature = "test-harness"), not(target_os = "android")))]
use tun::TestTunLifecycle;
#[cfg(not(target_os = "android"))]
use tun::{DirectTunLifecycle, HelperBackedTunLifecycle};
use tun::{SharedTunLifecycle, TunLifecycle};

pub(crate) const LINUX_USERSPACE_SHARED_BACKEND_MODE: &str = "linux-wireguard-userspace-shared";

/// Where the WireGuard static key comes from. Desktop builds read a key file at
/// every start, as before. Android builds have no file loader at all (N4/N27):
/// the key is handed in memory at construction and is wiped when the backend is
/// dropped. It is kept for the backend's life, not taken on the first start,
/// because a later start may need it once MC1e adds a re-handoff. The box keeps
/// the one buffer, so a move never leaves an unwiped copy of the array behind.
enum PrivateKeySource {
    #[cfg(not(target_os = "android"))]
    File(PathBuf),
    #[cfg(all(unix, any(target_os = "android", test)))]
    Memory(Box<zeroize::Zeroizing<[u8; 32]>>),
}

impl PrivateKeySource {
    fn load_engine(&self) -> Result<UserspaceEngine, BackendError> {
        match self {
            #[cfg(not(target_os = "android"))]
            Self::File(path) => UserspaceEngine::from_private_key_file(path.as_path()),
            #[cfg(all(unix, any(target_os = "android", test)))]
            Self::Memory(key) => UserspaceEngine::from_private_key_borrowed(key),
        }
    }
}

pub struct LinuxUserspaceSharedBackend {
    interface_name: String,
    private_key_source: PrivateKeySource,
    listen_port: u16,
    tun_lifecycle: SharedTunLifecycle,
    runtime: Option<RunningUserspaceRuntime>,
    runtime_context: Option<RuntimeContext>,
    desired_peers: BTreeMap<NodeId, PeerConfig>,
    desired_routes: Vec<Route>,
    desired_exit_mode: ExitMode,
    /// Creates the authoritative transport socket on every start. Default on
    /// Linux, macOS and Windows: the plain bind. Default on every other target:
    /// refuses (`NotConfigured`), so a build without an injected provider cannot
    /// bind.
    transport_provider: Box<dyn TransportSocketProvider>,
    /// Protects every socket the provider returns, before the backend uses it
    /// (VpnService on Android). Default on Linux, macOS and Windows accepts
    /// without a syscall; default on every other target refuses.
    socket_protector: Box<dyn SocketProtector>,
    #[cfg(any(test, feature = "test-harness"))]
    test_tun_state: Option<tun::TunTestState>,
    /// A socket the caller bound and handed over, used for the FIRST bind.
    ///
    /// Fully qualified rather than imported: `test-harness` is off in some
    /// `-D warnings` gate invocations, and a top-level `use std::net::UdpSocket`
    /// would be an unused import there. Same reason `test_tun_state` above spells
    /// out `tun::TunTestState`.
    ///
    /// Bypasses the transport provider and protector, so it is never compiled
    /// for Android.
    #[cfg(all(any(test, feature = "test-harness"), not(target_os = "android")))]
    prebound_socket: Option<std::net::UdpSocket>,
}

impl LinuxUserspaceSharedBackend {
    #[cfg(not(target_os = "android"))]
    pub fn new(
        interface_name: impl Into<String>,
        private_key_path: impl Into<String>,
        listen_port: u16,
    ) -> Result<Self, BackendError> {
        Self::new_with_tun_lifecycle(
            interface_name,
            private_key_path,
            listen_port,
            Box::<DirectTunLifecycle>::default(),
        )
    }

    #[cfg(not(target_os = "android"))]
    pub fn new_with_helper_runner<R>(
        interface_name: impl Into<String>,
        private_key_path: impl Into<String>,
        listen_port: u16,
        runner: R,
        owner_uid: u32,
        owner_gid: u32,
    ) -> Result<Self, BackendError>
    where
        R: WireguardCommandRunner + Send + Sync + 'static,
    {
        Self::new_with_tun_lifecycle(
            interface_name,
            private_key_path,
            listen_port,
            Box::new(HelperBackedTunLifecycle::new(runner, owner_uid, owner_gid)),
        )
    }

    #[cfg(all(any(test, feature = "test-harness"), not(target_os = "android")))]
    #[doc(hidden)]
    pub fn new_for_test(
        interface_name: impl Into<String>,
        private_key_path: impl Into<String>,
        listen_port: u16,
    ) -> Result<Self, BackendError> {
        let lifecycle = TestTunLifecycle::new();
        let state = lifecycle.state();
        let mut backend = Self::new_with_tun_lifecycle(
            interface_name,
            private_key_path,
            listen_port,
            Box::new(lifecycle),
        )?;
        backend.test_tun_state = Some(state);
        Ok(backend)
    }

    #[cfg(not(target_os = "android"))]
    fn new_with_tun_lifecycle(
        interface_name: impl Into<String>,
        private_key_path: impl Into<String>,
        listen_port: u16,
        tun_lifecycle: Box<dyn TunLifecycle>,
    ) -> Result<Self, BackendError> {
        let interface_name = interface_name.into();
        let private_key_path = private_key_path.into();
        validate_interface_name(&interface_name)?;
        validate_private_key_path(&private_key_path)?;
        validate_listen_port(listen_port)?;
        Ok(Self::from_parts(
            interface_name,
            PrivateKeySource::File(PathBuf::from(private_key_path)),
            listen_port,
            tun_lifecycle,
        ))
    }

    /// Android constructor. The static key arrives in memory and the tunnel
    /// descriptor is adopted from the VPN service (`TunFdHandoff`, taken once).
    /// No key path is read and no interface is created by name (N4/N27).
    ///
    /// The transport socket still uses the default provider and protector, which
    /// refuse on Android, so `start` fails closed until the VPN protect seam is
    /// injected (MC1e). Nothing binds without it.
    #[cfg(all(unix, any(target_os = "android", test)))]
    pub fn new_adopted(
        interface_name: impl Into<String>,
        private_key: Box<zeroize::Zeroizing<[u8; 32]>>,
        listen_port: u16,
        tun_fd: rustynet_backend_api::TunFdHandoff,
    ) -> Result<Self, BackendError> {
        let interface_name = interface_name.into();
        validate_interface_name(&interface_name)?;
        validate_listen_port(listen_port)?;
        Ok(Self::from_parts(
            interface_name,
            PrivateKeySource::Memory(private_key),
            listen_port,
            Box::new(tun::AdoptedFdTunLifecycle::new(tun_fd)),
        ))
    }

    /// Assemble the backend once a constructor has validated its inputs. Shared
    /// by the desktop (key file) and Android (memory key) constructors.
    fn from_parts(
        interface_name: String,
        private_key_source: PrivateKeySource,
        listen_port: u16,
        tun_lifecycle: Box<dyn TunLifecycle>,
    ) -> Self {
        Self {
            interface_name,
            private_key_source,
            listen_port,
            tun_lifecycle: SharedTunLifecycle::new(tun_lifecycle),
            runtime: None,
            runtime_context: None,
            desired_peers: BTreeMap::new(),
            desired_routes: Vec::new(),
            desired_exit_mode: ExitMode::Off,
            transport_provider: Box::new(DefaultTransportSocketProvider),
            socket_protector: Box::new(DefaultSocketProtector),
            #[cfg(any(test, feature = "test-harness"))]
            test_tun_state: None,
            #[cfg(all(any(test, feature = "test-harness"), not(target_os = "android")))]
            prebound_socket: None,
        }
    }

    /// Hand this backend a socket the caller already bound, to be used for its
    /// first bind instead of binding `listen_port` afresh.
    ///
    /// Deliberately a post-construction setter rather than a constructor
    /// parameter: there are two construction funnels — `new_for_test` and
    /// `new_with_tun_lifecycle`, the latter shared with production — and
    /// threading a test-only argument through the production funnel to reach the
    /// 19 tests that use it buys nothing that this does not.
    ///
    /// Only the first bind is served. A restart or a worker recovery re-enters
    /// `start_runtime` and binds `listen_port` normally, which is what keeps the
    /// same-address-across-restart contract intact.
    ///
    /// Bypasses the transport provider and protector, so it is never compiled
    /// for Android.
    #[cfg(all(any(test, feature = "test-harness"), not(target_os = "android")))]
    #[doc(hidden)]
    pub fn adopt_prebound_socket_for_test(&mut self, socket: std::net::UdpSocket) {
        self.prebound_socket = Some(socket);
    }

    /// Replace the transport provider and protector. Test-only: lets a test
    /// hand the runtime a socket it opened, or refuse the protect.
    #[cfg(test)]
    fn set_transport_seam_for_test(
        &mut self,
        provider: Box<dyn TransportSocketProvider>,
        protector: Box<dyn SocketProtector>,
    ) {
        self.transport_provider = provider;
        self.socket_protector = protector;
    }

    fn ensure_runtime_control(&self) -> Result<&RuntimeControl, BackendError> {
        self.runtime
            .as_ref()
            .map(RunningUserspaceRuntime::control)
            .ok_or_else(|| {
                BackendError::not_running("linux userspace-shared wireguard backend is not running")
            })
    }

    fn is_runtime_worker_unavailable(err: &BackendError) -> bool {
        // Prefix match, not equality: the control appends the recorded worker
        // exit cause to these messages ("...: worker exit cause: <why>") so the
        // operator can see WHY the worker died without a journal excavation.
        err.kind == rustynet_backend_api::BackendErrorKind::Internal
            && (err
                .message
                .starts_with("linux userspace-shared runtime worker is unavailable")
                || err
                    .message
                    .starts_with("linux userspace-shared runtime worker dropped a reply"))
    }

    /// Take the handed-over socket if there is one, otherwise bind `listen_port`.
    ///
    /// `&mut self` because the take must consume the reservation: serving a
    /// second start from the same socket is impossible (it was moved into the
    /// worker thread and dropped with it), and silently reusing a stale handle
    /// would be worse than binding afresh.
    ///
    /// Every start that does not adopt a prebound socket opens it through the
    /// injected transport provider, so the socket the runtime uses is the one
    /// that provider returned.
    fn acquire_authoritative_socket(&mut self) -> Result<AuthoritativeSocket, BackendError> {
        #[cfg(all(any(test, feature = "test-harness"), not(target_os = "android")))]
        if let Some(socket) = self.prebound_socket.take() {
            return AuthoritativeSocket::from_bound_socket(socket);
        }
        AuthoritativeSocket::bind_with_provider(
            self.listen_port,
            self.transport_provider.as_ref(),
            self.socket_protector.as_ref(),
        )
    }

    fn start_runtime(
        &mut self,
        context: RuntimeContext,
    ) -> Result<RunningUserspaceRuntime, BackendError> {
        let engine = self.private_key_source.load_engine()?;
        // Ordering (decided in MC1e, recorded not changed here): the TUN is prepared
        // BEFORE the authoritative socket is opened and protected. If the socket
        // open or protect fails, the TUN is cleaned up on the error path below.
        // MC1e must check the Android VpnService wiring against this order, and
        // must move the adopted lifecycle after a protected socket exists (see the
        // spent-handoff note in tun.rs).
        let tun_device = self
            .tun_lifecycle
            .prepare_and_open(&self.interface_name, &context)?;
        let socket = match self.acquire_authoritative_socket() {
            Ok(socket) => socket,
            Err(err) => {
                drop(tun_device);
                return Err(self.cleanup_tun_after_failed_start(err));
            }
        };
        match RunningUserspaceRuntime::start(
            &self.interface_name,
            context,
            tun_device,
            socket,
            engine,
            self.tun_lifecycle.clone(),
        ) {
            Ok(runtime) => Ok(runtime),
            Err(err) => Err(self.cleanup_tun_after_failed_start(err)),
        }
    }

    fn recover_runtime_after_worker_exit(&mut self) -> Result<(), BackendError> {
        let context = self.runtime_context.clone().ok_or_else(|| {
            BackendError::not_running("linux userspace-shared wireguard backend is not running")
        })?;
        let previous_runtime = self.runtime.take().ok_or_else(|| {
            BackendError::not_running("linux userspace-shared wireguard backend is not running")
        })?;

        if let Err(err) = previous_runtime.shutdown()
            && !Self::is_runtime_worker_unavailable(&err)
        {
            return Err(BackendError::internal(format!(
                "linux userspace-shared runtime recovery failed while shutting down stale runtime: {err}"
            )));
        }

        self.tun_lifecycle.cleanup(&self.interface_name)?;
        let runtime = self.start_runtime(context.clone()).map_err(|err| {
            BackendError::internal(format!(
                "linux userspace-shared runtime recovery failed while starting replacement runtime: {err}"
            ))
        })?;
        self.runtime = Some(runtime);
        self.runtime_context = Some(context);

        let replay_result = (|| -> Result<(), BackendError> {
            for peer in self.desired_peers.values().cloned() {
                self.ensure_runtime_control()?.configure_peer(peer)?;
            }
            if !self.desired_routes.is_empty() {
                self.ensure_runtime_control()?
                    .apply_routes(self.desired_routes.clone())?;
            }
            if self.desired_exit_mode != ExitMode::Off {
                self.ensure_runtime_control()?
                    .set_exit_mode(self.desired_exit_mode)?;
            }
            Ok(())
        })();

        if let Err(err) = replay_result {
            if let Some(runtime) = self.runtime.take() {
                let _ = runtime.shutdown();
            }
            let _ = self.tun_lifecycle.cleanup(&self.interface_name);
            return Err(BackendError::internal(format!(
                "linux userspace-shared runtime recovery failed while replaying desired state: {err}"
            )));
        }

        Ok(())
    }

    fn with_runtime_recovery<T>(
        &mut self,
        operation: impl Fn(&RuntimeControl) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let first_result = {
            let control = self.ensure_runtime_control()?;
            operation(control)
        };
        match first_result {
            Ok(value) => Ok(value),
            Err(err) if Self::is_runtime_worker_unavailable(&err) => {
                self.recover_runtime_after_worker_exit()?;
                let control = self.ensure_runtime_control()?;
                operation(control)
            }
            Err(err) => Err(err),
        }
    }

    fn combine_cleanup_error(primary: BackendError, cleanup: BackendError) -> BackendError {
        BackendError::internal(format!(
            "{}; cleanup failed: {}",
            primary.message, cleanup.message
        ))
    }

    fn cleanup_tun_after_failed_start(&mut self, err: BackendError) -> BackendError {
        match self.tun_lifecycle.cleanup(&self.interface_name) {
            Ok(()) => err,
            Err(cleanup_err) => Self::combine_cleanup_error(err, cleanup_err),
        }
    }

    fn validate_peer(peer: &PeerConfig) -> Result<(), BackendError> {
        if peer.allowed_ips.is_empty() {
            return Err(BackendError::invalid_input(
                "peer allowed_ips must not be empty",
            ));
        }

        for cidr in &peer.allowed_ips {
            validate_cidr(cidr)?;
        }

        Ok(())
    }

    #[cfg(any(test, feature = "test-harness"))]
    #[doc(hidden)]
    pub fn set_next_tun_recv_error_for_test(
        &self,
        message: impl Into<String>,
    ) -> Result<(), BackendError> {
        let Some(state) = self.test_tun_state.as_ref() else {
            return Err(BackendError::invalid_input(
                "linux userspace-shared test TUN state is unavailable",
            ));
        };
        state.set_next_recv_error(message);
        Ok(())
    }

    #[cfg(test)]
    fn worker_local_addr_for_test(&self) -> Result<Option<SocketAddr>, BackendError> {
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(None);
        };
        Ok(Some(runtime.control().worker_local_addr_for_test()?))
    }

    #[cfg(test)]
    fn worker_exit_count_for_test(&self) -> Option<usize> {
        self.runtime
            .as_ref()
            .map(|runtime| runtime.control().worker_exit_count_for_test())
    }

    #[cfg(test)]
    fn transport_generation_for_test(&self) -> Result<Option<u64>, BackendError> {
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(None);
        };
        Ok(Some(runtime.control().transport_generation_for_test()?))
    }

    #[cfg(test)]
    fn recorded_authoritative_transport_operations_for_test(
        &self,
    ) -> Result<Vec<runtime::RecordedAuthoritativeTransportOperation>, BackendError> {
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(Vec::new());
        };
        runtime
            .control()
            .recorded_authoritative_operations_for_test()
    }

    #[cfg(test)]
    fn recorded_peer_ciphertext_ingress_for_test(
        &self,
    ) -> Result<Vec<engine::RecordedPeerCiphertextIngress>, BackendError> {
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(Vec::new());
        };
        runtime
            .control()
            .recorded_peer_ciphertext_ingress_for_test()
    }

    #[cfg(test)]
    fn recorded_peer_ciphertext_egress_for_test(
        &self,
    ) -> Result<Vec<runtime::RecordedPeerCiphertextEgress>, BackendError> {
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(Vec::new());
        };
        runtime.control().recorded_peer_ciphertext_egress_for_test()
    }

    #[cfg(test)]
    fn inject_plaintext_packet_for_test(&self, packet: Vec<u8>) -> Result<(), BackendError> {
        let runtime = self.runtime.as_ref().ok_or_else(|| {
            BackendError::not_running("linux userspace-shared wireguard backend is not running")
        })?;
        runtime.control().inject_plaintext_packet_for_test(packet)
    }

    #[cfg(test)]
    fn recorded_tunnel_plaintext_packets_for_test(
        &self,
    ) -> Result<Vec<engine::RecordedTunnelPlaintextPacket>, BackendError> {
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(Vec::new());
        };
        runtime
            .control()
            .recorded_tunnel_plaintext_packets_for_test()
    }

    #[cfg(test)]
    fn queue_tun_plaintext_packet_for_test(&self, packet: Vec<u8>) -> Result<(), BackendError> {
        let runtime = self.runtime.as_ref().ok_or_else(|| {
            BackendError::not_running("linux userspace-shared wireguard backend is not running")
        })?;
        runtime
            .control()
            .queue_tun_plaintext_packet_for_test(packet)
    }

    #[cfg(test)]
    fn recorded_tun_outbound_packets_for_test(&self) -> Result<Vec<Vec<u8>>, BackendError> {
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(Vec::new());
        };
        runtime.control().recorded_tun_outbound_packets_for_test()
    }
}

impl TunnelBackend for LinuxUserspaceSharedBackend {
    fn name(&self) -> &'static str {
        LINUX_USERSPACE_SHARED_BACKEND_MODE
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_roaming: false,
            supports_exit_nodes: true,
            supports_exit_client: true,
            supports_exit_serving: true,
            supports_lan_routes: true,
            supports_ipv6: false,
        }
    }

    fn start(&mut self, context: RuntimeContext) -> Result<(), BackendError> {
        if self.runtime.is_some() {
            return Err(BackendError::already_running(
                "linux userspace-shared wireguard backend already started",
            ));
        }
        self.runtime_context = Some(context.clone());
        self.desired_peers.clear();
        self.desired_routes.clear();
        self.desired_exit_mode = ExitMode::Off;
        let runtime = match self.start_runtime(context) {
            Ok(runtime) => runtime,
            Err(err) => {
                self.runtime_context = None;
                return Err(err);
            }
        };
        self.runtime = Some(runtime);
        Ok(())
    }

    fn configure_peer(&mut self, peer: PeerConfig) -> Result<(), BackendError> {
        Self::validate_peer(&peer)?;
        let node_id = peer.node_id.clone();
        self.with_runtime_recovery(|control| control.configure_peer(peer.clone()))?;
        self.desired_peers.insert(node_id, peer);
        Ok(())
    }

    fn update_peer_endpoint(
        &mut self,
        node_id: &NodeId,
        endpoint: SocketEndpoint,
    ) -> Result<(), BackendError> {
        let mut updated_peer = self
            .desired_peers
            .get(node_id)
            .cloned()
            .ok_or_else(|| BackendError::invalid_input("peer is not configured"))?;
        self.with_runtime_recovery(|control| {
            control.update_peer_endpoint(node_id.clone(), endpoint)
        })?;
        updated_peer.endpoint = endpoint;
        self.desired_peers.insert(node_id.clone(), updated_peer);
        Ok(())
    }

    fn current_peer_endpoint(
        &self,
        node_id: &NodeId,
    ) -> Result<Option<SocketEndpoint>, BackendError> {
        self.ensure_runtime_control()?
            .current_peer_endpoint(node_id.clone())
    }

    fn peer_latest_handshake_unix(
        &mut self,
        node_id: &NodeId,
    ) -> Result<Option<u64>, BackendError> {
        self.with_runtime_recovery(|control| control.peer_latest_handshake_unix(node_id.clone()))
    }

    fn peer_path_health(
        &mut self,
        node_id: &NodeId,
    ) -> Result<Option<rustynet_backend_api::PathHealth>, BackendError> {
        Ok(self
            .with_runtime_recovery(|control| control.peer_path_quality(node_id.clone()))?
            .map(|(_sample, health)| health))
    }

    fn peer_path_sample(
        &mut self,
        node_id: &NodeId,
    ) -> Result<Option<rustynet_backend_api::PeerPathSample>, BackendError> {
        Ok(self
            .with_runtime_recovery(|control| control.peer_path_quality(node_id.clone()))?
            .map(|(sample, _health)| sample))
    }

    fn remove_peer(&mut self, node_id: &NodeId) -> Result<(), BackendError> {
        if !self.desired_peers.contains_key(node_id) {
            return Err(BackendError::invalid_input("peer is not configured"));
        }
        self.with_runtime_recovery(|control| control.remove_peer(node_id.clone()))?;
        self.desired_peers.remove(node_id);
        Ok(())
    }

    fn apply_routes(&mut self, routes: Vec<Route>) -> Result<(), BackendError> {
        self.with_runtime_recovery(|control| control.apply_routes(routes.clone()))?;
        self.desired_routes = routes;
        Ok(())
    }

    fn set_exit_mode(&mut self, mode: ExitMode) -> Result<(), BackendError> {
        self.with_runtime_recovery(|control| control.set_exit_mode(mode))?;
        self.desired_exit_mode = mode;
        Ok(())
    }

    fn stats(&self) -> Result<TunnelStats, BackendError> {
        self.ensure_runtime_control()?.stats()
    }

    fn initiate_peer_handshake(
        &mut self,
        node_id: &NodeId,
        force_resend: bool,
    ) -> Result<(), BackendError> {
        self.with_runtime_recovery(|control| {
            control.initiate_peer_handshake(node_id.clone(), force_resend)
        })
    }

    fn authoritative_transport_identity(&self) -> Option<AuthoritativeTransportIdentity> {
        self.runtime
            .as_ref()
            .filter(|runtime| runtime.control().is_worker_alive())
            .map(|runtime| runtime.control().authoritative_identity())
    }

    fn authoritative_transport_round_trip(
        &mut self,
        remote_addr: SocketAddr,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<AuthoritativeTransportResponse, BackendError> {
        let payload = payload.to_vec();
        self.with_runtime_recovery(|control| {
            control.authoritative_transport_round_trip(remote_addr, payload.clone(), timeout)
        })
    }

    fn authoritative_transport_send(
        &mut self,
        remote_addr: SocketAddr,
        payload: &[u8],
    ) -> Result<AuthoritativeTransportIdentity, BackendError> {
        let payload = payload.to_vec();
        self.with_runtime_recovery(|control| {
            control.authoritative_transport_send(remote_addr, payload.clone())
        })
    }

    fn shutdown(&mut self) -> Result<(), BackendError> {
        let runtime = self.runtime.take().ok_or_else(|| {
            BackendError::not_running("linux userspace-shared wireguard backend is not running")
        })?;
        let runtime_result = runtime.shutdown();
        let cleanup_result = self.tun_lifecycle.cleanup(&self.interface_name);
        self.runtime_context = None;
        self.desired_peers.clear();
        self.desired_routes.clear();
        self.desired_exit_mode = ExitMode::Off;
        match (runtime_result, cleanup_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(err), Ok(())) => Err(err),
            (Ok(()), Err(err)) => Err(err),
            (Err(err), Err(cleanup_err)) => Err(Self::combine_cleanup_error(err, cleanup_err)),
        }
    }
}

fn validate_cidr(value: &str) -> Result<(), BackendError> {
    if value.is_empty() || !value.contains('/') {
        return Err(BackendError::invalid_input("invalid cidr value"));
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == ':' || ch == '/')
    {
        return Err(BackendError::invalid_input(
            "cidr contains invalid characters",
        ));
    }
    Ok(())
}

impl RuntimeControl {
    fn authoritative_transport_round_trip(
        &self,
        remote_addr: SocketAddr,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<AuthoritativeTransportResponse, BackendError> {
        self.authoritative_round_trip(remote_addr, payload, timeout)
    }

    fn authoritative_transport_send(
        &self,
        remote_addr: SocketAddr,
        payload: Vec<u8>,
    ) -> Result<AuthoritativeTransportIdentity, BackendError> {
        self.authoritative_send(remote_addr, payload)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;
    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::prelude::*;
    use boringtun::x25519::{PublicKey, StaticSecret};
    use rustynet_backend_api::{
        BackendErrorKind, ExitMode, NodeId, PeerConfig, Route, RouteKind, RuntimeContext,
        SocketEndpoint, TunnelBackend,
    };

    use super::LinuxUserspaceSharedBackend;
    use super::engine::UserspaceEngine;
    use super::socket::{
        RefuseAllSocketProtector, SocketProtector, TransportError, TransportFd,
        TransportSocketProvider, port_released_within_budget,
    };
    use super::tun::{
        TestExitModeBehavior, TestRouteBehavior, TestTunBehavior, TestTunLifecycle,
        TunExitModeMutation, TunRouteMutation, TunRouteMutationKind,
    };
    use crate::userspace_shared::runtime::RecordedAuthoritativeTransportOperationKind;

    static UNIQUE_PATH_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn runtime_context() -> RuntimeContext {
        RuntimeContext {
            local_node: NodeId::new("phase2-local").expect("valid node id"),
            interface_name: "rustynet0".to_owned(),
            mesh_cidr: "100.64.0.0/10".to_owned(),
            local_cidr: "100.64.0.1/32".to_owned(),
        }
    }

    #[cfg(not(target_os = "android"))]
    fn backend_with_test_tun_lifecycle(
        private_key_path: &Path,
        listen_port: u16,
        tun_lifecycle: TestTunLifecycle,
    ) -> LinuxUserspaceSharedBackend {
        LinuxUserspaceSharedBackend::new_with_tun_lifecycle(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
            Box::new(tun_lifecycle),
        )
        .expect("backend should construct")
    }

    fn unique_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should move forward")
            .as_nanos();
        let counter = UNIQUE_PATH_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rustynet-userspace-shared-{name}-{}-{nanos}-{counter}.key",
            std::process::id(),
        ))
    }

    fn write_private_key(bytes: [u8; 32]) -> PathBuf {
        let path = unique_path("valid");
        fs::write(&path, format!("{}\n", BASE64_STANDARD.encode(bytes)))
            .expect("private key should be written");
        path
    }

    fn write_invalid_private_key() -> PathBuf {
        let path = unique_path("invalid");
        fs::write(&path, "not-a-valid-wireguard-key\n").expect("invalid key should be written");
        path
    }

    /// Reserve a port by binding it and KEEPING the socket, returning both.
    ///
    /// The caller must bind the returned socket to a named variable and hand it
    /// to the backend via `adopt_prebound_socket_for_test`. Two spellings look
    /// equivalent and silently reintroduce the race this exists to remove,
    /// because they drop the socket at the end of the statement and free the
    /// port again — measured on this host, both let an immediate re-bind of the
    /// same port succeed:
    ///
    /// ```text
    /// let (_, port) = reserve_listen_port();   // WRONG: port released
    /// let port = reserve_listen_port().1;      // WRONG: port released
    /// let (_reserved, port) = reserve_listen_port();  // right
    /// ```
    ///
    /// Neither wrong form is a compile error or a clippy warning, and no test
    /// fails on them, so the convention is the only guard. Sites that need a
    /// port nothing will ever bind — a fake peer endpoint — should not take a
    /// reservation at all; a plain constant is both sufficient and safer.
    /// A port for a backend that must never reach its bind.
    ///
    /// `validate_listen_port` rejects 0, so a placeholder still has to be a legal
    /// port; this one is above the WireGuard default and below the ephemeral
    /// ranges either OS hands out (macOS 49152+, Linux 32768+), so it cannot
    /// collide with a real bind elsewhere in the suite.
    const UNBOUND_PLACEHOLDER_PORT: u16 = 30_001;

    fn reserve_listen_port() -> (UdpSocket, u16) {
        let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))
            .expect("ephemeral port should be available");
        let port = socket.local_addr().expect("local addr").port();
        (socket, port)
    }

    fn free_listen_port() -> u16 {
        let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))
            .expect("ephemeral port should be available");
        socket.local_addr().expect("local addr").port()
    }

    fn backend_loopback_addr(listen_port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], listen_port))
    }

    fn sample_peer(name: &str, endpoint: SocketAddr) -> PeerConfig {
        PeerConfig {
            node_id: NodeId::new(name).expect("valid node id"),
            endpoint: SocketEndpoint {
                addr: endpoint.ip(),
                port: endpoint.port(),
            },
            public_key: [31; 32],
            allowed_ips: vec!["100.64.1.0/24".to_owned()],
            persistent_keepalive_secs: None,
            preshared_key: None,
        }
    }

    fn peer_public_key(private_key: [u8; 32]) -> [u8; 32] {
        let private_key = StaticSecret::from(private_key);
        let public_key = PublicKey::from(&private_key);
        *public_key.as_bytes()
    }

    fn peer_config(
        name: &str,
        endpoint: SocketAddr,
        public_key: [u8; 32],
        allowed_ips: Vec<&str>,
    ) -> PeerConfig {
        PeerConfig {
            node_id: NodeId::new(name).expect("valid node id"),
            endpoint: SocketEndpoint {
                addr: endpoint.ip(),
                port: endpoint.port(),
            },
            public_key,
            allowed_ips: allowed_ips.into_iter().map(str::to_string).collect(),
            persistent_keepalive_secs: None,
            preshared_key: None,
        }
    }

    fn route(destination_cidr: &str, kind: RouteKind) -> Route {
        Route {
            destination_cidr: destination_cidr.to_owned(),
            via_node: NodeId::new("phase1-route-node").expect("valid node id"),
            kind,
        }
    }

    fn build_ipv4_udp_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total_len = 20 + 8 + payload.len();
        let udp_len = 8 + payload.len();
        let mut packet = Vec::with_capacity(total_len);
        packet.extend_from_slice(&[
            0x45,
            0x00, // version/ihl, dscp/ecn
            ((total_len >> 8) & 0xff) as u8,
            (total_len & 0xff) as u8,
            0x00,
            0x01, // identification
            0x00,
            0x00, // flags/fragment
            64,   // ttl
            17,   // udp
            0x00,
            0x00, // checksum ignored by boringtun
        ]);
        packet.extend_from_slice(&src.octets());
        packet.extend_from_slice(&dst.octets());
        packet.extend_from_slice(&[
            0x13,
            0x88, // src port 5000
            0x13,
            0x89, // dst port 5001
            ((udp_len >> 8) & 0xff) as u8,
            (udp_len & 0xff) as u8,
            0x00,
            0x00, // checksum ignored
        ]);
        packet.extend_from_slice(payload);
        packet
    }

    fn wait_for<T>(timeout: Duration, mut check: impl FnMut() -> Option<T>) -> T {
        let start = std::time::Instant::now();
        loop {
            if let Some(value) = check() {
                return value;
            }
            if start.elapsed() >= timeout {
                panic!("condition was not satisfied within {timeout:?}");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_identity_is_absent_before_start() {
        let private_key_path = write_private_key([7; 32]);
        let backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            free_listen_port(),
        )
        .expect("backend should construct");

        assert!(backend.authoritative_transport_identity().is_none());

        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_reports_worker_owned_identity_after_start() {
        let private_key_path = write_private_key([9; 32]);
        let listen_port = free_listen_port();
        let expected_addr = SocketAddr::from(([0, 0, 0, 0], listen_port));
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");

        let identity = backend
            .authoritative_transport_identity()
            .expect("identity should exist after start");
        assert_eq!(identity.local_addr, expected_addr);
        assert_eq!(
            backend
                .worker_local_addr_for_test()
                .expect("worker local addr query should succeed"),
            Some(expected_addr)
        );
        assert_eq!(
            tun_state.snapshot(),
            super::tun::TunTestSnapshot {
                prepare_calls: 1,
                cleanup_calls: 0,
                live_handles: 1,
                last_interface_name: Some("rustynet0".to_owned()),
                last_local_cidr: Some("100.64.0.1/32".to_owned()),
                last_cleanup_interface_name: None,
                route_reconcile_calls: 0,
                last_route_interface_name: None,
                programmed_route_cidrs: Vec::new(),
                route_mutations: Vec::new(),
                exit_mode_reconcile_calls: 0,
                last_exit_mode_target: None,
                current_exit_mode: ExitMode::Off,
                exit_mode_mutations: Vec::new(),
                queued_inbound_packets: 0,
            }
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_start_failure_before_tun_open_leaves_socket_unbound() {
        let private_key_path = write_invalid_private_key();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend = backend_with_test_tun_lifecycle(
            private_key_path.as_path(),
            UNBOUND_PLACEHOLDER_PORT,
            tun_lifecycle,
        );

        let err = backend
            .start(runtime_context())
            .expect_err("an invalid private key must fail the start");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(backend.authoritative_transport_identity().is_none());
        assert!(backend.worker_exit_count_for_test().is_none());

        // What this test is really for: ORDER. The key is loaded before anything
        // is acquired, so an invalid key must fail before the TUN is prepared and
        // before the socket is bound — which is what the test's name asserts.
        //
        // It used to prove that by re-binding `listen_port` and expecting it free.
        // That proved nothing: the key fails at `from_private_key_file`, ahead of
        // the bind, so the port was never bound and a successful re-bind was
        // guaranteed regardless of the code under test. It was worse than vacuous
        // — it re-bound a port this process did not hold, so it could only ever
        // fail because something else on the machine had taken it. The stale
        // `expect` string it carried ("should fail after socket bind") was
        // evidence the ordering had already drifted once.
        //
        // `prepare_calls: 0` asserts the ordering directly and cannot flake.
        assert_eq!(
            tun_state.snapshot().prepare_calls,
            0,
            "an invalid private key must fail before the TUN is prepared, which is \
             also what guarantees the socket was never bound"
        );

        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn userspace_engine_rejects_degenerate_all_zero_private_key() {
        // CRY-06 convention: an all-zero static private key is a publicly
        // derivable identity, so loading one must fail closed exactly like
        // rustynet-crypto's WeakMaterial rejects — never mint an engine from
        // it. A blank/corrupted key file would otherwise come up "healthy".
        let private_key_path = write_private_key([0u8; 32]);

        let err = UserspaceEngine::from_private_key_file(&private_key_path)
            .expect_err("an all-zero private key must be rejected");

        assert!(
            err.message.contains("degenerate"),
            "expected degenerate-key error, got: {err}"
        );

        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn userspace_engine_bounds_private_key_file_read_before_buffering() {
        // Same class as the rustynetd secret-read bounds: a misprovisioned or
        // special-file key path must be refused at read time by size, not
        // fully buffered before the base64 decoder rejects it.
        let oversized_path = unique_path("oversized");
        fs::write(
            &oversized_path,
            "A".repeat(<super::engine::UserspaceEngine>::MAX_PRIVATE_KEY_FILE_BYTES as usize + 1),
        )
        .expect("oversized key file should be written");

        let err = UserspaceEngine::from_private_key_file(&oversized_path)
            .expect_err("an over-cap key file must be refused before buffering");

        assert!(
            err.message.contains("byte cap"),
            "expected byte-cap error, got: {err}"
        );

        let _ = fs::remove_file(oversized_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_tun_setup_failure_is_fail_closed_without_worker_or_identity()
    {
        let private_key_path = write_private_key([10; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::with_behavior(TestTunBehavior::FailBeforeOpen(
            "linux userspace-shared test TUN setup failed".to_owned(),
        ));
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        let err = backend
            .start(runtime_context())
            .expect_err("TUN setup failure should fail closed");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(
            err.message
                .contains("linux userspace-shared test TUN setup failed")
        );
        assert!(backend.authoritative_transport_identity().is_none());
        assert!(backend.worker_exit_count_for_test().is_none());
        assert_eq!(
            tun_state.snapshot(),
            super::tun::TunTestSnapshot {
                prepare_calls: 1,
                cleanup_calls: 0,
                live_handles: 0,
                last_interface_name: Some("rustynet0".to_owned()),
                last_local_cidr: Some("100.64.0.1/32".to_owned()),
                last_cleanup_interface_name: None,
                route_reconcile_calls: 0,
                last_route_interface_name: None,
                programmed_route_cidrs: Vec::new(),
                route_mutations: Vec::new(),
                exit_mode_reconcile_calls: 0,
                last_exit_mode_target: None,
                current_exit_mode: ExitMode::Off,
                exit_mode_mutations: Vec::new(),
                queued_inbound_packets: 0,
            }
        );

        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_adopts_the_reserved_socket_rather_than_rebinding_its_port() {
        // Proves handover by IDENTITY, not by "it started successfully".
        //
        // A test that merely constructs backends from reserved sockets and
        // checks they all start proves nothing: releasing the reservation also
        // lets them all start, in a quiet process with nobody competing. That is
        // exactly why the race survived this suite for so long.
        //
        // So: send a datagram to the reserved port BEFORE the backend starts. It
        // lands in that socket's receive buffer. If the backend adopts the
        // socket, the buffered datagram is still there and the engine records it
        // as ciphertext ingress. If the backend instead re-binds the port, the
        // reserved socket is dropped and the datagram is destroyed with it —
        // zero ingress, deterministically, with no dependence on timing or on
        // another process competing for the port.
        let private_key_path = write_private_key([37; 32]);
        let (reserved, listen_port) = reserve_listen_port();

        let sender = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("sender socket should bind");
        sender
            .send_to(b"pre-start-marker", backend_loopback_addr(listen_port))
            .expect("marker should be sent to the reserved port");

        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend.adopt_prebound_socket_for_test(reserved);

        backend
            .start(runtime_context())
            .expect("backend should start on the adopted socket");

        let ingress = wait_for(Duration::from_secs(2), || {
            let recorded = backend
                .recorded_peer_ciphertext_ingress_for_test()
                .expect("ingress query should succeed");
            if recorded
                .iter()
                .any(|entry| entry.payload == b"pre-start-marker")
            {
                Some(recorded)
            } else {
                None
            }
        });
        assert!(
            ingress
                .iter()
                .any(|entry| entry.payload == b"pre-start-marker"),
            "the datagram buffered in the reserved socket before start must survive, \
             which is only true if the backend adopted that socket instead of re-binding its port"
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_socket_bind_failure_cleans_up_tun_without_downgrade() {
        let private_key_path = write_private_key([12; 32]);
        let listen_port = free_listen_port();
        let reserved = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], listen_port)))
            .expect("listen port should be reservable for bind failure");
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        let err = backend
            .start(runtime_context())
            .expect_err("socket bind failure should fail closed");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(backend.authoritative_transport_identity().is_none());
        assert!(backend.worker_exit_count_for_test().is_none());
        assert_eq!(
            tun_state.snapshot(),
            super::tun::TunTestSnapshot {
                prepare_calls: 1,
                cleanup_calls: 1,
                live_handles: 0,
                last_interface_name: Some("rustynet0".to_owned()),
                last_local_cidr: Some("100.64.0.1/32".to_owned()),
                last_cleanup_interface_name: Some("rustynet0".to_owned()),
                route_reconcile_calls: 0,
                last_route_interface_name: None,
                programmed_route_cidrs: Vec::new(),
                route_mutations: Vec::new(),
                exit_mode_reconcile_calls: 0,
                last_exit_mode_target: None,
                current_exit_mode: ExitMode::Off,
                exit_mode_mutations: Vec::new(),
                queued_inbound_packets: 0,
            }
        );
        assert!(
            backend.transport_socket_identity_blocker().is_none(),
            "userspace-shared backend must not silently downgrade to the command-only blocker"
        );

        drop(reserved);
        let _ = fs::remove_file(private_key_path);
    }

    /// A provider that hands the backend a socket the test reserved. The
    /// reservation is consumed on the first open. The backend, not the
    /// provider, protects the socket.
    struct ReservedSocketProvider {
        reserved: std::sync::Mutex<Option<UdpSocket>>,
    }

    impl TransportSocketProvider for ReservedSocketProvider {
        fn open_transport(
            &self,
            _generation: u64,
            _listen_port: u16,
        ) -> Result<UdpSocket, TransportError> {
            self.reserved
                .lock()
                .expect("reservation lock")
                .take()
                .ok_or_else(|| {
                    TransportError::Io(std::io::Error::other("reservation already consumed"))
                })
        }
    }

    /// Accepts every protect and counts the calls.
    struct CountingAcceptProtector {
        calls: Arc<AtomicUsize>,
    }

    impl SocketProtector for CountingAcceptProtector {
        fn protect(&self, _fd: TransportFd, _generation: u64) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            true
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_protect_refusal_fails_start_closed() {
        let private_key_path = write_private_key([41; 32]);
        let (reserved, listen_port) = reserve_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);
        backend.set_transport_seam_for_test(
            Box::new(ReservedSocketProvider {
                reserved: std::sync::Mutex::new(Some(reserved)),
            }),
            Box::new(RefuseAllSocketProtector),
        );

        let err = backend
            .start(runtime_context())
            .expect_err("a refused protect must fail the start");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(
            err.message.contains("protect refused"),
            "the refusal must be named in the error, got: {}",
            err.message
        );
        assert!(backend.authoritative_transport_identity().is_none());
        assert!(backend.worker_exit_count_for_test().is_none());
        assert_eq!(
            tun_state.snapshot().cleanup_calls,
            1,
            "a failed socket open must clean up the TUN it prepared"
        );
        // The backend dropped the refused socket: nothing holds its port now.
        assert!(
            port_released_within_budget(listen_port),
            "the refused socket must be closed"
        );

        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_runs_on_the_socket_the_transport_provider_returned() {
        // Same identity proof as the adopted-socket test: a datagram buffered in
        // the provider's socket before start must be ingested by the runtime.
        // That is only possible if the runtime runs on the provider's socket.
        let private_key_path = write_private_key([43; 32]);
        let (reserved, listen_port) = reserve_listen_port();

        let sender = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("sender socket should bind");
        sender
            .send_to(b"provider-marker", backend_loopback_addr(listen_port))
            .expect("marker should be sent to the provider's socket");

        let protects = Arc::new(AtomicUsize::new(0));
        let tun_lifecycle = TestTunLifecycle::new();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);
        backend.set_transport_seam_for_test(
            Box::new(ReservedSocketProvider {
                reserved: std::sync::Mutex::new(Some(reserved)),
            }),
            Box::new(CountingAcceptProtector {
                calls: Arc::clone(&protects),
            }),
        );

        backend
            .start(runtime_context())
            .expect("a protected start should succeed");
        assert_eq!(
            protects.load(Ordering::SeqCst),
            1,
            "the provider must protect the socket exactly once before it is used"
        );
        let identity = backend
            .authoritative_transport_identity()
            .expect("identity should exist after start");
        assert_eq!(
            identity.local_addr,
            SocketAddr::from(([0, 0, 0, 0], listen_port))
        );

        let ingress = wait_for(Duration::from_secs(2), || {
            let recorded = backend
                .recorded_peer_ciphertext_ingress_for_test()
                .expect("ingress query should succeed");
            if recorded
                .iter()
                .any(|entry| entry.payload == b"provider-marker")
            {
                Some(recorded)
            } else {
                None
            }
        });
        assert!(
            ingress
                .iter()
                .any(|entry| entry.payload == b"provider-marker"),
            "the datagram buffered in the provider's socket must be ingested by the runtime"
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_shutdown_clears_identity() {
        let private_key_path = write_private_key([11; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend.shutdown().expect("shutdown should succeed");

        assert!(backend.authoritative_transport_identity().is_none());
        assert_eq!(
            tun_state.snapshot(),
            super::tun::TunTestSnapshot {
                prepare_calls: 1,
                cleanup_calls: 1,
                live_handles: 0,
                last_interface_name: Some("rustynet0".to_owned()),
                last_local_cidr: Some("100.64.0.1/32".to_owned()),
                last_cleanup_interface_name: Some("rustynet0".to_owned()),
                route_reconcile_calls: 0,
                last_route_interface_name: None,
                programmed_route_cidrs: Vec::new(),
                route_mutations: Vec::new(),
                exit_mode_reconcile_calls: 1,
                last_exit_mode_target: Some(ExitMode::Off),
                current_exit_mode: ExitMode::Off,
                exit_mode_mutations: vec![
                    TunExitModeMutation::DeleteTable,
                    TunExitModeMutation::DeletePriority,
                ],
                queued_inbound_packets: 0,
            }
        );
        let rebound = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], listen_port)))
            .expect("listen port should be released after shutdown");
        drop(rebound);

        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_recovers_dead_worker_before_configure_peer() {
        let private_key_path = write_private_key([13; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);
        let peer_one = peer_config(
            "peer-one",
            backend_loopback_addr(41001),
            peer_public_key([1; 32]),
            vec!["100.64.11.0/24"],
        );
        let peer_two = peer_config(
            "peer-two",
            backend_loopback_addr(41002),
            peer_public_key([2; 32]),
            vec!["100.64.12.0/24"],
        );

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .configure_peer(peer_one.clone())
            .expect("first peer configure should succeed");

        tun_state.set_next_recv_error("phase10 simulated TUN receive failure");
        wait_for(Duration::from_secs(1), || {
            (backend.current_peer_endpoint(&peer_one.node_id).is_err()).then_some(())
        });

        backend
            .configure_peer(peer_two.clone())
            .expect("backend should recover and configure the new peer");

        let snapshot = tun_state.snapshot();
        assert_eq!(snapshot.prepare_calls, 2);
        assert_eq!(snapshot.cleanup_calls, 1);
        assert_eq!(snapshot.live_handles, 1);
        assert_eq!(
            backend
                .current_peer_endpoint(&peer_one.node_id)
                .expect("recovered backend should expose first peer endpoint"),
            Some(peer_one.endpoint)
        );
        assert_eq!(
            backend
                .current_peer_endpoint(&peer_two.node_id)
                .expect("recovered backend should expose second peer endpoint"),
            Some(peer_two.endpoint)
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_recovers_dead_worker_before_route_reconcile() {
        let private_key_path = write_private_key([14; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);
        let mesh_route = route("100.64.130.0/24", RouteKind::Mesh);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        tun_state.set_next_recv_error("phase10 simulated TUN receive failure before route apply");
        // Wait on the monotonic exit counter, not on a live/dead pair of control
        // round trips. The obvious-looking "generation resolves AND local_addr
        // errors" condition is only ever true in the single worker-loop pass
        // where the worker answers the first request and then dies before the
        // second one lands: both calls share one RuntimeControl channel, so once
        // the worker is gone both return Err and the condition can never be
        // satisfied again. Losing that race left the test polling a permanently
        // unsatisfiable predicate until the budget expired, which is what made it
        // flaky. `worker_exit_count_for_test` latches, so no scheduling delay can
        // step over the transition.
        wait_for(Duration::from_secs(1), || {
            (backend.worker_exit_count_for_test().unwrap_or_default() > 0).then_some(())
        });

        backend
            .apply_routes(vec![mesh_route.clone()])
            .expect("backend should recover and replay routes");

        let snapshot = tun_state.snapshot();
        assert_eq!(snapshot.prepare_calls, 2);
        assert_eq!(snapshot.cleanup_calls, 1);
        assert_eq!(snapshot.live_handles, 1);
        assert_eq!(
            snapshot.programmed_route_cidrs,
            vec![mesh_route.destination_cidr]
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_recovers_dead_worker_before_authoritative_round_trip() {
        let private_key_path = write_private_key([15; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);
        let peer = peer_config(
            "peer-one",
            backend_loopback_addr(41003),
            peer_public_key([3; 32]),
            vec!["100.64.13.0/24"],
        );
        let mesh_route = route("100.64.150.0/24", RouteKind::Mesh);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .configure_peer(peer.clone())
            .expect("peer configure should succeed");
        backend
            .apply_routes(vec![mesh_route.clone()])
            .expect("route apply should succeed");
        backend
            .set_exit_mode(ExitMode::FullTunnel)
            .expect("exit mode should set");
        let initial_generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");

        tun_state.set_next_recv_error("phase10 simulated TUN receive failure before round trip");
        wait_for(Duration::from_secs(1), || {
            (backend.worker_exit_count_for_test().unwrap_or_default() > 0).then_some(())
        });
        assert!(
            backend.authoritative_transport_identity().is_none(),
            "dead worker identity must not be advertised"
        );

        let remote = UdpSocket::bind("127.0.0.1:0").expect("remote bind");
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("remote read timeout");
        let remote_addr = remote.local_addr().expect("remote addr");
        let responder = thread::spawn(move || {
            let mut buffer = [0u8; 128];
            let (len, worker_addr) = remote.recv_from(&mut buffer).expect("round trip request");
            assert_eq!(&buffer[..len], b"stun-after-recovery");
            remote
                .send_to(b"stun-after-recovery-ok", worker_addr)
                .expect("round trip response");
        });

        let response = backend
            .authoritative_transport_round_trip(
                remote_addr,
                b"stun-after-recovery",
                Duration::from_secs(1),
            )
            .expect("authoritative round trip should recover worker");

        responder.join().expect("responder should finish");
        assert_eq!(response.payload, b"stun-after-recovery-ok");
        let recovered_generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed after recovery")
            .expect("generation should exist after recovery");
        let snapshot = tun_state.snapshot();
        assert_ne!(initial_generation, recovered_generation);
        assert_eq!(snapshot.prepare_calls, 2);
        assert_eq!(snapshot.cleanup_calls, 1);
        assert_eq!(snapshot.live_handles, 1);
        assert_eq!(
            snapshot.programmed_route_cidrs,
            vec![mesh_route.destination_cidr]
        );
        assert_eq!(snapshot.current_exit_mode, ExitMode::FullTunnel);
        assert_eq!(
            backend
                .current_peer_endpoint(&peer.node_id)
                .expect("peer endpoint should survive replay"),
            Some(peer.endpoint)
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_recovers_dead_worker_before_authoritative_send() {
        let private_key_path = write_private_key([16; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        let initial_generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");

        tun_state.set_next_recv_error("phase10 simulated TUN receive failure before send");
        wait_for(Duration::from_secs(1), || {
            (backend.worker_exit_count_for_test().unwrap_or_default() > 0).then_some(())
        });
        assert!(
            backend.authoritative_transport_identity().is_none(),
            "dead worker identity must not be advertised"
        );

        let remote = UdpSocket::bind("127.0.0.1:0").expect("remote bind");
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("remote read timeout");
        let remote_addr = remote.local_addr().expect("remote addr");
        let identity = backend
            .authoritative_transport_send(remote_addr, b"relay-after-recovery")
            .expect("authoritative send should recover worker");

        let mut buffer = [0u8; 128];
        let (len, worker_addr) = remote.recv_from(&mut buffer).expect("send datagram");
        assert_eq!(&buffer[..len], b"relay-after-recovery");
        assert_eq!(worker_addr.port(), identity.local_addr.port());
        let recovered_generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed after recovery")
            .expect("generation should exist after recovery");
        assert_ne!(initial_generation, recovered_generation);
        assert_eq!(tun_state.snapshot().prepare_calls, 2);
        assert_eq!(tun_state.snapshot().cleanup_calls, 1);

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_apply_routes_reconciles_non_default_routes_and_preserves_transport_identity()
     {
        let private_key_path = write_private_key([40; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);
        let mesh_route = route("100.64.20.0/24", RouteKind::Mesh);
        let exit_default = route("0.0.0.0/0", RouteKind::ExitNodeDefault);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        let identity_before = backend
            .authoritative_transport_identity()
            .expect("identity should exist after start");
        let generation_before = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");

        backend
            .apply_routes(vec![mesh_route.clone(), exit_default])
            .expect("route reconciliation should succeed");

        let identity_after = backend
            .authoritative_transport_identity()
            .expect("identity should remain available after route reconciliation");
        let generation_after = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");
        let snapshot = tun_state.snapshot();

        assert_eq!(identity_before, identity_after);
        assert_eq!(generation_before, generation_after);
        assert_eq!(snapshot.route_reconcile_calls, 1);
        assert_eq!(
            snapshot.last_route_interface_name,
            Some("rustynet0".to_owned())
        );
        assert_eq!(
            snapshot.programmed_route_cidrs,
            vec!["100.64.20.0/24".to_owned()]
        );
        assert_eq!(
            snapshot.route_mutations,
            vec![TunRouteMutation {
                kind: TunRouteMutationKind::Replace,
                destination_cidr: "100.64.20.0/24".to_owned(),
            }]
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_apply_routes_removes_stale_routes() {
        let private_key_path = write_private_key([41; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);
        let first_mesh = route("100.64.30.0/24", RouteKind::Mesh);
        let retained_exit_lan = route("192.168.50.0/24", RouteKind::ExitNodeLan);
        let replacement_mesh = route("100.64.40.0/24", RouteKind::Mesh);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .apply_routes(vec![first_mesh.clone(), retained_exit_lan.clone()])
            .expect("initial route apply should succeed");
        backend
            .apply_routes(vec![retained_exit_lan.clone(), replacement_mesh.clone()])
            .expect("route update should succeed");

        let snapshot = tun_state.snapshot();
        assert_eq!(snapshot.route_reconcile_calls, 2);
        assert_eq!(
            snapshot.programmed_route_cidrs,
            vec!["192.168.50.0/24".to_owned(), "100.64.40.0/24".to_owned(),]
        );
        assert!(
            snapshot.route_mutations.iter().any(|mutation| {
                mutation.kind == TunRouteMutationKind::Delete
                    && mutation.destination_cidr == "100.64.30.0/24"
            }),
            "stale backend-programmed routes must be removed during reconciliation"
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_apply_routes_failure_rolls_back_without_runtime_state_drift()
    {
        let private_key_path = write_private_key([42; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);
        let stable_route = route("100.64.60.0/24", RouteKind::Mesh);
        let failing_route = route("100.64.70.0/24", RouteKind::Mesh);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .apply_routes(vec![stable_route.clone()])
            .expect("initial route apply should succeed");

        tun_state.set_route_behavior(TestRouteBehavior::FailOnReplace {
            cidr: failing_route.destination_cidr.clone(),
            message: "phase1 route replace failure".to_owned(),
        });
        let err = backend
            .apply_routes(vec![failing_route.clone()])
            .expect_err("route apply should fail closed when helper route programming fails");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(err.message.contains("phase1 route replace failure"));

        let snapshot_after_failure = tun_state.snapshot();
        assert_eq!(
            snapshot_after_failure.programmed_route_cidrs,
            vec!["100.64.60.0/24".to_owned()]
        );

        tun_state.set_route_behavior(TestRouteBehavior::Succeed);
        backend.apply_routes(vec![failing_route.clone()]).expect(
            "later route reconciliation should still use the last successful backend state",
        );

        let snapshot_after_recovery = tun_state.snapshot();
        assert_eq!(
            snapshot_after_recovery.programmed_route_cidrs,
            vec!["100.64.70.0/24".to_owned()]
        );
        assert!(
            snapshot_after_recovery
                .route_mutations
                .iter()
                .any(|mutation| {
                    mutation.kind == TunRouteMutationKind::Delete
                        && mutation.destination_cidr == "100.64.60.0/24"
                }),
            "the backend must retain the previous successful route set until recovery succeeds"
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_apply_routes_delete_failure_rolls_back_without_residue() {
        let private_key_path = write_private_key([44; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);
        let stale_route = route("100.64.80.0/24", RouteKind::Mesh);
        let replacement_route = route("100.64.90.0/24", RouteKind::Mesh);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .apply_routes(vec![stale_route.clone()])
            .expect("initial route apply should succeed");

        tun_state.set_route_behavior(TestRouteBehavior::FailOnDelete {
            cidr: stale_route.destination_cidr.clone(),
            message: "phase1 route delete failure".to_owned(),
        });
        let err = backend
            .apply_routes(vec![replacement_route.clone()])
            .expect_err("stale-route deletion failure must fail closed");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(err.message.contains("phase1 route delete failure"));

        let snapshot = tun_state.snapshot();
        assert_eq!(
            snapshot.programmed_route_cidrs,
            vec!["100.64.80.0/24".to_owned()]
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_apply_routes_rejects_invalid_cidr_without_mutation() {
        let private_key_path = write_private_key([43; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");

        let err = backend
            .apply_routes(vec![route("not-a-cidr", RouteKind::Mesh)])
            .expect_err("invalid route input must fail closed");
        assert_eq!(err.kind, BackendErrorKind::InvalidInput);

        let snapshot = tun_state.snapshot();
        assert_eq!(snapshot.route_reconcile_calls, 0);
        assert!(snapshot.programmed_route_cidrs.is_empty());
        assert!(snapshot.route_mutations.is_empty());

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_set_exit_mode_full_tunnel_programs_backend_exit_state() {
        let private_key_path = write_private_key([45; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        let identity_before = backend
            .authoritative_transport_identity()
            .expect("identity should exist after start");
        let generation_before = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");

        backend
            .set_exit_mode(ExitMode::FullTunnel)
            .expect("full tunnel exit mode should apply");

        let identity_after = backend
            .authoritative_transport_identity()
            .expect("identity should remain available after exit-mode apply");
        let generation_after = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");
        let snapshot = tun_state.snapshot();

        assert_eq!(identity_before, identity_after);
        assert_eq!(generation_before, generation_after);
        assert_eq!(snapshot.exit_mode_reconcile_calls, 1);
        assert_eq!(snapshot.last_exit_mode_target, Some(ExitMode::FullTunnel));
        assert_eq!(snapshot.current_exit_mode, ExitMode::FullTunnel);
        assert_eq!(
            snapshot.exit_mode_mutations,
            vec![
                TunExitModeMutation::DeleteTable,
                TunExitModeMutation::DeletePriority,
                TunExitModeMutation::AddPriority,
            ]
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_set_exit_mode_off_clears_full_tunnel_state() {
        let private_key_path = write_private_key([46; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .set_exit_mode(ExitMode::FullTunnel)
            .expect("full tunnel exit mode should apply");
        backend
            .set_exit_mode(ExitMode::Off)
            .expect("turning exit mode off should succeed");

        let snapshot = tun_state.snapshot();
        assert_eq!(snapshot.exit_mode_reconcile_calls, 2);
        assert_eq!(snapshot.last_exit_mode_target, Some(ExitMode::Off));
        assert_eq!(snapshot.current_exit_mode, ExitMode::Off);
        assert_eq!(
            snapshot.exit_mode_mutations,
            vec![
                TunExitModeMutation::DeleteTable,
                TunExitModeMutation::DeletePriority,
                TunExitModeMutation::AddPriority,
                TunExitModeMutation::DeleteTable,
                TunExitModeMutation::DeletePriority,
            ]
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_set_exit_mode_add_failure_rolls_back_to_off() {
        let private_key_path = write_private_key([47; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");

        tun_state.set_exit_mode_behavior(TestExitModeBehavior::FailOnAddPriority {
            message: "phase2 exit add failure".to_owned(),
        });
        let err = backend
            .set_exit_mode(ExitMode::FullTunnel)
            .expect_err("exit-mode add failure must fail closed");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(err.message.contains("phase2 exit add failure"));

        let snapshot = tun_state.snapshot();
        assert_eq!(snapshot.current_exit_mode, ExitMode::Off);
        assert_eq!(snapshot.last_exit_mode_target, Some(ExitMode::FullTunnel));

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_set_exit_mode_delete_failure_rolls_back_to_previous_mode() {
        let private_key_path = write_private_key([48; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .set_exit_mode(ExitMode::FullTunnel)
            .expect("full tunnel exit mode should apply");

        tun_state.set_exit_mode_behavior(TestExitModeBehavior::FailOnDeletePriority {
            message: "phase2 exit delete failure".to_owned(),
        });
        let err = backend
            .set_exit_mode(ExitMode::Off)
            .expect_err("exit-mode delete failure must fail closed");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(err.message.contains("phase2 exit delete failure"));

        let snapshot = tun_state.snapshot();
        assert_eq!(snapshot.current_exit_mode, ExitMode::FullTunnel);
        assert_eq!(snapshot.last_exit_mode_target, Some(ExitMode::Off));

        tun_state.set_exit_mode_behavior(TestExitModeBehavior::Succeed);
        backend
            .set_exit_mode(ExitMode::Off)
            .expect("exit mode should clear once helper failures are removed");
        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_set_exit_mode_delete_table_failure_rolls_back_to_previous_mode()
     {
        let private_key_path = write_private_key([50; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .set_exit_mode(ExitMode::FullTunnel)
            .expect("full tunnel exit mode should apply");

        tun_state.set_exit_mode_behavior(TestExitModeBehavior::FailOnDeleteTable {
            message: "phase2 exit delete-table failure".to_owned(),
        });
        let err = backend
            .set_exit_mode(ExitMode::Off)
            .expect_err("exit-mode delete-table failure must fail closed");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(err.message.contains("phase2 exit delete-table failure"));

        let snapshot = tun_state.snapshot();
        assert_eq!(snapshot.current_exit_mode, ExitMode::FullTunnel);

        tun_state.set_exit_mode_behavior(TestExitModeBehavior::Succeed);
        backend
            .set_exit_mode(ExitMode::Off)
            .expect("exit mode should clear once helper failures are removed");
        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_shutdown_clears_exit_mode_state() {
        let private_key_path = write_private_key([49; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .set_exit_mode(ExitMode::FullTunnel)
            .expect("full tunnel exit mode should apply");
        backend.shutdown().expect("shutdown should succeed");

        let snapshot = tun_state.snapshot();
        assert_eq!(snapshot.current_exit_mode, ExitMode::Off);
        assert_eq!(snapshot.last_exit_mode_target, Some(ExitMode::Off));
        assert!(
            snapshot.exit_mode_mutations.ends_with(&[
                TunExitModeMutation::DeleteTable,
                TunExitModeMutation::DeletePriority,
            ]),
            "shutdown must actively clear full-tunnel backend state before cleanup"
        );

        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_round_trip_fails_closed_before_start() {
        let private_key_path = write_private_key([13; 32]);
        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            free_listen_port(),
        )
        .expect("backend should construct");

        let err = backend
            .authoritative_transport_round_trip(
                "127.0.0.1:40001".parse().expect("socket addr should parse"),
                b"stun",
                Duration::from_millis(50),
            )
            .expect_err("round trip before start should fail");
        assert_eq!(err.kind, BackendErrorKind::NotRunning);

        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_round_trip_fails_closed_after_shutdown() {
        let private_key_path = write_private_key([14; 32]);
        let (listen_reserved, listen_port) = reserve_listen_port();
        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend.adopt_prebound_socket_for_test(listen_reserved);
        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend.shutdown().expect("shutdown should succeed");

        let err = backend
            .authoritative_transport_round_trip(
                backend_loopback_addr(listen_port),
                b"stun",
                Duration::from_millis(50),
            )
            .expect_err("round trip after shutdown should fail");
        assert_eq!(err.kind, BackendErrorKind::NotRunning);

        let _ = fs::remove_file(private_key_path);
    }

    /// A FAILED shutdown must still leave nothing behind. The reviewer's
    /// concern (2026-11-17, item10 follow-up): `shutdown` takes the runtime
    /// handle out before the shutdown result is known, so after a failed
    /// shutdown every peer operation answers as if the backend were down —
    /// the PF-1 sweep then treats the backend as holding no peer. That is
    /// only safe if the worker thread (engine, TUN device, authoritative
    /// socket) is REALLY gone: `RunningUserspaceRuntime::shutdown` joins the
    /// worker before returning, and the worker's Shutdown handler always
    /// exits its loop (the reply carries the error, `handle_request` returns
    /// false), so the engine state is dropped on every failure path. This
    /// test arms the test TUN's exit-table failure so the shutdown fails on
    /// a real production path (the Shutdown request's `set_exit_mode(Off)`)
    /// and pins the teardown: the failure is reported, no TUN device handle
    /// stays live, the interface cleanup still ran, and the worker's
    /// authoritative socket is gone (the listen port is rebindable). A future
    /// change that lets the worker survive a failed shutdown fails this test
    /// on the live-handle and port assertions.
    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_failed_shutdown_still_tears_the_worker_down() {
        let private_key_path = write_private_key([21; 32]);
        let listen_port = free_listen_port();
        let tun_lifecycle = TestTunLifecycle::new();
        let tun_state = tun_lifecycle.state();
        let mut backend =
            backend_with_test_tun_lifecycle(private_key_path.as_path(), listen_port, tun_lifecycle);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .configure_peer(sample_peer("peer-a", backend_loopback_addr(41002)))
            .expect("peer should configure");

        // The shutdown's `set_exit_mode(Off)` now fails on the test TUN's
        // delete-table step, so `shutdown` returns Err on a real production
        // path (the worker still exits: it replies with the error and its
        // request handler returns false).
        tun_state.set_exit_mode_behavior(TestExitModeBehavior::FailOnDeleteTable {
            message: "injected exit-table teardown failure".to_owned(),
        });
        let err = backend
            .shutdown()
            .expect_err("the injected exit-table failure must fail the shutdown");
        assert!(
            err.message.contains("injected exit-table teardown failure"),
            "the shutdown failure must be reported, not swallowed: {err}"
        );

        // The backend is down for every peer operation afterwards (the
        // desired state was cleared during shutdown), and nothing succeeds
        // against the torn-down backend.
        let remove_err = backend
            .remove_peer(&NodeId::new("peer-a").expect("valid node id"))
            .expect_err("a peer operation after a failed shutdown must be refused");
        assert_eq!(remove_err.kind, BackendErrorKind::InvalidInput);

        // The engine and its device are really gone: no TUN handle stays
        // live and the interface cleanup still ran on the failed path.
        let snapshot = tun_state.snapshot();
        assert_eq!(
            snapshot.live_handles, 0,
            "no TUN device handle may survive a failed shutdown"
        );
        assert_eq!(
            snapshot.cleanup_calls, 1,
            "the interface cleanup must still run after a failed shutdown"
        );
        assert!(backend.authoritative_transport_identity().is_none());

        // The worker thread is really gone: its authoritative socket died
        // with it, so the listen port is free again.
        let rebound = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], listen_port)))
            .expect("listen port should be released after a failed shutdown");
        drop(rebound);

        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_round_trip_rejects_configured_peer_endpoint() {
        let private_key_path = write_private_key([15; 32]);
        let (listen_reserved, listen_port) = reserve_listen_port();
        let peer_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("peer socket should bind");
        let peer_addr = peer_socket.local_addr().expect("peer addr should resolve");
        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend.adopt_prebound_socket_for_test(listen_reserved);
        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .configure_peer(sample_peer("peer-a", peer_addr))
            .expect("peer should configure");

        let err = backend
            .authoritative_transport_round_trip(peer_addr, b"control", Duration::from_millis(100))
            .expect_err("configured peer endpoint must be rejected");
        assert_eq!(err.kind, BackendErrorKind::InvalidInput);
        assert!(err.message.contains("matches a configured peer endpoint"));

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_second_concurrent_round_trip_is_rejected() {
        let private_key_path = write_private_key([16; 32]);
        let listen_port = free_listen_port();
        let remote_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("remote socket should bind");
        let remote_addr = remote_socket
            .local_addr()
            .expect("remote addr should resolve");
        let (request_seen_tx, request_seen_rx) = mpsc::channel();
        let responder = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (len, source) = remote_socket
                .recv_from(&mut buf)
                .expect("first round-trip request should arrive");
            request_seen_tx
                .send(())
                .expect("request signal should be sent");
            thread::sleep(Duration::from_millis(150));
            remote_socket
                .send_to(&buf[..len], source)
                .expect("response should be sent");
        });

        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend
            .start(runtime_context())
            .expect("backend should start successfully");

        let control = backend
            .runtime
            .as_ref()
            .expect("runtime should exist")
            .control()
            .clone();
        let first_control = control.clone();
        let first_round_trip = thread::spawn(move || {
            first_control.authoritative_round_trip(
                remote_addr,
                b"first".to_vec(),
                Duration::from_secs(1),
            )
        });

        request_seen_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("first round-trip request should be observed");

        let err = control
            .authoritative_round_trip(remote_addr, b"second".to_vec(), Duration::from_secs(1))
            .expect_err("second concurrent round trip should be rejected");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(err.message.contains("already in flight"));

        let response = first_round_trip
            .join()
            .expect("first round-trip thread should join")
            .expect("first round trip should succeed");
        assert_eq!(response.remote_addr, remote_addr);
        assert_eq!(
            response.local_addr,
            SocketAddr::from(([0, 0, 0, 0], listen_port))
        );

        responder.join().expect("responder should join");
        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_stun_round_trip_uses_same_transport_generation_as_peer_path()
    {
        let private_key_path = write_private_key([17; 32]);
        let listen_port = free_listen_port();
        let authoritative_addr = backend_loopback_addr(listen_port);
        let peer_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("peer socket should bind");
        let peer_addr = peer_socket.local_addr().expect("peer addr should resolve");
        let stun_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("stun socket should bind");
        let stun_addr = stun_socket.local_addr().expect("stun addr should resolve");
        let stun_responder = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (_len, source) = stun_socket
                .recv_from(&mut buf)
                .expect("stun request should arrive");
            stun_socket
                .send_to(b"stun-response", source)
                .expect("stun response should be sent");
        });

        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .configure_peer(sample_peer("peer-a", peer_addr))
            .expect("peer should configure");

        let generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");
        peer_socket
            .send_to(b"peer-ciphertext", authoritative_addr)
            .expect("peer ciphertext should be sent");
        // Wait on a LATCHING predicate and assert the exact count separately.
        //
        // `records.len() == 1` reads like "wait for the record to arrive", but it
        // is an equality on a collection that only grows: it is true for exactly
        // one poll's worth of state and false again the moment a second record
        // appears. Today each of these tests injects exactly one packet, so the
        // sequence is 0..0,1,1,.. and it happens to behave. If a retransmit, a
        // duplicate, or a later change to the fixture ever produces a second
        // record, the predicate becomes permanently unsatisfiable and the test
        // spends its whole budget polling before failing with a timeout that
        // names nothing — the same defect, and the same misleading symptom, as
        // the dead-worker wait at `linux_userspace_shared_backend_recovers_dead_
        // worker_before_route_reconcile`, whose fix lives on a sibling branch and
        // is NOT in this tree. That one is a live flake (roughly 2 runs in 30);
        // the six changed here have never been observed to fail.
        //
        // `!is_empty()` latches. The count is then asserted directly, so "exactly
        // one record arrived" is still enforced, but a second record fails loudly
        // and immediately instead of hanging.
        let peer_ingress = wait_for(Duration::from_secs(1), || {
            let records = backend
                .recorded_peer_ciphertext_ingress_for_test()
                .expect("peer ingress query should succeed");
            (!records.is_empty()).then_some(records)
        });
        assert_eq!(
            peer_ingress.len(),
            1,
            "exactly one peer ciphertext ingress record should be recorded"
        );

        let response = backend
            .authoritative_transport_round_trip(stun_addr, b"stun-request", Duration::from_secs(1))
            .expect("stun round trip should succeed");
        let operations = backend
            .recorded_authoritative_transport_operations_for_test()
            .expect("authoritative operations should be queryable");

        assert_eq!(response.remote_addr, stun_addr);
        assert_eq!(
            response.local_addr,
            SocketAddr::from(([0, 0, 0, 0], listen_port))
        );
        assert_eq!(response.payload, b"stun-response");
        assert_eq!(peer_ingress[0].remote_addr, peer_addr);
        assert_eq!(
            peer_ingress[0].local_addr,
            SocketAddr::from(([0, 0, 0, 0], listen_port))
        );
        assert_eq!(peer_ingress[0].transport_generation, generation);
        assert_eq!(operations.len(), 1);
        assert_eq!(
            operations[0].kind,
            RecordedAuthoritativeTransportOperationKind::RoundTrip
        );
        assert_eq!(operations[0].remote_addr, stun_addr);
        assert_eq!(
            operations[0].local_addr,
            SocketAddr::from(([0, 0, 0, 0], listen_port))
        );
        assert_eq!(operations[0].transport_generation, generation);

        stun_responder.join().expect("stun responder should join");
        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_relay_round_trip_and_send_use_same_transport_generation_as_peer_path()
     {
        let private_key_path = write_private_key([18; 32]);
        let listen_port = free_listen_port();
        let authoritative_addr = backend_loopback_addr(listen_port);
        let peer_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("peer socket should bind");
        let peer_addr = peer_socket.local_addr().expect("peer addr should resolve");
        let relay_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("relay socket should bind");
        let relay_addr = relay_socket
            .local_addr()
            .expect("relay addr should resolve");
        let (keepalive_tx, keepalive_rx) = mpsc::channel();
        let relay_worker = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (_len, source) = relay_socket
                .recv_from(&mut buf)
                .expect("relay hello should arrive");
            relay_socket
                .send_to(b"relay-ack", source)
                .expect("relay ack should be sent");
            let (len, source) = relay_socket
                .recv_from(&mut buf)
                .expect("relay keepalive should arrive");
            keepalive_tx
                .send((buf[..len].to_vec(), source))
                .expect("keepalive should be recorded");
        });

        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .configure_peer(sample_peer("peer-a", peer_addr))
            .expect("peer should configure");

        let generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");
        peer_socket
            .send_to(b"peer-ciphertext", authoritative_addr)
            .expect("peer ciphertext should be sent");
        // Latching predicate, exact count asserted separately — see the peer
        // ingress wait earlier in this file for why.
        let peer_ingress = wait_for(Duration::from_secs(1), || {
            let records = backend
                .recorded_peer_ciphertext_ingress_for_test()
                .expect("peer ingress query should succeed");
            (!records.is_empty()).then_some(records)
        });
        assert_eq!(
            peer_ingress.len(),
            1,
            "exactly one peer ciphertext ingress record should be recorded"
        );

        let response = backend
            .authoritative_transport_round_trip(relay_addr, b"relay-hello", Duration::from_secs(1))
            .expect("relay round trip should succeed");
        let identity = backend
            .authoritative_transport_send(relay_addr, b"relay-keepalive")
            .expect("relay keepalive send should succeed");
        let operations = backend
            .recorded_authoritative_transport_operations_for_test()
            .expect("authoritative operations should be queryable");
        let (keepalive_payload, observed_source) = keepalive_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("keepalive should be observed");

        assert_eq!(response.payload, b"relay-ack");
        assert_eq!(
            identity.local_addr,
            SocketAddr::from(([0, 0, 0, 0], listen_port))
        );
        assert_eq!(keepalive_payload, b"relay-keepalive");
        assert_eq!(observed_source.port(), listen_port);
        assert_eq!(operations.len(), 2);
        assert_eq!(
            operations[0].kind,
            RecordedAuthoritativeTransportOperationKind::RoundTrip
        );
        assert_eq!(operations[0].transport_generation, generation);
        assert_eq!(
            operations[1].kind,
            RecordedAuthoritativeTransportOperationKind::Send
        );
        assert_eq!(operations[1].transport_generation, generation);

        relay_worker.join().expect("relay worker should join");
        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_multi_peer_simulated_proof_uses_one_generation_for_peer_stun_and_relay_paths()
     {
        let left_private_key = [36; 32];
        let right_private_key = [37; 32];
        let left_private_key_path = write_private_key(left_private_key);
        let right_private_key_path = write_private_key(right_private_key);
        let left_port = free_listen_port();
        let right_port = free_listen_port();
        let left_identity_addr = SocketAddr::from(([0, 0, 0, 0], left_port));
        let stun_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("stun socket should bind");
        let stun_addr = stun_socket.local_addr().expect("stun addr should resolve");
        let stun_worker = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (_len, source) = stun_socket
                .recv_from(&mut buf)
                .expect("stun request should arrive");
            stun_socket
                .send_to(b"stun-proof-response", source)
                .expect("stun response should be sent");
        });
        let relay_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("relay socket should bind");
        let relay_addr = relay_socket
            .local_addr()
            .expect("relay addr should resolve");
        let (keepalive_tx, keepalive_rx) = mpsc::channel();
        let relay_worker = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (_len, source) = relay_socket
                .recv_from(&mut buf)
                .expect("relay hello should arrive");
            relay_socket
                .send_to(b"relay-proof-ack", source)
                .expect("relay ack should be sent");
            let (len, source) = relay_socket
                .recv_from(&mut buf)
                .expect("relay keepalive should arrive");
            keepalive_tx
                .send((buf[..len].to_vec(), source))
                .expect("keepalive should be recorded");
        });

        let mut left_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            left_private_key_path.to_string_lossy(),
            left_port,
        )
        .expect("left backend should construct");
        let mut right_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet1",
            right_private_key_path.to_string_lossy(),
            right_port,
        )
        .expect("right backend should construct");
        left_backend
            .start(runtime_context())
            .expect("left backend should start");
        right_backend
            .start(RuntimeContext {
                local_node: NodeId::new("phase6-right").expect("valid node id"),
                interface_name: "rustynet1".to_owned(),
                mesh_cidr: "100.64.0.0/10".to_owned(),
                local_cidr: "100.64.1.1/32".to_owned(),
            })
            .expect("right backend should start");

        left_backend
            .configure_peer(peer_config(
                "peer-right",
                backend_loopback_addr(right_port),
                peer_public_key(right_private_key),
                vec!["100.64.2.0/24"],
            ))
            .expect("left peer configure should succeed");
        right_backend
            .configure_peer(peer_config(
                "peer-left",
                backend_loopback_addr(left_port),
                peer_public_key(left_private_key),
                vec!["100.64.1.0/24"],
            ))
            .expect("right peer configure should succeed");

        let left_generation = left_backend
            .transport_generation_for_test()
            .expect("left generation query should succeed")
            .expect("left generation should exist");
        let right_generation = right_backend
            .transport_generation_for_test()
            .expect("right generation query should succeed")
            .expect("right generation should exist");
        assert_ne!(left_generation, right_generation);

        let simulated_plaintext = build_ipv4_udp_packet(
            Ipv4Addr::new(100, 64, 1, 10),
            Ipv4Addr::new(100, 64, 2, 20),
            b"phase6-simulated-proof",
        );
        left_backend
            .queue_tun_plaintext_packet_for_test(simulated_plaintext.clone())
            .expect("test TUN plaintext queue should succeed");

        let left_peer_egress = wait_for(Duration::from_secs(2), || {
            let records = left_backend
                .recorded_peer_ciphertext_egress_for_test()
                .expect("left peer egress query should succeed");
            (!records.is_empty()).then_some(records)
        });
        let right_plaintext_packets = wait_for(Duration::from_secs(2), || {
            let packets = right_backend
                .recorded_tun_outbound_packets_for_test()
                .expect("right test TUN outbound packet query should succeed");
            (!packets.is_empty()).then_some(packets)
        });

        let stun_response = left_backend
            .authoritative_transport_round_trip(
                stun_addr,
                b"stun-proof-request",
                Duration::from_secs(1),
            )
            .expect("stun round trip should succeed");
        let relay_response = left_backend
            .authoritative_transport_round_trip(
                relay_addr,
                b"relay-proof-hello",
                Duration::from_secs(1),
            )
            .expect("relay round trip should succeed");
        let relay_identity = left_backend
            .authoritative_transport_send(relay_addr, b"relay-proof-keepalive")
            .expect("relay keepalive send should succeed");
        let authoritative_operations = left_backend
            .recorded_authoritative_transport_operations_for_test()
            .expect("authoritative operations should be queryable");
        let (keepalive_payload, keepalive_source) = keepalive_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("relay keepalive should be observed");

        assert_eq!(stun_response.payload, b"stun-proof-response");
        assert_eq!(relay_response.payload, b"relay-proof-ack");
        assert_eq!(relay_identity.local_addr, left_identity_addr);
        assert_eq!(keepalive_payload, b"relay-proof-keepalive");
        assert_eq!(keepalive_source.port(), left_identity_addr.port());
        assert!(left_peer_egress.iter().all(|record| record.remote_addr
            == backend_loopback_addr(right_port)
            && record.local_addr == left_identity_addr
            && record.transport_generation == left_generation));
        assert_eq!(
            right_plaintext_packets,
            vec![simulated_plaintext],
            "the receiving backend must write the decrypted packet to its owned TUN device"
        );
        assert_eq!(authoritative_operations.len(), 3);
        assert_eq!(
            authoritative_operations[0].kind,
            RecordedAuthoritativeTransportOperationKind::RoundTrip
        );
        assert_eq!(authoritative_operations[0].remote_addr, stun_addr);
        assert_eq!(
            authoritative_operations[1].kind,
            RecordedAuthoritativeTransportOperationKind::RoundTrip
        );
        assert_eq!(authoritative_operations[1].remote_addr, relay_addr);
        assert_eq!(
            authoritative_operations[2].kind,
            RecordedAuthoritativeTransportOperationKind::Send
        );
        assert_eq!(authoritative_operations[2].remote_addr, relay_addr);
        assert!(
            authoritative_operations
                .iter()
                .all(|record| record.local_addr == left_identity_addr
                    && record.transport_generation == left_generation)
        );

        let path_generations = left_peer_egress
            .iter()
            .map(|record| record.transport_generation)
            .chain(
                authoritative_operations
                    .iter()
                    .map(|record| record.transport_generation),
            )
            .collect::<BTreeSet<_>>();
        let path_local_addrs = left_peer_egress
            .iter()
            .map(|record| record.local_addr)
            .chain(
                authoritative_operations
                    .iter()
                    .map(|record| record.local_addr),
            )
            .collect::<BTreeSet<_>>();

        assert_eq!(
            path_generations,
            BTreeSet::from([left_generation]),
            "peer ciphertext, STUN, and relay control must all traverse the same authoritative transport generation"
        );
        assert_eq!(
            path_local_addrs,
            BTreeSet::from([left_identity_addr]),
            "the simulated proof must not rely on any second authority socket in the left backend path"
        );

        stun_worker.join().expect("stun worker should join");
        relay_worker.join().expect("relay worker should join");
        left_backend
            .shutdown()
            .expect("left shutdown should succeed");
        right_backend
            .shutdown()
            .expect("right shutdown should succeed");
        let _ = fs::remove_file(left_private_key_path);
        let _ = fs::remove_file(right_private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_same_local_port_after_restart_gets_new_transport_generation()
    {
        let private_key_path = write_private_key([19; 32]);
        let (listen_reserved, listen_port) = reserve_listen_port();
        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend.adopt_prebound_socket_for_test(listen_reserved);

        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        let first_identity = backend
            .authoritative_transport_identity()
            .expect("identity should exist after start");
        let first_generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");
        backend.shutdown().expect("shutdown should succeed");

        backend
            .start(runtime_context())
            .expect("backend should restart successfully");
        let second_identity = backend
            .authoritative_transport_identity()
            .expect("identity should exist after restart");
        let second_generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");

        assert_eq!(first_identity.local_addr, second_identity.local_addr);
        assert_ne!(first_generation, second_generation);

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_programmed_state_does_not_update_handshake_without_engine_activity()
     {
        let local_private_key = write_private_key([21; 32]);
        let (listen_reserved, listen_port) = reserve_listen_port();
        let initial_endpoint = SocketAddr::from(([127, 0, 0, 1], free_listen_port()));
        let updated_endpoint = SocketAddr::from(([127, 0, 0, 1], free_listen_port()));
        let peer_node = NodeId::new("peer-a").expect("valid node id");
        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            local_private_key.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend.adopt_prebound_socket_for_test(listen_reserved);
        backend
            .start(runtime_context())
            .expect("backend should start successfully");

        backend
            .configure_peer(peer_config(
                "peer-a",
                initial_endpoint,
                peer_public_key([22; 32]),
                vec!["100.64.2.0/24"],
            ))
            .expect("peer should configure");
        assert_eq!(
            backend
                .current_peer_endpoint(&peer_node)
                .expect("current endpoint query should succeed"),
            Some(SocketEndpoint {
                addr: initial_endpoint.ip(),
                port: initial_endpoint.port(),
            })
        );
        assert_eq!(
            backend
                .peer_latest_handshake_unix(&peer_node)
                .expect("handshake query should succeed"),
            None
        );

        backend
            .update_peer_endpoint(
                &peer_node,
                SocketEndpoint {
                    addr: updated_endpoint.ip(),
                    port: updated_endpoint.port(),
                },
            )
            .expect("endpoint update should succeed");
        assert_eq!(
            backend
                .current_peer_endpoint(&peer_node)
                .expect("current endpoint query should succeed"),
            Some(SocketEndpoint {
                addr: updated_endpoint.ip(),
                port: updated_endpoint.port(),
            })
        );
        assert_eq!(
            backend
                .peer_latest_handshake_unix(&peer_node)
                .expect("handshake query should succeed"),
            None
        );

        let stats = backend.stats().expect("stats should succeed");
        assert_eq!(stats.peer_count, 1);
        assert_eq!(stats.bytes_tx, 0);
        assert_eq!(stats.bytes_rx, 0);
        assert!(!stats.using_relay_path);

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(local_private_key);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_update_unconfigured_peer_fails_closed() {
        let local_private_key = write_private_key([23; 32]);
        let (listen_reserved, listen_port) = reserve_listen_port();
        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            local_private_key.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend.adopt_prebound_socket_for_test(listen_reserved);
        backend
            .start(runtime_context())
            .expect("backend should start successfully");

        let err = backend
            .update_peer_endpoint(
                &NodeId::new("missing-peer").expect("valid node id"),
                SocketEndpoint {
                    addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                    port: free_listen_port(),
                },
            )
            .expect_err("updating an unconfigured peer must fail");
        assert_eq!(err.kind, BackendErrorKind::InvalidInput);

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(local_private_key);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_duplicate_configure_replaces_peer_state_without_duplication()
    {
        let local_private_key = write_private_key([24; 32]);
        let (listen_reserved, listen_port) = reserve_listen_port();
        let first_endpoint = SocketAddr::from(([127, 0, 0, 1], free_listen_port()));
        let second_endpoint = SocketAddr::from(([127, 0, 0, 1], free_listen_port()));
        let peer_node = NodeId::new("peer-a").expect("valid node id");
        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            local_private_key.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend.adopt_prebound_socket_for_test(listen_reserved);
        backend
            .start(runtime_context())
            .expect("backend should start successfully");

        backend
            .configure_peer(peer_config(
                "peer-a",
                first_endpoint,
                peer_public_key([25; 32]),
                vec!["100.64.2.0/24"],
            ))
            .expect("initial peer configure should succeed");
        backend
            .configure_peer(peer_config(
                "peer-a",
                second_endpoint,
                peer_public_key([25; 32]),
                vec!["100.64.2.0/24"],
            ))
            .expect("duplicate peer configure should safely replace");

        assert_eq!(
            backend
                .current_peer_endpoint(&peer_node)
                .expect("current endpoint query should succeed"),
            Some(SocketEndpoint {
                addr: second_endpoint.ip(),
                port: second_endpoint.port(),
            })
        );
        assert_eq!(
            backend
                .peer_latest_handshake_unix(&peer_node)
                .expect("handshake query should succeed"),
            None
        );
        assert_eq!(backend.stats().expect("stats should succeed").peer_count, 1);

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(local_private_key);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_authenticated_engine_activity_updates_handshake_and_stats() {
        let left_private_key = [26; 32];
        let right_private_key = [27; 32];
        let left_private_key_path = write_private_key(left_private_key);
        let right_private_key_path = write_private_key(right_private_key);
        let (left_reserved, left_port) = reserve_listen_port();
        let right_port = free_listen_port();
        let left_peer_node = NodeId::new("peer-right").expect("valid node id");
        let right_peer_node = NodeId::new("peer-left").expect("valid node id");
        let mut left_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            left_private_key_path.to_string_lossy(),
            left_port,
        )
        .expect("left backend should construct");
        left_backend.adopt_prebound_socket_for_test(left_reserved);
        let mut right_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet1",
            right_private_key_path.to_string_lossy(),
            right_port,
        )
        .expect("right backend should construct");
        left_backend
            .start(runtime_context())
            .expect("left backend should start");
        right_backend
            .start(runtime_context())
            .expect("right backend should start");

        left_backend
            .configure_peer(peer_config(
                "peer-right",
                backend_loopback_addr(right_port),
                peer_public_key(right_private_key),
                vec!["100.64.2.0/24"],
            ))
            .expect("left peer configure should succeed");
        right_backend
            .configure_peer(peer_config(
                "peer-left",
                backend_loopback_addr(left_port),
                peer_public_key(left_private_key),
                vec!["100.64.1.0/24"],
            ))
            .expect("right peer configure should succeed");

        assert_eq!(
            left_backend
                .peer_latest_handshake_unix(&left_peer_node)
                .expect("left handshake query should succeed"),
            None
        );
        assert_eq!(
            right_backend
                .peer_latest_handshake_unix(&right_peer_node)
                .expect("right handshake query should succeed"),
            None
        );

        let plaintext_packet = build_ipv4_udp_packet(
            Ipv4Addr::new(100, 64, 1, 10),
            Ipv4Addr::new(100, 64, 2, 20),
            b"phase4-engine-payload",
        );
        left_backend
            .inject_plaintext_packet_for_test(plaintext_packet.clone())
            .expect("plaintext injection should succeed");

        // Latching predicate, exact count asserted separately — see the peer
        // ingress wait earlier in this file for why.
        let delivered_packets = wait_for(Duration::from_secs(2), || {
            let packets = right_backend
                .recorded_tunnel_plaintext_packets_for_test()
                .expect("tunnel packet query should succeed");
            (!packets.is_empty()).then_some(packets)
        });
        assert_eq!(
            delivered_packets.len(),
            1,
            "exactly one tunnel plaintext packet should be delivered"
        );
        let left_handshake = wait_for(Duration::from_secs(2), || {
            left_backend
                .peer_latest_handshake_unix(&left_peer_node)
                .expect("left handshake query should succeed")
        });
        let right_handshake = wait_for(Duration::from_secs(2), || {
            right_backend
                .peer_latest_handshake_unix(&right_peer_node)
                .expect("right handshake query should succeed")
        });

        assert_eq!(delivered_packets[0].node_id, right_peer_node);
        assert_eq!(delivered_packets[0].packet, plaintext_packet);
        assert!(left_handshake > 0);
        assert!(right_handshake > 0);

        let left_stats = left_backend.stats().expect("left stats should succeed");
        let right_stats = right_backend.stats().expect("right stats should succeed");
        assert_eq!(left_stats.peer_count, 1);
        assert_eq!(right_stats.peer_count, 1);
        assert!(left_stats.bytes_tx >= plaintext_packet.len() as u64);
        assert!(right_stats.bytes_rx >= plaintext_packet.len() as u64);
        assert!(!left_stats.using_relay_path);
        assert!(!right_stats.using_relay_path);

        left_backend
            .shutdown()
            .expect("left shutdown should succeed");
        right_backend
            .shutdown()
            .expect("right shutdown should succeed");
        let _ = fs::remove_file(left_private_key_path);
        let _ = fs::remove_file(right_private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_initiate_peer_handshake_uses_authoritative_socket() {
        let left_private_key = [28; 32];
        let right_private_key = [29; 32];
        let left_private_key_path = write_private_key(left_private_key);
        let right_private_key_path = write_private_key(right_private_key);
        let (left_reserved, left_port) = reserve_listen_port();
        let right_port = free_listen_port();
        let left_peer_node = NodeId::new("peer-right").expect("valid node id");
        let right_peer_node = NodeId::new("peer-left").expect("valid node id");
        let mut left_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            left_private_key_path.to_string_lossy(),
            left_port,
        )
        .expect("left backend should construct");
        left_backend.adopt_prebound_socket_for_test(left_reserved);
        let mut right_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet1",
            right_private_key_path.to_string_lossy(),
            right_port,
        )
        .expect("right backend should construct");
        left_backend
            .start(runtime_context())
            .expect("left backend should start");
        right_backend
            .start(runtime_context())
            .expect("right backend should start");

        left_backend
            .configure_peer(peer_config(
                "peer-right",
                backend_loopback_addr(right_port),
                peer_public_key(right_private_key),
                vec!["100.64.2.0/24"],
            ))
            .expect("left peer configure should succeed");
        right_backend
            .configure_peer(peer_config(
                "peer-left",
                backend_loopback_addr(left_port),
                peer_public_key(left_private_key),
                vec!["100.64.1.0/24"],
            ))
            .expect("right peer configure should succeed");

        let left_generation = left_backend
            .transport_generation_for_test()
            .expect("left generation query should succeed")
            .expect("left generation should exist");
        let right_generation = right_backend
            .transport_generation_for_test()
            .expect("right generation query should succeed")
            .expect("right generation should exist");

        left_backend
            .initiate_peer_handshake(&left_peer_node, false)
            .expect("left handshake initiation should succeed");

        let left_egress = wait_for(Duration::from_secs(2), || {
            let records = left_backend
                .recorded_peer_ciphertext_egress_for_test()
                .expect("left peer egress query should succeed");
            (!records.is_empty()).then_some(records)
        });
        let right_ingress = wait_for(Duration::from_secs(2), || {
            let records = right_backend
                .recorded_peer_ciphertext_ingress_for_test()
                .expect("right peer ingress query should succeed");
            (!records.is_empty()).then_some(records)
        });
        let left_handshake = wait_for(Duration::from_secs(2), || {
            left_backend
                .peer_latest_handshake_unix(&left_peer_node)
                .expect("left handshake query should succeed")
        });
        let right_handshake = wait_for(Duration::from_secs(2), || {
            right_backend
                .peer_latest_handshake_unix(&right_peer_node)
                .expect("right handshake query should succeed")
        });

        assert_eq!(left_egress[0].transport_generation, left_generation);
        assert_eq!(right_ingress[0].transport_generation, right_generation);
        assert_eq!(
            left_egress[0].remote_addr,
            SocketAddr::from(([127, 0, 0, 1], right_port))
        );
        assert_eq!(
            right_ingress[0].remote_addr,
            SocketAddr::from(([127, 0, 0, 1], left_port))
        );
        assert!(left_handshake > 0);
        assert!(right_handshake > 0);

        left_backend
            .shutdown()
            .expect("left shutdown should succeed");
        right_backend
            .shutdown()
            .expect("right shutdown should succeed");
        let _ = fs::remove_file(left_private_key_path);
        let _ = fs::remove_file(right_private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_unmatched_tun_plaintext_packet_is_dropped_without_worker_exit()
     {
        let left_private_key = [33; 32];
        let right_private_key = [34; 32];
        let left_private_key_path = write_private_key(left_private_key);
        let right_private_key_path = write_private_key(right_private_key);
        let (left_reserved, left_port) = reserve_listen_port();
        let right_port = free_listen_port();
        let mut left_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            left_private_key_path.to_string_lossy(),
            left_port,
        )
        .expect("left backend should construct");
        left_backend.adopt_prebound_socket_for_test(left_reserved);
        let mut right_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet1",
            right_private_key_path.to_string_lossy(),
            right_port,
        )
        .expect("right backend should construct");
        left_backend
            .start(runtime_context())
            .expect("left backend should start");
        right_backend
            .start(RuntimeContext {
                local_node: NodeId::new("phase4-right").expect("valid node id"),
                interface_name: "rustynet1".to_owned(),
                mesh_cidr: "100.64.0.0/10".to_owned(),
                local_cidr: "100.64.1.1/32".to_owned(),
            })
            .expect("right backend should start");

        left_backend
            .configure_peer(peer_config(
                "peer-right",
                backend_loopback_addr(right_port),
                peer_public_key(right_private_key),
                vec!["100.64.2.0/24"],
            ))
            .expect("left peer configure should succeed");
        right_backend
            .configure_peer(peer_config(
                "peer-left",
                backend_loopback_addr(left_port),
                peer_public_key(left_private_key),
                vec!["100.64.1.0/24"],
            ))
            .expect("right peer configure should succeed");

        let ignored_plaintext = build_ipv4_udp_packet(
            Ipv4Addr::new(100, 64, 1, 10),
            Ipv4Addr::new(198, 51, 100, 25),
            b"phase7-ignored-unmatched",
        );
        let valid_plaintext = build_ipv4_udp_packet(
            Ipv4Addr::new(100, 64, 1, 10),
            Ipv4Addr::new(100, 64, 2, 20),
            b"phase7-valid-after-unmatched",
        );
        left_backend
            .queue_tun_plaintext_packet_for_test(ignored_plaintext)
            .expect("ignored plaintext queue should succeed");
        left_backend
            .queue_tun_plaintext_packet_for_test(valid_plaintext.clone())
            .expect("valid plaintext queue should succeed");

        // Latching predicate — see the peer ingress wait earlier in this file.
        // The exact count needs no separate assertion here: the `assert_eq!`
        // against `vec![valid_plaintext]` below already pins both length and
        // contents, which is strictly stronger.
        let delivered_packets = wait_for(Duration::from_secs(2), || {
            let packets = right_backend
                .recorded_tun_outbound_packets_for_test()
                .expect("right outbound packet query should succeed");
            (!packets.is_empty()).then_some(packets)
        });

        assert_eq!(delivered_packets, vec![valid_plaintext]);
        assert_eq!(left_backend.worker_exit_count_for_test(), Some(0));
        assert_eq!(
            left_backend
                .stats()
                .expect("left stats should succeed")
                .peer_count,
            1
        );

        left_backend
            .shutdown()
            .expect("left shutdown should succeed");
        right_backend
            .shutdown()
            .expect("right shutdown should succeed");
        let _ = fs::remove_file(left_private_key_path);
        let _ = fs::remove_file(right_private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_malformed_tun_plaintext_packet_is_dropped_without_worker_exit()
     {
        let left_private_key = [35; 32];
        let right_private_key = [36; 32];
        let left_private_key_path = write_private_key(left_private_key);
        let right_private_key_path = write_private_key(right_private_key);
        let (left_reserved, left_port) = reserve_listen_port();
        let right_port = free_listen_port();
        let mut left_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            left_private_key_path.to_string_lossy(),
            left_port,
        )
        .expect("left backend should construct");
        left_backend.adopt_prebound_socket_for_test(left_reserved);
        let mut right_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet1",
            right_private_key_path.to_string_lossy(),
            right_port,
        )
        .expect("right backend should construct");
        left_backend
            .start(runtime_context())
            .expect("left backend should start");
        right_backend
            .start(RuntimeContext {
                local_node: NodeId::new("phase4-right").expect("valid node id"),
                interface_name: "rustynet1".to_owned(),
                mesh_cidr: "100.64.0.0/10".to_owned(),
                local_cidr: "100.64.1.1/32".to_owned(),
            })
            .expect("right backend should start");

        left_backend
            .configure_peer(peer_config(
                "peer-right",
                backend_loopback_addr(right_port),
                peer_public_key(right_private_key),
                vec!["100.64.2.0/24"],
            ))
            .expect("left peer configure should succeed");
        right_backend
            .configure_peer(peer_config(
                "peer-left",
                backend_loopback_addr(left_port),
                peer_public_key(left_private_key),
                vec!["100.64.1.0/24"],
            ))
            .expect("right peer configure should succeed");

        let valid_plaintext = build_ipv4_udp_packet(
            Ipv4Addr::new(100, 64, 1, 10),
            Ipv4Addr::new(100, 64, 2, 21),
            b"phase7-valid-after-malformed",
        );
        left_backend
            .queue_tun_plaintext_packet_for_test(vec![0xde, 0xad, 0xbe, 0xef])
            .expect("malformed plaintext queue should succeed");
        left_backend
            .queue_tun_plaintext_packet_for_test(valid_plaintext.clone())
            .expect("valid plaintext queue should succeed");

        // Latching predicate — see the peer ingress wait earlier in this file.
        // The exact count needs no separate assertion here: the `assert_eq!`
        // against `vec![valid_plaintext]` below already pins both length and
        // contents, which is strictly stronger.
        let delivered_packets = wait_for(Duration::from_secs(2), || {
            let packets = right_backend
                .recorded_tun_outbound_packets_for_test()
                .expect("right outbound packet query should succeed");
            (!packets.is_empty()).then_some(packets)
        });

        assert_eq!(delivered_packets, vec![valid_plaintext]);
        assert_eq!(left_backend.worker_exit_count_for_test(), Some(0));
        assert_eq!(
            left_backend
                .stats()
                .expect("left stats should succeed")
                .peer_count,
            1
        );

        left_backend
            .shutdown()
            .expect("left shutdown should succeed");
        right_backend
            .shutdown()
            .expect("right shutdown should succeed");
        let _ = fs::remove_file(left_private_key_path);
        let _ = fs::remove_file(right_private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_stun_round_trip_does_not_advance_peer_handshake() {
        let local_private_key = write_private_key([28; 32]);
        let listen_port = free_listen_port();
        let stun_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("stun socket should bind");
        let stun_addr = stun_socket.local_addr().expect("stun addr should resolve");
        let responder = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (_len, source) = stun_socket
                .recv_from(&mut buf)
                .expect("stun request should arrive");
            stun_socket
                .send_to(b"stun-ok", source)
                .expect("stun response should be sent");
        });
        let peer_node = NodeId::new("peer-a").expect("valid node id");
        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            local_private_key.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .configure_peer(peer_config(
                "peer-a",
                SocketAddr::from(([127, 0, 0, 1], free_listen_port())),
                peer_public_key([29; 32]),
                vec!["100.64.2.0/24"],
            ))
            .expect("peer configure should succeed");

        let response = backend
            .authoritative_transport_round_trip(stun_addr, b"stun-probe", Duration::from_secs(1))
            .expect("stun round trip should succeed");
        assert_eq!(response.payload, b"stun-ok");
        assert_eq!(
            backend
                .peer_latest_handshake_unix(&peer_node)
                .expect("handshake query should succeed"),
            None
        );

        responder.join().expect("stun responder should join");
        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(local_private_key);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_relay_control_does_not_advance_peer_handshake() {
        let local_private_key = write_private_key([30; 32]);
        let (listen_reserved, listen_port) = reserve_listen_port();
        let relay_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("relay socket should bind");
        let relay_addr = relay_socket
            .local_addr()
            .expect("relay addr should resolve");
        let peer_node = NodeId::new("peer-a").expect("valid node id");
        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            local_private_key.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend.adopt_prebound_socket_for_test(listen_reserved);
        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        backend
            .configure_peer(peer_config(
                "peer-a",
                SocketAddr::from(([127, 0, 0, 1], free_listen_port())),
                peer_public_key([31; 32]),
                vec!["100.64.2.0/24"],
            ))
            .expect("peer configure should succeed");

        let _identity = backend
            .authoritative_transport_send(relay_addr, b"relay-keepalive")
            .expect("relay keepalive send should succeed");
        let mut buf = [0u8; 1024];
        let (len, _source) = relay_socket
            .recv_from(&mut buf)
            .expect("relay keepalive should arrive");
        assert_eq!(&buf[..len], b"relay-keepalive");
        assert_eq!(
            backend
                .peer_latest_handshake_unix(&peer_node)
                .expect("handshake query should succeed"),
            None
        );

        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(local_private_key);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_peer_removal_clears_handshake_telemetry() {
        let left_private_key = [32; 32];
        let right_private_key = [33; 32];
        let left_private_key_path = write_private_key(left_private_key);
        let right_private_key_path = write_private_key(right_private_key);
        let (left_reserved, left_port) = reserve_listen_port();
        let right_port = free_listen_port();
        let left_peer_node = NodeId::new("peer-right").expect("valid node id");
        let mut left_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            left_private_key_path.to_string_lossy(),
            left_port,
        )
        .expect("left backend should construct");
        left_backend.adopt_prebound_socket_for_test(left_reserved);
        let mut right_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet1",
            right_private_key_path.to_string_lossy(),
            right_port,
        )
        .expect("right backend should construct");
        left_backend
            .start(runtime_context())
            .expect("left backend should start");
        right_backend
            .start(runtime_context())
            .expect("right backend should start");

        left_backend
            .configure_peer(peer_config(
                "peer-right",
                backend_loopback_addr(right_port),
                peer_public_key(right_private_key),
                vec!["100.64.2.0/24"],
            ))
            .expect("left peer configure should succeed");
        right_backend
            .configure_peer(peer_config(
                "peer-left",
                backend_loopback_addr(left_port),
                peer_public_key(left_private_key),
                vec!["100.64.1.0/24"],
            ))
            .expect("right peer configure should succeed");
        left_backend
            .inject_plaintext_packet_for_test(build_ipv4_udp_packet(
                Ipv4Addr::new(100, 64, 1, 10),
                Ipv4Addr::new(100, 64, 2, 20),
                b"peer-removal",
            ))
            .expect("plaintext injection should succeed");
        let _ = wait_for(Duration::from_secs(2), || {
            left_backend
                .peer_latest_handshake_unix(&left_peer_node)
                .expect("left handshake query should succeed")
        });

        left_backend
            .remove_peer(&left_peer_node)
            .expect("peer removal should succeed");
        assert_eq!(
            left_backend
                .current_peer_endpoint(&left_peer_node)
                .expect("current endpoint query should succeed"),
            None
        );
        let err = left_backend
            .peer_latest_handshake_unix(&left_peer_node)
            .expect_err("removed peer handshake query should fail");
        assert_eq!(err.kind, BackendErrorKind::InvalidInput);
        left_backend
            .configure_peer(peer_config(
                "peer-right",
                backend_loopback_addr(right_port),
                peer_public_key(right_private_key),
                vec!["100.64.2.0/24"],
            ))
            .expect("peer reconfigure should succeed");
        assert_eq!(
            left_backend
                .peer_latest_handshake_unix(&left_peer_node)
                .expect("reconfigured peer handshake query should succeed"),
            None
        );

        left_backend
            .shutdown()
            .expect("left shutdown should succeed");
        right_backend
            .shutdown()
            .expect("right shutdown should succeed");
        let _ = fs::remove_file(left_private_key_path);
        let _ = fs::remove_file(right_private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_restart_does_not_preserve_handshake_freshness() {
        let left_private_key = [34; 32];
        let right_private_key = [35; 32];
        let left_private_key_path = write_private_key(left_private_key);
        let right_private_key_path = write_private_key(right_private_key);
        let (left_reserved, left_port) = reserve_listen_port();
        let right_port = free_listen_port();
        let left_peer_node = NodeId::new("peer-right").expect("valid node id");
        let mut left_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            left_private_key_path.to_string_lossy(),
            left_port,
        )
        .expect("left backend should construct");
        left_backend.adopt_prebound_socket_for_test(left_reserved);
        let mut right_backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet1",
            right_private_key_path.to_string_lossy(),
            right_port,
        )
        .expect("right backend should construct");
        left_backend
            .start(runtime_context())
            .expect("left backend should start");
        right_backend
            .start(runtime_context())
            .expect("right backend should start");

        left_backend
            .configure_peer(peer_config(
                "peer-right",
                backend_loopback_addr(right_port),
                peer_public_key(right_private_key),
                vec!["100.64.2.0/24"],
            ))
            .expect("left peer configure should succeed");
        right_backend
            .configure_peer(peer_config(
                "peer-left",
                backend_loopback_addr(left_port),
                peer_public_key(left_private_key),
                vec!["100.64.1.0/24"],
            ))
            .expect("right peer configure should succeed");
        left_backend
            .inject_plaintext_packet_for_test(build_ipv4_udp_packet(
                Ipv4Addr::new(100, 64, 1, 10),
                Ipv4Addr::new(100, 64, 2, 20),
                b"restart-handshake",
            ))
            .expect("plaintext injection should succeed");
        let _ = wait_for(Duration::from_secs(2), || {
            left_backend
                .peer_latest_handshake_unix(&left_peer_node)
                .expect("left handshake query should succeed")
        });

        left_backend
            .shutdown()
            .expect("left shutdown should succeed");
        left_backend
            .start(runtime_context())
            .expect("left backend should restart");
        left_backend
            .configure_peer(peer_config(
                "peer-right",
                backend_loopback_addr(right_port),
                peer_public_key(right_private_key),
                vec!["100.64.2.0/24"],
            ))
            .expect("left peer configure should succeed after restart");
        assert_eq!(
            left_backend
                .peer_latest_handshake_unix(&left_peer_node)
                .expect("left handshake query should succeed"),
            None
        );

        left_backend
            .shutdown()
            .expect("left shutdown should succeed");
        right_backend
            .shutdown()
            .expect("right shutdown should succeed");
        let _ = fs::remove_file(left_private_key_path);
        let _ = fs::remove_file(right_private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_restart_cancels_stale_round_trip_and_same_port_new_socket_does_not_reuse_it()
     {
        let private_key_path = write_private_key([38; 32]);
        let listen_port = free_listen_port();
        let stale_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("stale remote socket should bind");
        let stale_addr = stale_socket
            .local_addr()
            .expect("stale remote addr should resolve");
        let (request_seen_tx, request_seen_rx) = mpsc::channel();
        let (send_late_tx, send_late_rx) = mpsc::channel();
        let stale_worker = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (_len, source) = stale_socket
                .recv_from(&mut buf)
                .expect("initial stale round-trip request should arrive");
            request_seen_tx
                .send(source)
                .expect("stale request signal should be sent");
            send_late_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("late-send signal should arrive");
            stale_socket
                .send_to(b"late-after-rollover", source)
                .expect("late response should be sent");
        });
        let prompt_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("prompt remote socket should bind");
        let prompt_addr = prompt_socket
            .local_addr()
            .expect("prompt remote addr should resolve");
        let prompt_worker = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (_len, source) = prompt_socket
                .recv_from(&mut buf)
                .expect("prompt request should arrive");
            prompt_socket
                .send_to(b"prompt-after-rollover", source)
                .expect("prompt response should be sent");
        });

        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend
            .start(runtime_context())
            .expect("backend should start successfully");
        let first_identity = backend
            .authoritative_transport_identity()
            .expect("identity should exist after start");
        let first_generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");

        let control = backend
            .runtime
            .as_ref()
            .expect("runtime should exist")
            .control()
            .clone();
        let first_round_trip = thread::spawn(move || {
            control.authoritative_round_trip(
                stale_addr,
                b"first-before-rollover".to_vec(),
                Duration::from_secs(2),
            )
        });

        request_seen_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("initial stale request should be observed");

        backend.shutdown().expect("shutdown should succeed");
        let canceled_err = first_round_trip
            .join()
            .expect("first round-trip thread should join")
            .expect_err("stale round trip should be canceled during shutdown");
        assert_eq!(canceled_err.kind, BackendErrorKind::Internal);
        assert!(
            canceled_err
                .message
                .contains("canceled during backend shutdown")
        );

        backend
            .start(runtime_context())
            .expect("backend should restart successfully");
        let second_identity = backend
            .authoritative_transport_identity()
            .expect("identity should exist after restart");
        let second_generation = backend
            .transport_generation_for_test()
            .expect("generation query should succeed")
            .expect("generation should exist");
        assert_eq!(first_identity.local_addr, second_identity.local_addr);
        assert_ne!(first_generation, second_generation);

        send_late_tx
            .send(())
            .expect("late-send signal should be delivered");
        stale_worker.join().expect("stale worker should join");

        let stale_ingress = wait_for(Duration::from_secs(1), || {
            let records = backend
                .recorded_peer_ciphertext_ingress_for_test()
                .expect("peer ingress query should succeed");
            (records.iter().any(|record| {
                record.remote_addr == stale_addr
                    && record.payload == b"late-after-rollover"
                    && record.transport_generation == second_generation
            }))
            .then_some(records)
        });
        assert!(
            stale_ingress.iter().any(|record| {
                record.remote_addr == stale_addr
                    && record.payload == b"late-after-rollover"
                    && record.transport_generation == second_generation
            }),
            "late packet from the old socket generation must not satisfy the stale waiter"
        );

        let prompt_response = backend
            .authoritative_transport_round_trip(
                prompt_addr,
                b"prompt-after-rollover",
                Duration::from_secs(1),
            )
            .expect("new round trip should succeed after rollover");
        assert_eq!(prompt_response.payload, b"prompt-after-rollover");

        prompt_worker.join().expect("prompt worker should join");
        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn linux_userspace_shared_backend_timeout_clears_waiter_and_late_packet_becomes_peer_input() {
        let private_key_path = write_private_key([20; 32]);
        let listen_port = free_listen_port();
        let remote_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("slow remote socket should bind");
        let remote_addr = remote_socket
            .local_addr()
            .expect("slow remote addr should resolve");
        let slow_responder = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (_len, source) = remote_socket
                .recv_from(&mut buf)
                .expect("slow round-trip request should arrive");
            thread::sleep(Duration::from_millis(150));
            remote_socket
                .send_to(b"late-response", source)
                .expect("late response should be sent");
        });
        let prompt_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("prompt remote socket should bind");
        let prompt_addr = prompt_socket
            .local_addr()
            .expect("prompt remote addr should resolve");
        let prompt_responder = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (_len, source) = prompt_socket
                .recv_from(&mut buf)
                .expect("prompt round-trip request should arrive");
            prompt_socket
                .send_to(b"prompt-response", source)
                .expect("prompt response should be sent");
        });

        let mut backend = LinuxUserspaceSharedBackend::new_for_test(
            "rustynet0",
            private_key_path.to_string_lossy(),
            listen_port,
        )
        .expect("backend should construct");
        backend
            .start(runtime_context())
            .expect("backend should start successfully");

        let err = backend
            .authoritative_transport_round_trip(
                remote_addr,
                b"will-timeout",
                Duration::from_millis(50),
            )
            .expect_err("slow round trip should time out");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(err.message.contains("timed out"));

        slow_responder.join().expect("slow responder should join");
        let peer_ingress = wait_for(Duration::from_secs(1), || {
            let records = backend
                .recorded_peer_ciphertext_ingress_for_test()
                .expect("peer ingress query should succeed");
            (records
                .iter()
                .any(|record| record.remote_addr == remote_addr))
            .then_some(records)
        });
        assert!(
            peer_ingress
                .iter()
                .any(|record| record.remote_addr == remote_addr
                    && record.payload == b"late-response")
        );

        let response = backend
            .authoritative_transport_round_trip(
                prompt_addr,
                b"prompt-request",
                Duration::from_secs(1),
            )
            .expect("next round trip should succeed after timeout cleanup");
        assert_eq!(response.payload, b"prompt-response");

        prompt_responder
            .join()
            .expect("prompt responder should join");
        backend.shutdown().expect("shutdown should succeed");
        let _ = fs::remove_file(private_key_path);
    }

    // Regression pin: the four debug-recording buffers in engine.rs and runtime.rs
    // (`recorded_peer_ciphertext_ingress`, `recorded_tunnel_plaintext_packets`,
    // `recorded_authoritative_operations`, `recorded_peer_ciphertext_egress`) are
    // observability fixtures consumed only by `cfg(test)` runtime requests. If any
    // future change removes the `cfg(test)` gate from the push sites, production
    // builds would silently retain unbounded ciphertext/plaintext history per
    // datagram, allowing a slow-DoS via memory exhaustion and leaking the
    // plaintext of every tunneled packet for the process lifetime. This test
    // greps the source so the gating cannot regress without an explicit update.
    #[test]
    fn debug_recording_pushes_remain_gated_behind_cfg_test() {
        struct Required {
            path: &'static str,
            field_anchor: &'static str,
        }
        let workspace_root = workspace_root();
        let required = [
            Required {
                path: "crates/rustynet-backend-wireguard/src/userspace_shared/engine.rs",
                field_anchor: "recorded_peer_ciphertext_ingress.push",
            },
            Required {
                path: "crates/rustynet-backend-wireguard/src/userspace_shared/engine.rs",
                field_anchor: "recorded_tunnel_plaintext_packets.push",
            },
            Required {
                path: "crates/rustynet-backend-wireguard/src/userspace_shared/runtime.rs",
                field_anchor: "self.recorded_authoritative_operations",
            },
            Required {
                path: "crates/rustynet-backend-wireguard/src/userspace_shared/runtime.rs",
                field_anchor: "self.recorded_peer_ciphertext_egress",
            },
        ];
        for required_site in required {
            let body = fs::read_to_string(workspace_root.join(required_site.path))
                .expect("backend wireguard source should be readable for regression pin");
            let lines: Vec<&str> = body.lines().collect();
            // A "push site" is a field reference where either the same line or the
            // immediately following line contains `.push(`. Skip field declarations
            // and `Vec::new()` initializers.
            let mut push_sites: Vec<usize> = Vec::new();
            for (idx, line) in lines.iter().enumerate() {
                if !line.contains(required_site.field_anchor) {
                    continue;
                }
                if line.contains("Vec::new") || line.contains("Vec<") {
                    continue;
                }
                let same_line_push = line.contains(".push(") || line.contains(".push (");
                let next_line_push = lines
                    .get(idx + 1)
                    .map(|next| next.trim_start().starts_with(".push("))
                    .unwrap_or(false);
                if same_line_push || next_line_push {
                    push_sites.push(idx);
                }
            }
            assert!(
                !push_sites.is_empty(),
                "expected to find at least one push site for `{}` in `{}`",
                required_site.field_anchor,
                required_site.path,
            );
            for push_idx in push_sites {
                let start = push_idx.saturating_sub(10);
                let preceding_cfg_test = lines[start..push_idx]
                    .iter()
                    .any(|prior| prior.contains("#[cfg(test)]"));
                assert!(
                    preceding_cfg_test,
                    "expected `#[cfg(test)]` to gate push of `{}` in `{}` near line {}; \
                     unbounded growth would leak ciphertext/plaintext history and enable \
                     a memory-exhaustion DoS",
                    required_site.field_anchor,
                    required_site.path,
                    push_idx + 1,
                );
            }
        }
    }

    fn workspace_root() -> PathBuf {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        crate_dir
            .parent()
            .and_then(|crates_dir| crates_dir.parent())
            .map(PathBuf::from)
            .expect("workspace root should resolve from CARGO_MANIFEST_DIR")
    }
}

// Linux and Android semantics (see `tun::adopted_fd_tests`).
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod adopted_fd_start_tests {
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    // Used only by the Linux shutdown test below.
    #[cfg(target_os = "linux")]
    use std::io::Read;
    #[cfg(target_os = "linux")]
    use std::os::unix::net::UnixStream;
    #[cfg(target_os = "linux")]
    use std::time::Duration;

    use rustynet_backend_api::{
        BackendErrorKind, NodeId, RuntimeContext, TunFdHandoff, TunnelBackend,
    };
    use zeroize::Zeroizing;

    use super::LinuxUserspaceSharedBackend;
    use super::PrivateKeySource;
    use super::socket::{
        RefuseAllSocketProtector, TransportError, TransportSocketProvider,
        port_released_within_budget,
    };

    fn runtime_context() -> RuntimeContext {
        RuntimeContext {
            local_node: NodeId::new("adopted-start-local").expect("valid node id"),
            interface_name: "rustynet0".to_owned(),
            mesh_cidr: "100.64.0.0/10".to_owned(),
            local_cidr: "100.64.0.1/32".to_owned(),
        }
    }

    fn free_listen_port() -> u16 {
        let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))
            .expect("ephemeral port should be available");
        socket.local_addr().expect("local addr").port()
    }

    /// Models the Android default: the transport provider refuses to create a socket.
    #[derive(Debug)]
    struct NotConfiguredProvider;

    impl TransportSocketProvider for NotConfiguredProvider {
        fn open_transport(
            &self,
            _generation: u64,
            _listen_port: u16,
        ) -> Result<UdpSocket, TransportError> {
            Err(TransportError::NotConfigured)
        }
    }

    /// The Android constructor takes the key in memory and the descriptor from the
    /// VPN service: no key path and no interface name is read from the host. A
    /// start adopts the descriptor, and a second start is refused because the
    /// handoff is spent. Linux only: the default transport provider binds here,
    /// and Android refuses (see the NotConfigured test below).
    #[cfg(target_os = "linux")]
    #[test]
    fn android_constructor_starts_from_a_memory_key_and_refuses_a_second_start() {
        let (native, _peer) = UnixDatagram::pair().expect("datagram pair");
        let listen_port = free_listen_port();
        let mut backend = LinuxUserspaceSharedBackend::new_adopted(
            "rustynet0",
            Box::new(Zeroizing::new([21u8; 32])),
            listen_port,
            TunFdHandoff::new(OwnedFd::from(native)),
        )
        .expect("the Android constructor must accept a memory key and a handoff");

        backend
            .start(runtime_context())
            .expect("the first start must adopt the descriptor and bind the transport");
        assert!(
            backend.authoritative_transport_identity().is_some(),
            "a running adopted backend must report its transport identity"
        );
        backend.shutdown().expect("shutdown must succeed");

        let err = backend
            .start(runtime_context())
            .expect_err("a second start on a spent handoff must be refused");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(
            err.message.contains("already adopted"),
            "the refusal must say why, got: {}",
            err.message
        );
    }

    /// Shutdown is the C1 stop order: the adopted dup is closed, so the native peer
    /// reads EOF. Linux only, for the same reason as the start test above.
    #[cfg(target_os = "linux")]
    #[test]
    fn adopted_shutdown_closes_the_adopted_descriptor() {
        let (adopted_side, mut peer) = UnixStream::pair().expect("stream pair");
        peer.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("peer read timeout");
        let listen_port = free_listen_port();
        let mut backend = LinuxUserspaceSharedBackend::new_adopted(
            "rustynet0",
            Box::new(Zeroizing::new([22u8; 32])),
            listen_port,
            TunFdHandoff::new(OwnedFd::from(adopted_side)),
        )
        .expect("construct");
        backend
            .start(runtime_context())
            .expect("start must adopt and bind");
        backend.shutdown().expect("shutdown must succeed");

        let mut buf = [0u8; 1];
        assert_eq!(
            peer.read(&mut buf).expect("eof read"),
            0,
            "shutdown must close the adopted descriptor, so the native peer sees EOF"
        );
    }

    /// The Android default refusal, witnessed on the host: with the transport
    /// provider returning NotConfigured, start fails closed before any bind. No
    /// identity is created, and no socket holds the port afterwards.
    #[test]
    fn refused_transport_provider_fails_start_closed_without_binding() {
        let (native, _peer) = UnixDatagram::pair().expect("datagram pair");
        let listen_port = free_listen_port();
        let mut backend = LinuxUserspaceSharedBackend::new_adopted(
            "rustynet0",
            Box::new(Zeroizing::new([23u8; 32])),
            listen_port,
            TunFdHandoff::new(OwnedFd::from(native)),
        )
        .expect("construct");
        backend.set_transport_seam_for_test(
            Box::new(NotConfiguredProvider),
            Box::new(RefuseAllSocketProtector),
        );

        let err = backend
            .start(runtime_context())
            .expect_err("a NotConfigured provider must fail the start");
        assert_eq!(err.kind, BackendErrorKind::Internal);
        assert!(
            err.message.contains("not configured"),
            "the refusal must name the missing provider, got: {}",
            err.message
        );
        assert!(
            backend.authoritative_transport_identity().is_none(),
            "a refused start must not create an identity"
        );
        assert!(
            port_released_within_budget(listen_port),
            "a refused start must not leave a socket holding the port"
        );
    }

    /// A degenerate all-zero memory key fails the start before the handoff is
    /// adopted. The handoff must still be pending: the native peer can still send
    /// to the descriptor the backend holds (a closed descriptor would refuse).
    #[test]
    fn android_constructor_refuses_a_degenerate_memory_key_before_adopting() {
        let (native, peer) = UnixDatagram::pair().expect("datagram pair");
        let listen_port = free_listen_port();
        let mut backend = LinuxUserspaceSharedBackend::new_adopted(
            "rustynet0",
            Box::new(Zeroizing::new([0u8; 32])),
            listen_port,
            TunFdHandoff::new(OwnedFd::from(native)),
        )
        .expect("construction does not inspect the key bytes");

        let err = backend
            .start(runtime_context())
            .expect_err("an all-zero memory key must fail the start");
        assert!(
            err.message.contains("degenerate"),
            "the refusal must name the degenerate key, got: {}",
            err.message
        );
        assert!(backend.authoritative_transport_identity().is_none());
        peer.send(&[0x45, 1])
            .expect("the handoff must still be pending: its descriptor must still be open");
    }

    /// The memory key is read in place on every load and is not consumed by a
    /// load. A degenerate key is refused on every load, and the boxed buffer stays
    /// owned by the source.
    #[test]
    fn memory_key_source_loads_in_place_and_keeps_its_buffer() {
        let good = PrivateKeySource::Memory(Box::new(Zeroizing::new([24u8; 32])));
        good.load_engine().expect("first load must succeed");
        good.load_engine()
            .expect("a second load must still see the key");

        let zero = PrivateKeySource::Memory(Box::new(Zeroizing::new([0u8; 32])));
        let err = zero
            .load_engine()
            .expect_err("a degenerate key must be refused on load");
        assert!(err.message.contains("degenerate"), "got: {}", err.message);
        match &zero {
            PrivateKeySource::Memory(key) => assert!(
                key.iter().all(|&byte| byte == 0),
                "a refused load must leave the buffer owned by the source"
            ),
            #[cfg(not(target_os = "android"))]
            PrivateKeySource::File(_) => panic!("a memory source must stay a memory source"),
        }
    }
}
