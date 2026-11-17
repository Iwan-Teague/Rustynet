#![forbid(unsafe_code)]
// AQ-08 step 3b: deny the panic-family lints in this module's non-test
// code. The crate-wide Cargo.toml [lints] table replaces this at the end
// of AQ-08 step 3.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Relay client for daemon-side relay path transport.
//!
//! This module provides the client-side relay session management that enables
//! the daemon to establish authenticated sessions with relay servers and
//! forward encrypted `WireGuard` packets when direct connectivity is unavailable.
//!
//! # Security model
//!
//! - **Ciphertext-only**: packets are WireGuard-encrypted before relay handoff;
//!   the relay cannot see plaintext.
//! - **Signed tokens**: each session requires a control-plane-issued
//!   [`RelaySessionToken`] with a valid ed25519 signature.
//! - **Fail-closed**: if token issuance, relay connection, or session
//!   establishment fails, the relay path remains unavailable.
//! - **Replay protection**: token nonces prevent replay attacks.
//! - **Session binding**: tokens are bound to specific (`node_id`, `peer_node_id`,
//!   `relay_id`) tuples.

#[cfg(test)]
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use rustynet_backend_api::{NodeId, SocketEndpoint};
pub use rustynet_control::MAX_RELAY_SESSION_TOKEN_TTL_SECS;
use rustynet_control::{RELAY_TOKEN_SCOPE, RelaySessionToken, parse_relay_session_token_wire};
use rustynet_relay::transport::{
    RELAY_HELLO_CHALLENGE_MSG_TYPE, RELAY_PROTOCOL_VERSION, RelayHelloV2, serialize_relay_hello_v2,
};
use rustynet_relay::{
    AddressValidationArtifact, RelayHello, RelayHelloAck, SessionId,
    serialize_relay_hello_artifact_field,
};

const RELAY_SESSION_TOKEN_CLIENT_CLOCK_SKEW_SECS: u64 = 90;
const PREISSUED_RELAY_TOKEN_MAX_BYTES: u64 = 4096;
const PREISSUED_RELAY_TOKEN_MAX_FILES: usize = 128;
const PREISSUED_RELAY_TOKEN_EXTENSION: &str = "relay-token";

/// How long a relay that silently dropped an advertised-v2 hello is probed
/// with the status-quo v1 hello before the client re-attempts v2 (D3 seams
/// plan §7 step S4, review F1). The bound is the security property: the
/// fallback is a TRANSIENT posture around a possibly-partitioned rollout,
/// never a permanent downgrade — once the window expires the very next
/// establishment re-probes v2, so neither an attacker nor a stuck relay can
/// pin a client to v1, and `v2_confirmed_relays` overrides the window
/// outright once a relay has positively admitted v2.
pub const RELAY_HELLO_V1_FALLBACK_WINDOW: Duration = Duration::from_secs(300);

/// Configuration for relay client behavior.
#[derive(Debug, Clone)]
pub struct RelayClientConfig {
    /// Maximum time to wait for relay session establishment.
    pub session_timeout: Duration,
    /// How often to send keepalive packets to maintain relay NAT bindings.
    pub keepalive_interval: Duration,
    /// Maximum number of concurrent relay sessions per peer.
    pub max_sessions_per_peer: usize,
    /// Socket receive timeout for relay operations.
    pub recv_timeout: Duration,
    /// Whether the client may use the bounded v1 fallback (D3 seams plan §7
    /// step S4, review F1): when a relay the membership snapshot advertises
    /// as v2 gives NO admission reply at all within the hello timeout (a
    /// typed timeout — never an explicit reject or a challenge-then-error),
    /// send the status-quo v1 hello instead, for a bounded window
    /// ([`RELAY_HELLO_V1_FALLBACK_WINDOW`]).
    ///
    /// Default `true` while the fleet default relay posture still accepts
    /// v1. This knob IS the posture switch: flipping it to `false` at the
    /// reviewed v1 sunset (Q3) — or in any deployment profile that requires
    /// v2 — removes the fallback entirely, so a timed-out v2 hello surfaces
    /// as a hard [`RelayClientError::Timeout`] and no legacy frame is ever
    /// sent. Default-on here is fail-toward-status-quo, not a legacy branch:
    /// v1 remains the fleet's accepted dialect until that reviewed flip.
    pub relay_v1_fallback_enabled: bool,
    /// Optional local port hint for an authoritative relay transport socket.
    ///
    /// This value is configuration only; it does not establish authority by
    /// itself. A separate daemon-owned socket bound to the same local port is
    /// not equivalent to the backend's authoritative peer-traffic transport
    /// socket and must not be treated as such.
    pub local_port: Option<u16>,
}

impl Default for RelayClientConfig {
    fn default() -> Self {
        Self {
            session_timeout: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(25),
            max_sessions_per_peer: 2,
            recv_timeout: Duration::from_secs(5),
            relay_v1_fallback_enabled: true,
            local_port: None,
        }
    }
}

/// Represents an established relay session from the client perspective.
#[derive(Debug)]
pub struct RelayClientSession {
    /// The session ID assigned by the relay.
    pub session_id: SessionId,
    /// The relay server address.
    pub relay_addr: SocketAddr,
    /// The allocated port on the relay for this session.
    pub allocated_port: u16,
    /// The peer this session connects to.
    pub peer_node_id: NodeId,
    /// When the session was established.
    pub established_at: Instant,
    /// When we last sent or received a packet.
    pub last_activity: Instant,
    /// The relay ID this session is bound to.
    pub relay_id: [u8; 16],
    /// When the session token expires according to the control-plane signer.
    pub token_expires_at_unix: u64,
}

/// Issues signed relay session tokens for session establishment.
///
/// Production deployments should prefer a control-plane-backed issuer. The
/// local signing-key issuer exists for reviewed lab or control-plane-collocated
/// deployments only, and is gated by daemon configuration before construction.
pub trait RelaySessionTokenIssuer: Send + Sync {
    fn issue_token(
        &self,
        node_id: &NodeId,
        peer_node_id: &NodeId,
        relay_id: [u8; 16],
        ttl_secs: u64,
    ) -> Result<RelaySessionToken, RelayClientError>;
}

/// Local relay session token issuer backed by an Ed25519 signing key.
pub struct LocalRelaySessionTokenIssuer {
    signing_key: Arc<SigningKey>,
}

impl LocalRelaySessionTokenIssuer {
    pub fn new(signing_key: Arc<SigningKey>) -> Self {
        Self { signing_key }
    }
}

impl RelaySessionTokenIssuer for LocalRelaySessionTokenIssuer {
    fn issue_token(
        &self,
        node_id: &NodeId,
        peer_node_id: &NodeId,
        relay_id: [u8; 16],
        ttl_secs: u64,
    ) -> Result<RelaySessionToken, RelayClientError> {
        // Fail-closed on CSPRNG unavailability: the relay-session token nonce
        // is the anti-replay key for the relay's nonce store, so a predictable
        // or degraded-entropy nonce would let an attacker replay a captured
        // token or collide with another peer's session. We surface the
        // structured error as a `RelayClientError::TokenSigning` so the
        // daemon's session-establishment loop can retry on transient faults
        // instead of crashing.
        RelaySessionToken::try_sign(
            &self.signing_key,
            node_id.as_str(),
            peer_node_id.as_str(),
            relay_id,
            ttl_secs,
        )
        .map_err(|err| RelayClientError::TokenSigning(err.to_string()))
    }
}

/// Relay session token issuer backed by pre-issued control-plane token files.
///
/// This keeps daemon runtime out of the token-signing trust boundary while
/// still allowing a hardened local deployment model: an external control-plane
/// process writes signed one-use token artifacts into a restricted spool.
pub struct PreissuedRelaySessionTokenIssuer {
    spool_dir: PathBuf,
    verifier_key: VerifyingKey,
}

impl PreissuedRelaySessionTokenIssuer {
    pub fn new(spool_dir: PathBuf, verifier_key: VerifyingKey) -> Result<Self, RelayClientError> {
        validate_preissued_token_spool_dir(&spool_dir)?;
        Ok(Self {
            spool_dir,
            verifier_key,
        })
    }
}

impl RelaySessionTokenIssuer for PreissuedRelaySessionTokenIssuer {
    fn issue_token(
        &self,
        node_id: &NodeId,
        peer_node_id: &NodeId,
        relay_id: [u8; 16],
        ttl_secs: u64,
    ) -> Result<RelaySessionToken, RelayClientError> {
        let now_unix = current_unix_checked()?;
        let mut entries = Vec::new();
        for entry in fs::read_dir(&self.spool_dir).map_err(|err| {
            RelayClientError::TokenSigning(format!("read relay token spool failed: {err}"))
        })? {
            let entry = entry.map_err(|err| {
                RelayClientError::TokenSigning(format!(
                    "read relay token spool entry failed: {err}"
                ))
            })?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str())
                != Some(PREISSUED_RELAY_TOKEN_EXTENSION)
            {
                continue;
            }
            entries.push(path);
            if entries.len() > PREISSUED_RELAY_TOKEN_MAX_FILES {
                return Err(RelayClientError::TokenSigning(
                    "relay token spool contains too many token artifacts".to_owned(),
                ));
            }
        }
        entries.sort();

        for path in entries {
            let token = read_preissued_relay_token(&path)?;
            token.verify_signature(&self.verifier_key).map_err(|err| {
                RelayClientError::TokenSigning(format!(
                    "preissued relay token signature invalid: {err}"
                ))
            })?;
            if token.node_id != node_id.as_str()
                || token.peer_node_id != peer_node_id.as_str()
                || token.relay_id != relay_id
            {
                continue;
            }
            validate_issued_relay_session_token(
                &token,
                node_id,
                peer_node_id,
                relay_id,
                ttl_secs,
                now_unix,
            )?;
            fs::remove_file(&path).map_err(|err| {
                RelayClientError::TokenSigning(format!(
                    "consume preissued relay token failed: {err}"
                ))
            })?;
            return Ok(token);
        }

        Err(RelayClientError::TokenSigning(
            "no matching preissued relay session token available".to_owned(),
        ))
    }
}

impl RelayClientSession {
    /// Returns the effective endpoint to use for this relay path.
    pub fn effective_endpoint(&self) -> SocketEndpoint {
        SocketEndpoint {
            addr: self.relay_addr.ip(),
            port: self.allocated_port,
        }
    }

    /// Returns true if the session has been idle too long.
    pub fn is_idle(&self, idle_timeout: Duration) -> bool {
        self.last_activity.elapsed() > idle_timeout
    }

    /// Returns true if the signed relay session has expired.
    pub fn is_expired(&self, now_unix: u64) -> bool {
        self.token_expires_at_unix <= now_unix
    }

    /// Returns true when the session token must be refreshed to avoid expiry.
    pub fn token_refresh_due(&self, now_unix: u64, refresh_margin_secs: u64) -> bool {
        self.token_expires_at_unix <= now_unix.saturating_add(refresh_margin_secs)
    }

    /// Returns true when the selected backend endpoint is the live relay
    /// endpoint allocated for this session.
    pub fn matches_selected_endpoint(&self, endpoint: SocketEndpoint) -> bool {
        self.effective_endpoint() == endpoint
    }
}

/// Errors that can occur during relay client operations.
#[derive(Debug)]
pub enum RelayClientError {
    /// Socket I/O error.
    Io(io::Error),
    /// Backend authoritative transport operation failed.
    AuthoritativeTransport(String),
    /// Token signing failed.
    TokenSigning(String),
    /// Session establishment was rejected by the relay.
    SessionRejected(String),
    /// Session establishment timed out.
    Timeout,
    /// No suitable relay available.
    NoRelayAvailable,
    /// Session capacity exceeded.
    CapacityExceeded,
    /// Relay returned an invalid response.
    InvalidResponse(String),
}

impl std::fmt::Display for RelayClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "relay I/O error: {err}"),
            Self::AuthoritativeTransport(msg) => {
                write!(f, "relay authoritative transport error: {msg}")
            }
            Self::TokenSigning(msg) => write!(f, "token signing failed: {msg}"),
            Self::SessionRejected(reason) => write!(f, "relay session rejected: {reason}"),
            Self::Timeout => f.write_str("relay session establishment timed out"),
            Self::NoRelayAvailable => f.write_str("no relay available for path"),
            Self::CapacityExceeded => f.write_str("relay session capacity exceeded"),
            Self::InvalidResponse(msg) => write!(f, "invalid relay response: {msg}"),
        }
    }
}

impl std::error::Error for RelayClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for RelayClientError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Manages relay client sessions for the daemon.
///
/// The `RelayClient` handles session establishment, keepalive, and cleanup
/// for all active relay paths. It integrates with the `Phase10Controller` to
/// provide relay endpoints when direct connectivity fails.
pub struct RelayClient {
    /// Our node ID.
    node_id: NodeId,
    /// Relay session token issuer.
    token_issuer: Arc<dyn RelaySessionTokenIssuer>,
    /// Active sessions indexed by peer node ID.
    sessions: HashMap<NodeId, RelayClientSession>,
    /// Configuration for relay behavior.
    config: RelayClientConfig,
    /// True when the daemon has explicitly attached this client to the
    /// authoritative WireGuard transport socket. The relay client does
    /// NOT own a UDP socket of its own — D3 in the dataplane execution
    /// plan pins that relay and direct frames flow on the same UDP
    /// socket. This flag asserts that wiring has happened; production
    /// callers MUST set it via [`RelayClient::attach_authoritative_transport`]
    /// before issuing relay traffic, and they MUST use the closure-
    /// based `_with_round_trip` / `_with_sender` methods to drive the
    /// authoritative transport.
    attached_to_authoritative_transport: bool,
    /// Relays that have POSITIVELY admitted a v2 hello (review F1). Once a
    /// relay is here, the client never downgrades it to v1 — a silent relay
    /// after a confirmed v2 admission is a hard error, not a fallback
    /// trigger — and the v2 attempt bypasses any open fallback window.
    v2_confirmed_relays: HashSet<SocketAddr>,
    /// Relays inside their bounded v1-fallback window (`now` <
    /// `Instant`): the fallback for these relays is active, and the window
    /// expiry is what makes the next establishment re-probe v2.
    v1_fallback_until: HashMap<SocketAddr, Instant>,
    /// How many times the bounded v1 fallback has fired across all relays.
    /// Monitoring counter (review F1: the event must be COUNTED); exposed
    /// via [`RelayClient::v1_fallback_events_total`].
    v1_fallback_events_total: u64,
    /// Relay session tokens taken from the issuer since this client was
    /// built (P-003 diagnostic). A token is one-use: once issued it is spent
    /// whether or not the hello that carries it is admitted, so this counts
    /// issues, not admissions. Counts only; token content is never kept.
    ///
    /// Lifetime note: the client is built once at daemon startup
    /// (`load_relay_client` in daemon.rs). A mid-run rebuild would reset this
    /// counter to 0 and make the soak's per-minute journal read `unmeasured`.
    tokens_spent_total: u64,
    /// Unix time of the last token issue, for per-minute journals.
    last_token_spent_unix: Option<u64>,
    #[cfg(test)]
    scripted_establishments: VecDeque<Result<u16, RelayClientError>>,
    #[cfg(test)]
    bound_override: bool,
}

impl RelayClient {
    /// Creates a new relay client.
    pub fn new(node_id: NodeId, signing_key: Arc<SigningKey>, config: RelayClientConfig) -> Self {
        Self::new_with_token_issuer(
            node_id,
            Arc::new(LocalRelaySessionTokenIssuer::new(signing_key)),
            config,
        )
    }

    /// Creates a relay client with an explicit token issuer.
    pub fn new_with_token_issuer(
        node_id: NodeId,
        token_issuer: Arc<dyn RelaySessionTokenIssuer>,
        config: RelayClientConfig,
    ) -> Self {
        Self {
            node_id,
            token_issuer,
            sessions: HashMap::new(),
            config,
            attached_to_authoritative_transport: false,
            v2_confirmed_relays: HashSet::new(),
            v1_fallback_until: HashMap::new(),
            v1_fallback_events_total: 0,
            tokens_spent_total: 0,
            last_token_spent_unix: None,
            #[cfg(test)]
            scripted_establishments: VecDeque::new(),
            #[cfg(test)]
            bound_override: false,
        }
    }

    /// Returns the configured local port for the relay client socket, if any.
    pub fn local_port(&self) -> Option<u16> {
        self.config.local_port
    }

    /// How many times the bounded v1 fallback has fired (review F1). A
    /// non-zero count means some advertised-v2 relay is being probed with
    /// v1 inside [`RELAY_HELLO_V1_FALLBACK_WINDOW`] — monitoring input for
    /// the v1 sunset, never a term in any admission decision.
    pub fn v1_fallback_events_total(&self) -> u64 {
        self.v1_fallback_events_total
    }

    /// Relay session tokens issued to this client so far (each one spent).
    pub fn tokens_spent_total(&self) -> u64 {
        self.tokens_spent_total
    }

    /// When the last relay session token was issued to this client.
    pub fn last_token_spent_unix(&self) -> Option<u64> {
        self.last_token_spent_unix
    }

    /// Assert that this RelayClient is wired into the WireGuard backend's
    /// authoritative UDP transport socket — the same socket the direct
    /// path uses. The supplied `wg_listen_port` is the port that
    /// transport is bound to.
    ///
    /// D3 in the dataplane execution plan pins that relay and direct
    /// frames flow on the same UDP socket. This method is the typed
    /// hand-off: the caller (the daemon's reconcile loop) calls it after
    /// the WireGuard backend has bound its transport. The relay client
    /// will then drive traffic through the supplied closure path
    /// (`_with_round_trip`, `_with_sender`) — never through a private
    /// ephemeral socket.
    ///
    /// Validates that `wg_listen_port` matches the configured
    /// `local_port` if one was supplied. Returns an error otherwise so
    /// a misconfiguration fails closed rather than silently using a
    /// different port.
    pub fn attach_authoritative_transport(
        &mut self,
        wg_listen_port: u16,
    ) -> Result<(), RelayClientError> {
        if let Some(configured) = self.config.local_port
            && configured != wg_listen_port
        {
            return Err(RelayClientError::AuthoritativeTransport(format!(
                "configured relay local_port {configured} does not match WireGuard transport port {wg_listen_port}; \
                 the relay path must share the WG transport socket per D3"
            )));
        }
        self.attached_to_authoritative_transport = true;
        Ok(())
    }

    /// True when the relay client has been attached to an authoritative
    /// transport via [`attach_authoritative_transport`] (or marked bound
    /// in a test harness).
    pub fn is_bound(&self) -> bool {
        self.attached_to_authoritative_transport || {
            #[cfg(test)]
            {
                self.bound_override
            }
            #[cfg(not(test))]
            {
                false
            }
        }
    }

    /// Establishes a relay session for the given peer.
    ///
    /// This creates a signed session token, sends it to the relay server,
    /// and waits for acknowledgment. On success, the relay path becomes
    /// available for packet forwarding.
    ///
    /// # Arguments
    ///
    /// * `peer_node_id` - The peer to establish a relay path with.
    /// * `relay_addr` - The relay server address.
    /// * `relay_id` - The 16-byte relay identifier.
    /// * `ttl_secs` - Token time-to-live in seconds.
    ///
    /// # Returns
    ///
    /// The effective endpoint to configure in the backend for this peer.
    pub fn establish_session(
        &mut self,
        peer_node_id: &NodeId,
        relay_addr: SocketAddr,
        relay_id: [u8; 16],
        ttl_secs: u64,
    ) -> Result<SocketEndpoint, RelayClientError> {
        #[cfg(test)]
        if !self.scripted_establishments.is_empty() {
            return self.establish_session_with_round_trip(
                peer_node_id,
                relay_addr,
                relay_id,
                ttl_secs,
                None,
                |_target, _hello_bytes, _timeout| {
                    unreachable!(
                        "scripted relay-client establishment should short-circuit before transport"
                    )
                },
            );
        }
        let _ = (peer_node_id, relay_addr, relay_id, ttl_secs);

        // D3: relay and direct frames flow on the same UDP socket. The
        // RelayClient does NOT own a socket — production callers must
        // use `establish_session_with_round_trip` and pass the
        // authoritative transport closure (the daemon's controller
        // wires this in reconcile.rs). Reaching this branch outside a
        // scripted test means the caller violated the D3 contract.
        Err(RelayClientError::AuthoritativeTransport(
            "RelayClient::establish_session called without an authoritative transport — \
             production callers must use establish_session_with_round_trip and supply the \
             WireGuard backend's authoritative transport closure (D3 contract)"
                .to_owned(),
        ))
    }

    /// Establishes a relay session through the authoritative transport.
    ///
    /// `advertised_relay_proto_max` is the relay-protocol advertisement read
    /// from the signed membership snapshot (`None` when absent or unreadable
    /// — the fail-toward-v1 direction). S4 dispatch: the advertisement picks
    /// the hello dialect via [`pick_relay_hello_version`]; a v2 attempt that
    /// times out with no admission reply falls back to a v1 hello for the
    /// bounded [`RELAY_HELLO_V1_FALLBACK_WINDOW`] window when
    /// [`RelayClientConfig::relay_v1_fallback_enabled`] allows it. The
    /// fallback never fires after a positive v2 admission from the same
    /// relay, never on an explicit reject/challenge, and is counted.
    pub fn establish_session_with_round_trip<F>(
        &mut self,
        peer_node_id: &NodeId,
        relay_addr: SocketAddr,
        relay_id: [u8; 16],
        ttl_secs: u64,
        advertised_relay_proto_max: Option<u8>,
        mut round_trip: F,
    ) -> Result<SocketEndpoint, RelayClientError>
    where
        F: FnMut(SocketAddr, &[u8], Duration) -> Result<(Vec<u8>, SocketAddr), RelayClientError>,
    {
        if self.sessions.len() >= self.config.max_sessions_per_peer * 16 {
            return Err(RelayClientError::CapacityExceeded);
        }
        if ttl_secs == 0 || ttl_secs > MAX_RELAY_SESSION_TOKEN_TTL_SECS {
            return Err(RelayClientError::TokenSigning(format!(
                "relay token ttl must be 1..={MAX_RELAY_SESSION_TOKEN_TTL_SECS} seconds"
            )));
        }

        let token =
            self.token_issuer
                .issue_token(&self.node_id, peer_node_id, relay_id, ttl_secs)?;
        // Counted the moment the issuer hands it over: a preissued token has
        // already left its spool at this point, so a hello that fails later
        // still spent it.
        self.tokens_spent_total = self.tokens_spent_total.saturating_add(1);
        let issued_seen_unix = current_unix_checked()?;
        self.last_token_spent_unix = Some(issued_seen_unix);
        validate_issued_relay_session_token(
            &token,
            &self.node_id,
            peer_node_id,
            relay_id,
            ttl_secs,
            issued_seen_unix,
        )?;
        let token_expires_at_unix = token.expires_at_unix;

        #[cfg(test)]
        if let Some(scripted) = self.scripted_establishments.pop_front() {
            return match scripted {
                Ok(allocated_port) => {
                    let now = Instant::now();
                    let session = RelayClientSession {
                        session_id: SessionId::from([0xAA; 16]),
                        relay_addr,
                        allocated_port,
                        peer_node_id: peer_node_id.clone(),
                        established_at: now,
                        last_activity: now,
                        relay_id,
                        token_expires_at_unix,
                    };
                    let endpoint = session.effective_endpoint();
                    self.sessions.insert(peer_node_id.clone(), session);
                    Ok(endpoint)
                }
                Err(err) => Err(err),
            };
        }

        // Dialect selection (D3 seams plan §7 S4): the chooser is fail-closed
        // (only an exact advertisement of 2 selects v2), and a relay this
        // client has POSITIVELY admitted at v2 before keeps v2 even inside a
        // stale fallback window — a past v2 admission is never downgraded.
        let v2_confirmed = self.v2_confirmed_relays.contains(&relay_addr);
        let v2_window_open = self
            .v1_fallback_until
            .get(&relay_addr)
            .is_some_and(|until| Instant::now() < *until);
        let attempt_v2 = (v2_confirmed
            || pick_relay_hello_version(advertised_relay_proto_max) == RELAY_PROTOCOL_VERSION)
            && !v2_window_open;

        // The token is cloned into the hello so the v1 fallback flow reuses
        // the SAME token: a timed-out v2 attempt admitted nothing, so the
        // nonce was never consumed by any relay admission path.
        let mut hello = RelayHello {
            node_id: self.node_id.as_str().to_owned(),
            peer_node_id: peer_node_id.as_str().to_owned(),
            session_token: token.clone(),
            addr_validation_artifact: None,
        };

        if attempt_v2 {
            let mut v2_hello = RelayHelloV2::from(&hello);
            let hello_bytes = serialize_relay_hello_v2(&v2_hello).map_err(|err| {
                RelayClientError::InvalidResponse(format!("relay hello v2 serialize failed: {err}"))
            })?;
            let exchange = round_trip_with_challenge_retry(
                &mut round_trip,
                relay_addr,
                &hello_bytes,
                self.config.session_timeout,
                |artifact| {
                    v2_hello.addr_validation_artifact = artifact.clone();
                    serialize_relay_hello_v2(&v2_hello).map_err(|err| {
                        RelayClientError::InvalidResponse(format!(
                            "relay hello v2 retry serialize failed: {err}"
                        ))
                    })
                },
            );
            match exchange {
                Ok((response, from_addr)) => {
                    let endpoint = self.commit_established_session(
                        peer_node_id,
                        relay_addr,
                        relay_id,
                        token_expires_at_unix,
                        response,
                        from_addr,
                    )?;
                    self.v2_confirmed_relays.insert(relay_addr);
                    self.v1_fallback_until.remove(&relay_addr);
                    return Ok(endpoint);
                }
                Err(RelayClientError::Timeout) => {
                    // F1 (D3 S4 review): the ONLY fallback trigger is a typed
                    // timeout — an explicit reject or a malformed reply is
                    // returned as-is, never downgraded. A relay that already
                    // admitted v2 once is never given the v1 treatment; the
                    // config knob is the posture switch (it goes false at the
                    // reviewed v1 sunset, making the fallback unreachable).
                    if !self.config.relay_v1_fallback_enabled || v2_confirmed {
                        return Err(RelayClientError::Timeout);
                    }
                    self.v1_fallback_events_total = self.v1_fallback_events_total.saturating_add(1);
                    self.v1_fallback_until
                        .insert(relay_addr, Instant::now() + RELAY_HELLO_V1_FALLBACK_WINDOW);
                    eprintln!(
                        "relay hello: no admission reply within the hello timeout from an advertised-v2 relay; \
                         falling back to a v1 hello for a bounded window"
                    );
                }
                Err(err) => return Err(err),
            }
        }

        let hello_bytes = serialize_relay_hello(&hello);
        // OI-10 challenge-retry: a DEFAULT-ON relay answers a first-contact
        // hello with `[0x06] ++ artifact[32]`. Recognize it (only from the
        // relay's own address), attach the artifact, and retry ONCE through
        // the same closure — the authoritative transport keeps one stable
        // source socket, so the artifact (bound to the full source address)
        // verifies on the retry. A second challenge after the retry falls
        // through to `parse_relay_hello_ack` and fails as an unknown
        // response, so a hostile peer cannot keep us in a loop.
        let (response, from_addr) = round_trip_with_challenge_retry(
            &mut round_trip,
            relay_addr,
            &hello_bytes,
            self.config.session_timeout,
            |artifact| {
                hello.addr_validation_artifact = Some(artifact.clone());
                Ok(serialize_relay_hello(&hello))
            },
        )?;
        self.commit_established_session(
            peer_node_id,
            relay_addr,
            relay_id,
            token_expires_at_unix,
            response,
            from_addr,
        )
    }

    /// Validates the response source, parses the ack, and records the
    /// established session. Shared by the v2 and v1 (and fallback) exchange
    /// paths so admission bookkeeping cannot drift between dialects.
    fn commit_established_session(
        &mut self,
        peer_node_id: &NodeId,
        relay_addr: SocketAddr,
        relay_id: [u8; 16],
        token_expires_at_unix: u64,
        response: Vec<u8>,
        from_addr: SocketAddr,
    ) -> Result<SocketEndpoint, RelayClientError> {
        if from_addr != relay_addr {
            return Err(RelayClientError::InvalidResponse(format!(
                "unexpected relay response source {from_addr}"
            )));
        }
        let ack = parse_relay_hello_ack(&response).map_err(RelayClientError::SessionRejected)?;
        if ack.allocated_port == relay_addr.port() {
            return Err(RelayClientError::InvalidResponse(
                "relay ack allocated control port".to_owned(),
            ));
        }
        let now = Instant::now();
        let session = RelayClientSession {
            session_id: ack.session_id,
            relay_addr,
            allocated_port: ack.allocated_port,
            peer_node_id: peer_node_id.clone(),
            established_at: now,
            last_activity: now,
            relay_id,
            token_expires_at_unix,
        };
        let endpoint = session.effective_endpoint();
        self.sessions.insert(peer_node_id.clone(), session);
        Ok(endpoint)
    }

    /// Returns the active session for a peer, if any.
    pub fn session_for_peer(&self, peer_node_id: &NodeId) -> Option<&RelayClientSession> {
        self.sessions.get(peer_node_id)
    }

    /// Returns the relay endpoint for a peer, if a session exists.
    pub fn relay_endpoint_for_peer(&self, peer_node_id: &NodeId) -> Option<SocketEndpoint> {
        self.sessions
            .get(peer_node_id)
            .map(RelayClientSession::effective_endpoint)
    }

    /// Returns true if the peer's selected backend endpoint matches the active
    /// relay session endpoint.
    pub fn session_matches_selected_endpoint(
        &self,
        peer_node_id: &NodeId,
        endpoint: SocketEndpoint,
    ) -> bool {
        self.sessions
            .get(peer_node_id)
            .is_some_and(|session| session.matches_selected_endpoint(endpoint))
    }

    /// Closes the session for a peer.
    pub fn close_session(&mut self, peer_node_id: &NodeId) -> Option<RelayClientSession> {
        self.sessions.remove(peer_node_id)
    }

    /// Cleans up idle sessions.
    pub fn cleanup_idle_sessions(&mut self, idle_timeout: Duration) {
        self.sessions
            .retain(|_, session| !session.is_idle(idle_timeout));
    }

    /// Cleans up idle or expired sessions.
    pub fn cleanup_inactive_sessions(&mut self, idle_timeout: Duration, now_unix: u64) {
        self.sessions
            .retain(|_, session| !session.is_idle(idle_timeout) && !session.is_expired(now_unix));
    }

    /// Cleans up expired sessions while preserving idle-but-refreshable ones.
    pub fn cleanup_expired_sessions(&mut self, now_unix: u64) {
        self.sessions
            .retain(|_, session| !session.is_expired(now_unix));
    }

    /// Removes a specific session for a peer.
    ///
    /// Used during clean failover to release a relay session before
    /// transitioning to a different path.
    pub fn remove_session(&mut self, peer_node_id: &NodeId) -> Option<RelayClientSession> {
        self.sessions.remove(peer_node_id)
    }

    /// Returns the number of active sessions.
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Returns true if a session exists for the given peer.
    pub fn has_session(&self, peer_node_id: &NodeId) -> bool {
        self.sessions.contains_key(peer_node_id)
    }

    /// Returns true if ANY session points at `relay_addr`, from any peer.
    /// Read-only view of the same session map, keyed by relay instead of by
    /// peer: a relay that still holds one live session — from any peer —
    /// still observes this node, so the traversal sync must not drop its
    /// stored observation just because ONE peer's session ended.
    pub fn relay_addr_has_live_session(&self, relay_addr: &SocketAddr) -> bool {
        self.sessions
            .values()
            .any(|session| session.relay_addr == *relay_addr)
    }

    /// Updates the last activity time for a peer session (e.g., on packet
    /// received).
    pub fn touch_session(&mut self, peer_node_id: &NodeId) {
        if let Some(session) = self.sessions.get_mut(peer_node_id) {
            session.last_activity = Instant::now();
        }
    }

    /// Returns the keepalive interval from config.
    pub fn keepalive_interval(&self) -> Duration {
        self.config.keepalive_interval
    }

    /// Returns every session with its elapsed time since last activity, so
    /// the caller can apply a per-peer adaptive threshold (FIS-0015). The
    /// static `keepalive_interval` config remains the documented cold-start
    /// prior/fallback consumed by [`Self::sessions_needing_keepalive`].
    pub fn sessions_with_elapsed(&self) -> Vec<(NodeId, Duration)> {
        self.sessions
            .iter()
            .map(|(peer_id, session)| (peer_id.clone(), session.last_activity.elapsed()))
            .collect()
    }

    /// Returns peer IDs that need keepalive packets sent.
    ///
    /// A session needs keepalive when `last_activity` is older than
    /// `keepalive_interval` but not yet idle (cleanup would handle idle).
    pub fn sessions_needing_keepalive(&self) -> Vec<NodeId> {
        let keepalive_threshold = self.config.keepalive_interval;
        self.sessions
            .iter()
            .filter(|(_, session)| session.last_activity.elapsed() >= keepalive_threshold)
            .map(|(peer_id, _)| peer_id.clone())
            .collect()
    }

    /// Sends a keepalive packet to maintain NAT binding for a relay session.
    ///
    /// Keepalives are small UDP packets sent to the relay's allocated port
    /// to refresh NAT mappings. The relay should echo or acknowledge.
    ///
    /// # Returns
    /// `Ok(())` if the keepalive was sent successfully.
    pub fn send_keepalive(&mut self, _peer_node_id: &NodeId) -> Result<(), RelayClientError> {
        // D3: relay frames flow on the WireGuard backend's authoritative
        // UDP socket. Use `send_keepalive_with_sender` and pass the
        // controller's authoritative_transport_send closure instead.
        Err(RelayClientError::AuthoritativeTransport(
            "RelayClient::send_keepalive called without an authoritative transport — \
             production callers must use send_keepalive_with_sender and supply the \
             WireGuard backend's authoritative transport sender (D3 contract)"
                .to_owned(),
        ))
    }

    pub fn send_keepalive_with_sender<F>(
        &mut self,
        peer_node_id: &NodeId,
        mut sender: F,
    ) -> Result<(), RelayClientError>
    where
        F: FnMut(SocketAddr, &[u8]) -> Result<(), RelayClientError>,
    {
        let session = self
            .sessions
            .get(peer_node_id)
            .ok_or(RelayClientError::NoRelayAvailable)?;

        let mut keepalive = [0u8; 5];
        keepalive[0] = RELAY_KEEPALIVE_MSG_TYPE;
        keepalive[1..5].copy_from_slice(&session.session_id.as_bytes()[0..4]);

        let target = SocketAddr::new(session.relay_addr.ip(), session.allocated_port);
        sender(target, &keepalive)?;

        if let Some(session) = self.sessions.get_mut(peer_node_id) {
            session.last_activity = Instant::now();
        }

        Ok(())
    }

    /// Returns sessions with tokens expiring soon.
    ///
    /// This allows the daemon to proactively refresh tokens before they expire.
    pub fn sessions_needing_token_refresh(&self, now_unix: u64) -> Vec<(NodeId, u64)> {
        let refresh_margin = 60; // 60 seconds before expiry
        self.sessions
            .iter()
            .filter(|(_, session)| session.token_refresh_due(now_unix, refresh_margin))
            .map(|(peer_id, session)| (peer_id.clone(), session.token_expires_at_unix))
            .collect()
    }

    #[cfg(test)]
    pub fn set_session_token_expiry_for_test(
        &mut self,
        peer_node_id: &NodeId,
        token_expires_at_unix: u64,
    ) {
        if let Some(session) = self.sessions.get_mut(peer_node_id) {
            session.token_expires_at_unix = token_expires_at_unix;
        }
    }

    #[cfg(test)]
    pub fn set_session_last_activity_for_test(
        &mut self,
        peer_node_id: &NodeId,
        last_activity: Instant,
    ) {
        if let Some(session) = self.sessions.get_mut(peer_node_id) {
            session.last_activity = last_activity;
        }
    }

    #[cfg(test)]
    pub fn script_establish_session_result(&mut self, result: Result<u16, RelayClientError>) {
        self.scripted_establishments.push_back(result);
    }

    #[cfg(test)]
    pub fn scripted_establishments_remaining_for_test(&self) -> usize {
        self.scripted_establishments.len()
    }

    #[cfg(test)]
    pub fn set_bound_for_test(&mut self, value: bool) {
        self.bound_override = value;
    }
}

// Wire format constants for relay protocol
const RELAY_HELLO_MSG_TYPE: u8 = 0x01;
const RELAY_HELLO_ACK_MSG_TYPE: u8 = 0x02;
const RELAY_REJECT_MSG_TYPE: u8 = 0x03;
const RELAY_KEEPALIVE_MSG_TYPE: u8 = 0x04;

#[cfg(test)]
fn recv_relay_response_with_deadline<F>(
    relay_addr: SocketAddr,
    timeout: Duration,
    mut recv_from: F,
) -> Result<(Vec<u8>, SocketAddr), RelayClientError>
where
    F: FnMut(Duration, &mut [u8]) -> io::Result<(usize, SocketAddr)>,
{
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(RelayClientError::Timeout)?;
    let mut buf = [0u8; 1500];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(RelayClientError::Timeout);
        }
        match recv_from(deadline.saturating_duration_since(now), &mut buf) {
            Ok((len, from_addr)) if from_addr == relay_addr => {
                return Ok((buf[..len].to_vec(), from_addr));
            }
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(RelayClientError::Timeout);
            }
            Err(e) => return Err(RelayClientError::Io(e)),
        }
    }
}

fn validate_issued_relay_session_token(
    token: &RelaySessionToken,
    node_id: &NodeId,
    peer_node_id: &NodeId,
    relay_id: [u8; 16],
    requested_ttl_secs: u64,
    now_unix: u64,
) -> Result<(), RelayClientError> {
    let invalid = |reason: String| {
        RelayClientError::TokenSigning(format!(
            "relay token issuer returned invalid token: {reason}"
        ))
    };
    if token.node_id != node_id.as_str() {
        return Err(invalid("node_id mismatch".to_owned()));
    }
    if token.peer_node_id != peer_node_id.as_str() {
        return Err(invalid("peer_node_id mismatch".to_owned()));
    }
    if token.relay_id != relay_id {
        return Err(invalid("relay_id mismatch".to_owned()));
    }
    if token.scope != RELAY_TOKEN_SCOPE {
        return Err(invalid("scope mismatch".to_owned()));
    }
    if token.nonce == [0u8; 16] {
        return Err(invalid("nonce must not be all zero".to_owned()));
    }
    let ttl_secs = token.ttl_secs();
    if ttl_secs == 0 || ttl_secs > MAX_RELAY_SESSION_TOKEN_TTL_SECS {
        return Err(invalid(format!(
            "ttl must be 1..={MAX_RELAY_SESSION_TOKEN_TTL_SECS} seconds"
        )));
    }
    if ttl_secs > requested_ttl_secs {
        return Err(invalid("ttl exceeds requested ttl".to_owned()));
    }
    if token.expires_at_unix <= now_unix {
        return Err(invalid("token already expired".to_owned()));
    }
    if token.issued_at_unix > now_unix.saturating_add(RELAY_SESSION_TOKEN_CLIENT_CLOCK_SKEW_SECS) {
        return Err(invalid("issued_at_unix too far in the future".to_owned()));
    }
    Ok(())
}

fn validate_preissued_token_spool_dir(path: &Path) -> Result<(), RelayClientError> {
    if !path.is_absolute() {
        return Err(RelayClientError::TokenSigning(
            "relay token spool dir must be absolute".to_owned(),
        ));
    }
    let metadata = fs::symlink_metadata(path).map_err(|err| {
        RelayClientError::TokenSigning(format!("stat relay token spool dir failed: {err}"))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        return Err(RelayClientError::TokenSigning(
            "relay token spool dir must be a real directory".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(RelayClientError::TokenSigning(format!(
                "relay token spool dir permissions too broad: {mode:o}"
            )));
        }
    }
    Ok(())
}

fn read_preissued_relay_token(path: &Path) -> Result<RelaySessionToken, RelayClientError> {
    let metadata = fs::symlink_metadata(path).map_err(|err| {
        RelayClientError::TokenSigning(format!("stat relay token artifact failed: {err}"))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(RelayClientError::TokenSigning(
            "relay token artifact must be a regular file".to_owned(),
        ));
    }
    if metadata.len() == 0 || metadata.len() > PREISSUED_RELAY_TOKEN_MAX_BYTES {
        return Err(RelayClientError::TokenSigning(
            "relay token artifact size is invalid".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(RelayClientError::TokenSigning(format!(
                "relay token artifact permissions too broad: {mode:o}"
            )));
        }
    }
    let wire = fs::read_to_string(path).map_err(|err| {
        RelayClientError::TokenSigning(format!("read relay token artifact failed: {err}"))
    })?;
    parse_relay_session_token_wire(&wire).map_err(|err| {
        RelayClientError::TokenSigning(format!("parse relay token artifact failed: {err}"))
    })
}

/// Seconds since `UNIX_EPOCH` for `time`, or `None` when `time` is before the
/// epoch. Pure, so the failure arm is testable without moving the host clock.
fn unix_secs(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// Wall-clock seconds since `UNIX_EPOCH`, failing closed when the clock is
/// unusable (RLY-17).
///
/// **Security**: this used to panic the daemon (an `expect` on the clock read)
/// when the clock sat before `UNIX_EPOCH` (boards with no RTC early in boot,
/// misconfigured NTP, an operator-run `date --set=...`); it was then changed
/// to substitute `0`. Substituting a value is not fail-closed: `0` makes every
/// expiry check (`expires_at <= now`) pass and every `is_expired` call report
/// "not expired", and the only reason relay token minting was still refused
/// was the *neighbouring* `issued_at > now + skew` check. A clock failure is
/// now an error at the point of use, so the daemon stays up, the relay paths
/// refuse to mint or accept tokens until the clock recovers, and no freshness
/// decision is ever made against a made-up time. Mirrors the relay's
/// `now_unix_checked()`.
fn current_unix_checked() -> Result<u64, RelayClientError> {
    unix_secs(SystemTime::now()).ok_or_else(|| {
        RelayClientError::TokenSigning(
            "system clock is before the UNIX epoch; refusing to evaluate relay token freshness"
                .to_owned(),
        )
    })
}

/// Relay-hello protocol version spoken when nothing advertises v2: the v1
/// frame, exactly as shipped before the D3 seams work (absence is v1).
const RELAY_HELLO_PROTOCOL_V1: u8 = 1;

/// Choose which relay-hello protocol version to send (D3 seams plan, seam 1
/// negotiation; S2 plumbing — S4 wires this into the send path).
///
/// Fail closed, never guess forward: only an advertisement of EXACTLY
/// [`RELAY_PROTOCOL_VERSION`] (2) selects v2. An absent advertisement (an
/// old or unreadable snapshot), and ANY other value — older, or higher
/// versions this build does not know — selects v1. There is no probing: the
/// relay port is pre-auth UDP, so the only negotiation input is the
/// membership snapshot the daemon already loads (read via
/// `rustynet_control::membership::snapshot_bytes_relay_proto_max`), and the
/// only "downgrade" available to an attacker on that channel is the status
/// quo. An advertisement this build cannot pin (e.g. 3) is treated as
/// absent: a client must never send a frame dialect it cannot construct.
pub fn pick_relay_hello_version(advertised: Option<u8>) -> u8 {
    match advertised {
        Some(RELAY_PROTOCOL_VERSION) => RELAY_PROTOCOL_VERSION,
        _ => RELAY_HELLO_PROTOCOL_V1,
    }
}

/// Serializes a `RelayHello` message for wire transmission.
fn serialize_relay_hello(hello: &RelayHello) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    buf.push(RELAY_HELLO_MSG_TYPE);

    // Node ID (length-prefixed)
    let node_id_bytes = hello.node_id.as_bytes();
    buf.extend_from_slice(&(node_id_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(node_id_bytes);

    // Peer node ID (length-prefixed)
    let peer_node_id_bytes = hello.peer_node_id.as_bytes();
    buf.extend_from_slice(&(peer_node_id_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(peer_node_id_bytes);

    // Session token (serialized via canonical payload + signature)
    let token_bytes = serialize_relay_token(&hello.session_token);
    buf.extend_from_slice(&(token_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(&token_bytes);

    // OI-10: optional trailing address-validation artifact field
    // (`[0x07] ++ artifact[32]`), appended unprefixed after the token —
    // exactly the trailing form `parse_relay_hello` accepts.
    if let Some(artifact) = &hello.addr_validation_artifact {
        buf.extend_from_slice(&serialize_relay_hello_artifact_field(artifact));
    }

    buf
}

/// Sends a hello through the authoritative transport and, when the reply is
/// the relay's `[0x06] ++ artifact[32]` OI-10 challenge, retries ONCE with
/// the issued artifact attached (built by `build_challenge_retry`). Both the
/// v1 and v2 exchange paths route through this helper so the challenge
/// discipline — source-address check, single retry, no loop — stays identical
/// across dialects.
fn round_trip_with_challenge_retry<F>(
    round_trip: &mut F,
    relay_addr: SocketAddr,
    hello_bytes: &[u8],
    timeout: Duration,
    mut build_challenge_retry: impl FnMut(
        &AddressValidationArtifact,
    ) -> Result<Vec<u8>, RelayClientError>,
) -> Result<(Vec<u8>, SocketAddr), RelayClientError>
where
    F: FnMut(SocketAddr, &[u8], Duration) -> Result<(Vec<u8>, SocketAddr), RelayClientError>,
{
    let (response, from_addr) = round_trip(relay_addr, hello_bytes, timeout)?;
    if !(response.len() == 33 && response.first() == Some(&RELAY_HELLO_CHALLENGE_MSG_TYPE)) {
        return Ok((response, from_addr));
    }
    if from_addr != relay_addr {
        return Err(RelayClientError::InvalidResponse(format!(
            "unexpected relay response source {from_addr}"
        )));
    }
    let artifact_bytes: [u8; 32] = response
        .get(1..)
        .and_then(|w| <[u8; 32]>::try_from(w).ok())
        .ok_or_else(|| {
            RelayClientError::InvalidResponse("malformed challenge payload".to_owned())
        })?;
    let retry_bytes =
        build_challenge_retry(&AddressValidationArtifact::from_bytes(artifact_bytes))?;
    round_trip(relay_addr, &retry_bytes, timeout)
}

/// Serializes a `RelaySessionToken` for wire transmission.
fn serialize_relay_token(token: &RelaySessionToken) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);

    // Version
    buf.push(1);

    // Node ID
    let node_id_bytes = token.node_id.as_bytes();
    buf.extend_from_slice(&(node_id_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(node_id_bytes);

    // Peer node ID
    let peer_node_id_bytes = token.peer_node_id.as_bytes();
    buf.extend_from_slice(&(peer_node_id_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(peer_node_id_bytes);

    // Relay ID (fixed 16 bytes)
    buf.extend_from_slice(&token.relay_id);

    // Scope
    let scope_bytes = token.scope.as_bytes();
    buf.extend_from_slice(&(scope_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(scope_bytes);

    // Timestamps
    buf.extend_from_slice(&token.issued_at_unix.to_be_bytes());
    buf.extend_from_slice(&token.expires_at_unix.to_be_bytes());

    // Nonce (fixed 16 bytes)
    buf.extend_from_slice(&token.nonce);

    // Signature (fixed 64 bytes)
    buf.extend_from_slice(&token.signature);

    buf
}

/// Parses a `RelayHelloAck` from wire format.
fn parse_relay_hello_ack(data: &[u8]) -> Result<RelayHelloAck, String> {
    if data.is_empty() {
        return Err("empty response".to_owned());
    }

    // data.first() is always Some: the is_empty gate above returned early.
    // The None arm repeats that same "empty response" error and is
    // unreachable.
    match data.first().copied() {
        Some(RELAY_HELLO_ACK_MSG_TYPE) => {
            if data.len() < 19 {
                return Err("ack message too short".to_owned());
            }
            if data.len() != 19 {
                return Err("ack message has trailing bytes".to_owned());
            }
            // Session ID (16 bytes). The `len() != 19` gate above makes
            // get(1..17) always return the full 16-byte window.
            let session_id_bytes: [u8; 16] = data
                .get(1..17)
                .and_then(|w| <[u8; 16]>::try_from(w).ok())
                .ok_or("invalid session id")?;
            if session_id_bytes == [0u8; 16] {
                return Err("ack session id must not be all zero".to_owned());
            }
            let session_id = SessionId::from(session_id_bytes);

            // Allocated port (2 bytes); same length gate as above.
            let port_bytes: [u8; 2] = data
                .get(17..19)
                .and_then(|w| <[u8; 2]>::try_from(w).ok())
                .ok_or("invalid port")?;
            let allocated_port = u16::from_be_bytes(port_bytes);
            if allocated_port == 0 {
                return Err("ack allocated port must not be 0".to_owned());
            }

            Ok(RelayHelloAck {
                session_id,
                allocated_port,
            })
        }
        Some(RELAY_REJECT_MSG_TYPE) => {
            let reason = if let Some(rest) = data.get(1..).filter(|rest| !rest.is_empty()) {
                String::from_utf8_lossy(rest).to_string()
            } else {
                "unknown".to_owned()
            };
            Err(reason)
        }
        Some(other) => Err(format!("unexpected message type: {other:#04x}")),
        None => Err("empty response".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_node_id(value: &str) -> NodeId {
        NodeId::new(value.to_owned()).expect("test node id should parse")
    }

    /// Test-only infallible clock: the tests run on a host with a sane clock.
    fn current_unix() -> u64 {
        current_unix_checked().expect("test host clock must be after the UNIX epoch")
    }

    #[test]
    fn unix_secs_refuses_a_time_before_the_epoch() {
        // RLY-17: the pre-epoch arm must be an error value, never a
        // substituted number.
        assert_eq!(unix_secs(UNIX_EPOCH - Duration::from_secs(1)), None);
        assert_eq!(unix_secs(UNIX_EPOCH), Some(0));
        assert_eq!(unix_secs(UNIX_EPOCH + Duration::from_secs(42)), Some(42));
    }

    #[test]
    fn relay_client_clock_has_no_substituting_fallback() {
        // Source pin (RLY-17), same shape as the relay's now_unix_checked pin.
        // The production section of this file must not read the clock through
        // a substituting fallback, and both token paths must use the checked
        // helper and propagate its error.
        let source = include_str!("relay_client.rs");
        let production = source
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .expect("production section");
        let start = production
            .find("fn unix_secs(")
            .expect("unix_secs must exist");
        let end = production
            .find("/// Relay-hello protocol version spoken when nothing advertises v2")
            .expect("end marker");
        let clock_code = &production[start..end];
        for banned in [
            format!("unwrap_{}", "or"),
            ".map_err(|_| 0".to_owned(),
            ".or(Some(0))".to_owned(),
            ".expect(".to_owned(),
            ".unwrap()".to_owned(),
        ] {
            assert!(
                !clock_code.contains(&banned),
                "clock helpers must not substitute or panic on failure: found {banned}"
            );
        }
        assert!(
            !production.contains("current_unix()"),
            "production code must call current_unix_checked(), not an infallible clock"
        );
        assert_eq!(
            production.matches("current_unix_checked()?").count(),
            2,
            "the preissued-token issuer and session establishment must both \
             propagate a clock failure"
        );

        // Q70: the pin above only scans the helper region. Everything else in
        // the production section (comments and the `use` line aside) must not
        // touch the wall clock at all, and every use of the checked helper
        // must propagate its error with `?` -- no `.unwrap()`, `.ok()`,
        // `.unwrap_or(..)`, `match`-and-substitute or bare binding.
        let outside_helpers = format!("{}{}", &production[..start], &production[end..]);
        let outside_code: String = outside_helpers
            .lines()
            .filter(|line| {
                let trimmed = line.trim_start();
                !trimmed.starts_with("//") && !trimmed.starts_with("use std::time::")
            })
            .collect::<Vec<_>>()
            .join("\n");
        // (`Instant`-based monotonic arithmetic such as
        // `saturating_duration_since` is not wall-clock and is allowed.)
        for banned in ["SystemTime", "UNIX_EPOCH", "unix_secs("] {
            assert!(
                !outside_code.contains(banned),
                "production code outside the clock helpers must not read the \
                 wall clock directly: found {banned}"
            );
        }
        assert_eq!(
            outside_code.matches("current_unix_checked()").count(),
            outside_code.matches("current_unix_checked()?").count(),
            "every call of current_unix_checked() outside its definition must \
             be `current_unix_checked()?`, never unwrapped, dropped or defaulted"
        );
    }

    #[test]
    fn relay_client_config_has_reasonable_defaults() {
        let config = RelayClientConfig::default();
        assert!(config.session_timeout >= Duration::from_secs(5));
        assert!(config.keepalive_interval >= Duration::from_secs(10));
        assert!(config.max_sessions_per_peer >= 1);
    }

    #[test]
    fn relay_client_session_effective_endpoint() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let session = RelayClientSession {
            session_id: SessionId::from([0x11; 16]),
            relay_addr: "192.168.1.1:4500".parse().unwrap(),
            allocated_port: 5000,
            peer_node_id: test_node_id("peer-a"),
            established_at: Instant::now(),
            last_activity: Instant::now(),
            relay_id: [0xAA; 16],
            token_expires_at_unix: now_unix + 60,
        };

        let endpoint = session.effective_endpoint();
        assert_eq!(
            endpoint.addr,
            "192.168.1.1".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(endpoint.port, 5000);
    }

    #[test]
    fn relay_client_session_idle_detection() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut session = RelayClientSession {
            session_id: SessionId::from([0x22; 16]),
            relay_addr: "192.168.1.1:4500".parse().unwrap(),
            allocated_port: 5000,
            peer_node_id: test_node_id("peer-a"),
            established_at: Instant::now(),
            last_activity: Instant::now(),
            relay_id: [0xAA; 16],
            token_expires_at_unix: now_unix + 60,
        };

        // Fresh session should not be idle
        assert!(!session.is_idle(Duration::from_secs(30)));

        // Manually set last_activity to the past
        session.last_activity = Instant::now() - Duration::from_secs(60);
        assert!(session.is_idle(Duration::from_secs(30)));
    }

    #[test]
    fn serialize_relay_hello_produces_valid_format() {
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let token = RelaySessionToken::sign(&signing_key, "node-a", "node-b", [0xAA; 16], 60);

        let hello = RelayHello {
            node_id: "node-a".to_owned(),
            peer_node_id: "node-b".to_owned(),
            session_token: token,
            addr_validation_artifact: None,
        };

        let bytes = serialize_relay_hello(&hello);
        assert!(!bytes.is_empty());
        assert_eq!(bytes[0], RELAY_HELLO_MSG_TYPE);
    }

    /// Decode a pinned hex vector (golden tests only; test module is exempt
    /// from the panic-family lints).
    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).expect("hex"), 16).expect("hex")
            })
            .collect()
    }

    /// D3 seams S2: the negotiation chooser table. Fail closed — only
    /// `Some(2)` speaks v2; absence, older, newer, and garbage all stay on
    /// v1, never guess-forward.
    #[test]
    fn pick_relay_hello_version_table() {
        assert_eq!(pick_relay_hello_version(None), 1);
        assert_eq!(
            pick_relay_hello_version(Some(RELAY_PROTOCOL_VERSION)),
            RELAY_PROTOCOL_VERSION
        );
        for advertised in [0u8, 1, 3, 4, 127, 255] {
            assert_eq!(
                pick_relay_hello_version(Some(advertised)),
                1,
                "advertisement {advertised} must not select v2"
            );
        }
    }

    /// Absence is v1 — golden pin on the UNCHANGED v1 serializer: with no
    /// advertisement the wire bytes are exactly the pre-D3 v1 hello layout
    /// (`[0x01][u16 len][node_id][u16 len][peer_node_id][u16 len][token]`,
    /// no artifact tail). The chooser decision is asserted first so a
    /// chooser that stopped defaulting to v1 fails this test too, not just
    /// the table above.
    #[test]
    fn absent_advertisement_sends_exact_v1_hello_bytes() {
        assert_eq!(pick_relay_hello_version(None), RELAY_HELLO_PROTOCOL_V1);
        let token = RelaySessionToken {
            node_id: "node-a".to_owned(),
            peer_node_id: "node-b".to_owned(),
            relay_id: [0xAA; 16],
            scope: RELAY_TOKEN_SCOPE.to_owned(),
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_000_060,
            nonce: [0x11; 16],
            signature: [0x22; 64],
        };
        let hello = RelayHello {
            node_id: "node-a".to_owned(),
            peer_node_id: "node-b".to_owned(),
            session_token: token,
            addr_validation_artifact: None,
        };
        let bytes = serialize_relay_hello(&hello);
        const GOLDEN_V1_HELLO_HEX: &str = concat!(
            "0100066e6f64652d6100066e6f64652d62009a",
            "0100066e6f64652d6100066e6f64652d62",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "0017666f72776172645f636970686572746578745f6f6e6c79",
            "000000006553f100000000006553f13c",
            "11111111111111111111111111111111",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "2222222222222222222222222222222222222222222222222222222222222222"
        );
        let expected = unhex(GOLDEN_V1_HELLO_HEX);
        assert_eq!(bytes.len(), expected.len());
        assert_eq!(bytes, expected);
    }

    #[test]
    fn parse_relay_hello_ack_valid() {
        let session_id = [0x55; 16];
        let mut data = vec![RELAY_HELLO_ACK_MSG_TYPE];
        data.extend_from_slice(&session_id);
        data.extend_from_slice(&5000u16.to_be_bytes()); // allocated_port

        let ack = parse_relay_hello_ack(&data).expect("should parse valid ack");
        assert_eq!(*ack.session_id.as_bytes(), session_id);
        assert_eq!(ack.allocated_port, 5000);
    }

    #[test]
    fn parse_relay_hello_ack_rejects_malformed_ack_fields() {
        let valid_session_id = [0x55; 16];

        let mut zero_port = vec![RELAY_HELLO_ACK_MSG_TYPE];
        zero_port.extend_from_slice(&valid_session_id);
        zero_port.extend_from_slice(&0u16.to_be_bytes());
        assert!(
            parse_relay_hello_ack(&zero_port)
                .expect_err("zero allocated port must fail")
                .contains("port")
        );

        let mut zero_session = vec![RELAY_HELLO_ACK_MSG_TYPE];
        zero_session.extend_from_slice(&[0u8; 16]);
        zero_session.extend_from_slice(&5000u16.to_be_bytes());
        assert!(
            parse_relay_hello_ack(&zero_session)
                .expect_err("zero session id must fail")
                .contains("session id")
        );

        let mut trailing = vec![RELAY_HELLO_ACK_MSG_TYPE];
        trailing.extend_from_slice(&valid_session_id);
        trailing.extend_from_slice(&5000u16.to_be_bytes());
        trailing.push(0);
        assert!(
            parse_relay_hello_ack(&trailing)
                .expect_err("trailing bytes must fail")
                .contains("trailing")
        );
    }

    #[test]
    fn parse_relay_hello_ack_reject() {
        let mut data = vec![RELAY_REJECT_MSG_TYPE];
        data.extend_from_slice(b"capacity exceeded");

        let err = parse_relay_hello_ack(&data).expect_err("should return error for reject");
        assert!(err.contains("capacity"));
    }

    #[test]
    fn relay_client_new_creates_empty_session_map() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[1u8; 32]));
        let client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        assert_eq!(client.active_session_count(), 0);
        assert!(!client.has_session(&test_node_id("peer-b")));
        assert!(!client.is_bound());
    }

    #[test]
    fn local_relay_session_token_issuer_signs_bound_token() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[8u8; 32]));
        let issuer = LocalRelaySessionTokenIssuer::new(Arc::clone(&signing_key));
        let relay_id = [0xCC; 16];
        let token = issuer
            .issue_token(
                &test_node_id("node-a"),
                &test_node_id("peer-b"),
                relay_id,
                60,
            )
            .expect("local issuer should sign token");

        assert_eq!(token.node_id, "node-a");
        assert_eq!(token.peer_node_id, "peer-b");
        assert_eq!(token.relay_id, relay_id);
        token
            .verify_signature(&signing_key.verifying_key())
            .expect("token should verify");
    }

    #[test]
    fn preissued_relay_session_token_issuer_consumes_matching_signed_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let relay_id = [0xCC; 16];
        let token = RelaySessionToken::sign_at(
            &signing_key,
            "node-a",
            "peer-b",
            relay_id,
            current_unix(),
            60,
        );
        let token_path = dir.path().join("0001.relay-token");
        fs::write(
            &token_path,
            rustynet_control::relay_session_token_to_wire(&token),
        )
        .expect("write token");
        #[cfg(unix)]
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

        let issuer = PreissuedRelaySessionTokenIssuer::new(
            dir.path().to_path_buf(),
            signing_key.verifying_key(),
        )
        .expect("restricted spool should be accepted");
        let issued = issuer
            .issue_token(
                &test_node_id("node-a"),
                &test_node_id("peer-b"),
                relay_id,
                60,
            )
            .expect("matching preissued token should issue");

        assert!(token.ct_eq(&issued));
        assert!(!token_path.exists(), "token artifact must be one-use");
    }

    #[test]
    fn preissued_relay_session_token_issuer_rejects_tampered_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let relay_id = [0xCC; 16];
        let token = RelaySessionToken::sign_at(
            &signing_key,
            "node-a",
            "peer-b",
            relay_id,
            current_unix(),
            60,
        );
        let token_path = dir.path().join("0001.relay-token");
        let wire = rustynet_control::relay_session_token_to_wire(&token)
            .replace("peer_node_id=peer-b", "peer_node_id=peer-c");
        fs::write(&token_path, wire).expect("write token");
        #[cfg(unix)]
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

        let issuer = PreissuedRelaySessionTokenIssuer::new(
            dir.path().to_path_buf(),
            signing_key.verifying_key(),
        )
        .expect("restricted spool should be accepted");
        let err = issuer
            .issue_token(
                &test_node_id("node-a"),
                &test_node_id("peer-b"),
                relay_id,
                60,
            )
            .expect_err("tampered token must fail closed");

        assert!(err.to_string().contains("signature invalid"));
        assert!(
            token_path.exists(),
            "rejected token artifact must remain for audit"
        );
    }

    struct FailingRelaySessionTokenIssuer;

    impl RelaySessionTokenIssuer for FailingRelaySessionTokenIssuer {
        fn issue_token(
            &self,
            _node_id: &NodeId,
            _peer_node_id: &NodeId,
            _relay_id: [u8; 16],
            _ttl_secs: u64,
        ) -> Result<RelaySessionToken, RelayClientError> {
            Err(RelayClientError::TokenSigning(
                "issuer unavailable".to_owned(),
            ))
        }
    }

    struct StaticRelaySessionTokenIssuer {
        token: RelaySessionToken,
    }

    impl RelaySessionTokenIssuer for StaticRelaySessionTokenIssuer {
        fn issue_token(
            &self,
            _node_id: &NodeId,
            _peer_node_id: &NodeId,
            _relay_id: [u8; 16],
            _ttl_secs: u64,
        ) -> Result<RelaySessionToken, RelayClientError> {
            Ok(self.token.clone())
        }
    }

    #[test]
    fn relay_client_fails_closed_when_token_issuer_fails() {
        let peer_id = test_node_id("peer-b");
        let mut client = RelayClient::new_with_token_issuer(
            test_node_id("node-a"),
            Arc::new(FailingRelaySessionTokenIssuer),
            RelayClientConfig::default(),
        );

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                "192.168.1.1:4500".parse().unwrap(),
                [0xCC; 16],
                60,
                None,
                |_target, _hello, _timeout| unreachable!("token failure must happen before I/O"),
            )
            .expect_err("token issuer failure must fail closed");

        assert!(matches!(err, RelayClientError::TokenSigning(_)));
        assert!(!client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_rejects_unbound_issuer_token_before_io() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut token = RelaySessionToken::sign_at(
            &signing_key,
            "node-a",
            "wrong-peer",
            [0xCC; 16],
            current_unix(),
            60,
        );
        token.scope = RELAY_TOKEN_SCOPE.to_owned();
        let peer_id = test_node_id("peer-b");
        let mut client = RelayClient::new_with_token_issuer(
            test_node_id("node-a"),
            Arc::new(StaticRelaySessionTokenIssuer { token }),
            RelayClientConfig::default(),
        );

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                "192.168.1.1:4500".parse().unwrap(),
                [0xCC; 16],
                60,
                None,
                |_target, _hello, _timeout| {
                    unreachable!("issuer token validation must happen before I/O")
                },
            )
            .expect_err("unbound issuer token must fail closed");

        assert!(matches!(err, RelayClientError::TokenSigning(_)));
        assert!(err.to_string().contains("peer_node_id mismatch"));
        assert!(!client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_rejects_stale_or_oversized_issuer_token_before_io() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let peer_id = test_node_id("peer-b");
        let now = current_unix();

        for (token, expected) in [
            (
                RelaySessionToken::sign_at(
                    &signing_key,
                    "node-a",
                    "peer-b",
                    [0xCC; 16],
                    now.saturating_sub(120),
                    60,
                ),
                "already expired",
            ),
            (
                RelaySessionToken::sign_at(
                    &signing_key,
                    "node-a",
                    "peer-b",
                    [0xCC; 16],
                    now,
                    MAX_RELAY_SESSION_TOKEN_TTL_SECS + 1,
                ),
                "ttl must",
            ),
            (
                RelaySessionToken::sign_at(
                    &signing_key,
                    "node-a",
                    "peer-b",
                    [0xCC; 16],
                    // The client reads its own clock after this one; a second may tick over in
                    // between (a loaded host). Stay clearly past the skew allowance so the case
                    // cannot slip under it: +1 was a flake, the check itself is unchanged.
                    now.saturating_add(RELAY_SESSION_TOKEN_CLIENT_CLOCK_SKEW_SECS + 5),
                    60,
                ),
                "future",
            ),
        ] {
            let mut client = RelayClient::new_with_token_issuer(
                test_node_id("node-a"),
                Arc::new(StaticRelaySessionTokenIssuer { token }),
                RelayClientConfig::default(),
            );
            let err = client
                .establish_session_with_round_trip(
                    &peer_id,
                    "192.168.1.1:4500".parse().unwrap(),
                    [0xCC; 16],
                    60,
                    None,
                    |_target, _hello, _timeout| {
                        unreachable!("issuer token validation must happen before I/O")
                    },
                )
                .expect_err("invalid issuer token must fail closed");

            assert!(matches!(err, RelayClientError::TokenSigning(_)));
            assert!(
                err.to_string().contains(expected),
                "expected '{expected}' in '{err}'"
            );
            assert!(!client.has_session(&peer_id));
        }
    }

    #[test]
    fn relay_client_rejects_token_ttl_outside_relay_bounds_before_io() {
        let peer_id = test_node_id("peer-b");
        let signing_key = Arc::new(SigningKey::from_bytes(&[9u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        for ttl_secs in [0, MAX_RELAY_SESSION_TOKEN_TTL_SECS + 1] {
            let err = client
                .establish_session_with_round_trip(
                    &peer_id,
                    "192.168.1.1:4500".parse().unwrap(),
                    [0xCC; 16],
                    ttl_secs,
                    None,
                    |_target, _hello, _timeout| {
                        unreachable!("ttl validation must happen before I/O")
                    },
                )
                .expect_err("out-of-bounds relay token ttl must fail closed");
            assert!(matches!(err, RelayClientError::TokenSigning(_)));
            assert!(!client.has_session(&peer_id));
        }
    }

    #[test]
    fn relay_client_rejects_token_with_node_id_mismatch_before_io() {
        // The token's own `node_id` field must match the client's node_id.
        // A token issued for a different node would let an attacker who
        // captured it impersonate that node against the relay.
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut token = RelaySessionToken::sign_at(
            &signing_key,
            "wrong-node",
            "peer-b",
            [0xCC; 16],
            current_unix(),
            60,
        );
        token.scope = RELAY_TOKEN_SCOPE.to_owned();
        let peer_id = test_node_id("peer-b");
        let mut client = RelayClient::new_with_token_issuer(
            test_node_id("node-a"),
            Arc::new(StaticRelaySessionTokenIssuer { token }),
            RelayClientConfig::default(),
        );

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                "192.168.1.1:4500".parse().unwrap(),
                [0xCC; 16],
                60,
                None,
                |_target, _hello, _timeout| {
                    unreachable!("node_id validation must happen before I/O")
                },
            )
            .expect_err("token with node_id mismatch must fail closed");

        assert!(matches!(err, RelayClientError::TokenSigning(_)));
        assert!(err.to_string().contains("node_id mismatch"));
        assert!(!client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_rejects_token_with_relay_id_mismatch_before_io() {
        // The token must be bound to the same relay_id the client is connecting
        // to.  A token issued for relay-A must not be redeemable at relay-B,
        // even if both are in the same signed fleet.
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut token = RelaySessionToken::sign_at(
            &signing_key,
            "node-a",
            "peer-b",
            [0xAA; 16], // token bound to relay-AA
            current_unix(),
            60,
        );
        token.scope = RELAY_TOKEN_SCOPE.to_owned();
        let peer_id = test_node_id("peer-b");
        let mut client = RelayClient::new_with_token_issuer(
            test_node_id("node-a"),
            Arc::new(StaticRelaySessionTokenIssuer { token }),
            RelayClientConfig::default(),
        );

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                "192.168.1.1:4500".parse().unwrap(),
                [0xBB; 16], // client requesting relay-BB
                60,
                None,
                |_target, _hello, _timeout| {
                    unreachable!("relay_id validation must happen before I/O")
                },
            )
            .expect_err("token with relay_id mismatch must fail closed");

        assert!(matches!(err, RelayClientError::TokenSigning(_)));
        assert!(err.to_string().contains("relay_id mismatch"));
        assert!(!client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_rejects_token_with_wrong_scope_before_io() {
        // The token must carry the canonical relay-session scope label so a
        // token forged with a different scope (e.g. one issued for a separate
        // ceremony) cannot be replayed against the relay session protocol.
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut token = RelaySessionToken::sign_at(
            &signing_key,
            "node-a",
            "peer-b",
            [0xCC; 16],
            current_unix(),
            60,
        );
        token.scope = "rustynet.relay.OTHER_SCOPE".to_owned();
        let peer_id = test_node_id("peer-b");
        let mut client = RelayClient::new_with_token_issuer(
            test_node_id("node-a"),
            Arc::new(StaticRelaySessionTokenIssuer { token }),
            RelayClientConfig::default(),
        );

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                "192.168.1.1:4500".parse().unwrap(),
                [0xCC; 16],
                60,
                None,
                |_target, _hello, _timeout| unreachable!("scope validation must happen before I/O"),
            )
            .expect_err("token with wrong scope must fail closed");

        assert!(matches!(err, RelayClientError::TokenSigning(_)));
        assert!(err.to_string().contains("scope mismatch"));
        assert!(!client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_rejects_token_with_all_zero_nonce_before_io() {
        // An all-zero nonce is the signature of a forged or uninitialised
        // token — any genuine token signed with a CSPRNG will have a non-zero
        // nonce.  Accepting an all-zero nonce would let an attacker who
        // controlled the issuer trivially construct tokens with predictable
        // bytes (and risk replay if the relay caches by nonce).
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut token = RelaySessionToken::sign_at(
            &signing_key,
            "node-a",
            "peer-b",
            [0xCC; 16],
            current_unix(),
            60,
        );
        // Force the nonce to all zeros after signing.
        token.nonce = [0u8; 16];
        token.scope = RELAY_TOKEN_SCOPE.to_owned();
        let peer_id = test_node_id("peer-b");
        let mut client = RelayClient::new_with_token_issuer(
            test_node_id("node-a"),
            Arc::new(StaticRelaySessionTokenIssuer { token }),
            RelayClientConfig::default(),
        );

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                "192.168.1.1:4500".parse().unwrap(),
                [0xCC; 16],
                60,
                None,
                |_target, _hello, _timeout| unreachable!("nonce validation must happen before I/O"),
            )
            .expect_err("token with all-zero nonce must fail closed");

        assert!(matches!(err, RelayClientError::TokenSigning(_)));
        assert!(err.to_string().contains("nonce"));
        assert!(!client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_rejects_token_with_ttl_exceeding_requested_ttl_before_io() {
        // The token's encoded TTL must not exceed the TTL the client asked
        // the issuer for — otherwise an issuer-side bug or compromise could
        // grant a longer-lived session than the client is willing to hold.
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut token = RelaySessionToken::sign_at(
            &signing_key,
            "node-a",
            "peer-b",
            [0xCC; 16],
            current_unix(),
            120, // token TTL = 120s
        );
        token.scope = RELAY_TOKEN_SCOPE.to_owned();
        let peer_id = test_node_id("peer-b");
        let mut client = RelayClient::new_with_token_issuer(
            test_node_id("node-a"),
            Arc::new(StaticRelaySessionTokenIssuer { token }),
            RelayClientConfig::default(),
        );

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                "192.168.1.1:4500".parse().unwrap(),
                [0xCC; 16],
                60, // client only asked for 60s
                None,
                |_target, _hello, _timeout| {
                    unreachable!("ttl-exceeds validation must happen before I/O")
                },
            )
            .expect_err("token TTL exceeding requested TTL must fail closed");

        assert!(matches!(err, RelayClientError::TokenSigning(_)));
        assert!(err.to_string().contains("ttl exceeds requested"));
        assert!(!client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_cleanup_removes_idle_sessions() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signing_key = Arc::new(SigningKey::from_bytes(&[1u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        // Manually insert a session
        let peer_id = test_node_id("peer-b");
        client.sessions.insert(
            peer_id.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x33; 16]),
                relay_addr: "192.168.1.1:4500".parse().unwrap(),
                allocated_port: 5000,
                peer_node_id: peer_id.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now() - Duration::from_secs(120),
                relay_id: [0xAA; 16],
                token_expires_at_unix: now_unix + 60,
            },
        );

        assert_eq!(client.active_session_count(), 1);
        client.cleanup_idle_sessions(Duration::from_secs(60));
        assert_eq!(client.active_session_count(), 0);
    }

    #[test]
    fn relay_client_cleanup_inactive_removes_expired_sessions() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signing_key = Arc::new(SigningKey::from_bytes(&[1u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        let expired_peer = test_node_id("peer-expired");
        client.sessions.insert(
            expired_peer.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x34; 16]),
                relay_addr: "192.168.1.1:4500".parse().unwrap(),
                allocated_port: 5001,
                peer_node_id: expired_peer.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now(),
                relay_id: [0xAA; 16],
                token_expires_at_unix: now_unix,
            },
        );

        let live_peer = test_node_id("peer-live");
        client.sessions.insert(
            live_peer.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x35; 16]),
                relay_addr: "192.168.1.1:4500".parse().unwrap(),
                allocated_port: 5002,
                peer_node_id: live_peer.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now(),
                relay_id: [0xAA; 16],
                token_expires_at_unix: now_unix + 60,
            },
        );

        client.cleanup_inactive_sessions(Duration::from_secs(60), now_unix);

        assert!(!client.has_session(&expired_peer));
        assert!(client.has_session(&live_peer));
    }

    #[test]
    fn relay_client_session_token_refresh_due_tracks_expiry_margin() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let session = RelayClientSession {
            session_id: SessionId::from([0x44; 16]),
            relay_addr: "192.168.1.1:4500".parse().unwrap(),
            allocated_port: 5001,
            peer_node_id: test_node_id("peer-b"),
            established_at: Instant::now(),
            last_activity: Instant::now(),
            relay_id: [0xBB; 16],
            token_expires_at_unix: now_unix + 30,
        };

        assert!(!session.token_refresh_due(now_unix, 10));
        assert!(session.token_refresh_due(now_unix, 31));
    }

    #[test]
    fn relay_client_scripted_establish_session_success() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[2u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        // Script a successful establishment
        client.script_establish_session_result(Ok(5001));

        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let relay_id = [0xAA; 16];

        let endpoint = client
            .establish_session(&peer_id, relay_addr, relay_id, 60)
            .expect("should succeed with scripted result");

        assert_eq!(endpoint.port, 5001);
        assert!(client.has_session(&peer_id));
        assert_eq!(client.active_session_count(), 1);
    }

    #[test]
    fn relay_client_scripted_establish_session_failure_then_success() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[3u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        // Script a failure followed by success (simulating retry scenario)
        client.script_establish_session_result(Err(RelayClientError::Timeout));
        client.script_establish_session_result(Ok(5002));

        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let relay_id = [0xAA; 16];

        // First attempt fails
        let err = client
            .establish_session(&peer_id, relay_addr, relay_id, 60)
            .expect_err("first attempt should fail");
        assert!(matches!(err, RelayClientError::Timeout));
        assert!(!client.has_session(&peer_id));

        // Second attempt succeeds
        let endpoint = client
            .establish_session(&peer_id, relay_addr, relay_id, 60)
            .expect("second attempt should succeed");
        assert_eq!(endpoint.port, 5002);
        assert!(client.has_session(&peer_id));
    }

    /// P-003 continuity: the spent-token counters are client-lifetime totals.
    /// None of the session-lifecycle paths — touch, the two cleanups, close,
    /// or a failed establishment — may reset them, or a mid-soak journal
    /// would silently read the node as `unmeasured`.
    #[test]
    fn relay_client_token_spend_counters_survive_every_session_lifecycle_path() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[7u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        client.script_establish_session_result(Ok(5021));

        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let relay_id = [0xBB; 16];

        client
            .establish_session(&peer_id, relay_addr, relay_id, 60)
            .expect("scripted establishment should succeed");
        assert_eq!(client.tokens_spent_total(), 1);
        let last = client
            .last_token_spent_unix()
            .expect("a spent token must timestamp the last spend");

        // touch_session refreshes activity, never the counters.
        client.touch_session(&peer_id);
        assert_eq!(client.tokens_spent_total(), 1);
        assert_eq!(client.last_token_spent_unix(), Some(last));

        // Idle and expiry cleanups drop sessions, not counter history. Both
        // run while the fresh session is still live, so both really retain.
        client.cleanup_idle_sessions(Duration::from_secs(60));
        assert_eq!(client.tokens_spent_total(), 1);
        assert_eq!(client.last_token_spent_unix(), Some(last));

        client.cleanup_expired_sessions(current_unix());
        assert_eq!(client.tokens_spent_total(), 1);
        assert_eq!(client.last_token_spent_unix(), Some(last));

        // Closing the session keeps the spend history.
        assert!(client.close_session(&peer_id).is_some());
        assert_eq!(client.tokens_spent_total(), 1);
        assert_eq!(client.last_token_spent_unix(), Some(last));

        // A failed establishment is not a counter reset either. This one
        // fails closed on its zero ttl before the issuer hands over a token,
        // so the spend stays at exactly the one token from the success.
        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                relay_id,
                0,
                None,
                |_target, _hello, _timeout| {
                    unreachable!("a zero ttl must fail closed before any transport I/O")
                },
            )
            .expect_err("a zero ttl must fail closed");
        assert!(
            matches!(err, RelayClientError::TokenSigning(_)),
            "unexpected error: {err}"
        );
        assert_eq!(client.tokens_spent_total(), 1);
        assert_eq!(client.last_token_spent_unix(), Some(last));
    }

    /// Every session-drop entry point keeps the spend history intact, and a
    /// re-establishment after each drop adds exactly one more spend. The
    /// daemon reaches these paths through different failures: a keepalive
    /// send failure closes the session, the token-expiry sweeper drops it,
    /// and a clean failover removes it by peer, while the combined
    /// inactivity sweeper and the idle sweeper are the public primitives
    /// behind the periodic walks. Backdating the session fields is the same
    /// trick the insertion-based cleanup tests use, so each sweeper really
    /// drops the session instead of silently retaining it.
    #[test]
    fn relay_client_token_spend_counter_survives_every_drop_path_and_reestablishment() {
        fn establish_scripted(
            client: &mut RelayClient,
            peer_id: &NodeId,
            relay_addr: SocketAddr,
            relay_id: [u8; 16],
            port: u16,
            expected_spends: u64,
        ) {
            client.script_establish_session_result(Ok(port));
            client
                .establish_session(peer_id, relay_addr, relay_id, 60)
                .expect("scripted establishment should succeed");
            assert_eq!(client.tokens_spent_total(), expected_spends);
            assert!(client.has_session(peer_id));
        }

        let signing_key = Arc::new(SigningKey::from_bytes(&[9u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let relay_id = [0xCC; 16];
        let idle_timeout = Duration::from_secs(60);

        establish_scripted(&mut client, &peer_id, relay_addr, relay_id, 5031, 1);
        let last = client
            .last_token_spent_unix()
            .expect("a spent token must timestamp the last spend");

        // Idle sweeper: the periodic idle walk drops the session, the spend
        // history stays.
        client
            .sessions
            .get_mut(&peer_id)
            .expect("session present")
            .last_activity = Instant::now() - Duration::from_secs(3600);
        client.cleanup_idle_sessions(idle_timeout);
        assert_eq!(client.active_session_count(), 0);
        assert_eq!(client.tokens_spent_total(), 1);
        assert_eq!(client.last_token_spent_unix(), Some(last));

        establish_scripted(&mut client, &peer_id, relay_addr, relay_id, 5032, 2);

        // Combined inactivity sweeper, expiry arm: an expired token drops
        // the session without touching the counters.
        let now_unix = current_unix();
        client
            .sessions
            .get_mut(&peer_id)
            .expect("session present")
            .token_expires_at_unix = now_unix;
        client.cleanup_inactive_sessions(idle_timeout, now_unix);
        assert_eq!(client.active_session_count(), 0);
        assert_eq!(client.tokens_spent_total(), 2);
        assert_eq!(client.last_token_spent_unix(), Some(last));

        establish_scripted(&mut client, &peer_id, relay_addr, relay_id, 5033, 3);

        // Token-expiry sweeper: the daemon's stale-session path.
        let now_unix = current_unix();
        client
            .sessions
            .get_mut(&peer_id)
            .expect("session present")
            .token_expires_at_unix = now_unix;
        client.cleanup_expired_sessions(now_unix);
        assert_eq!(client.active_session_count(), 0);
        assert_eq!(client.tokens_spent_total(), 3);
        assert_eq!(client.last_token_spent_unix(), Some(last));

        establish_scripted(&mut client, &peer_id, relay_addr, relay_id, 5034, 4);

        // Keepalive-loss path: closing the session keeps the spend history.
        assert!(client.close_session(&peer_id).is_some());
        assert_eq!(client.active_session_count(), 0);
        assert_eq!(client.tokens_spent_total(), 4);
        assert_eq!(client.last_token_spent_unix(), Some(last));

        establish_scripted(&mut client, &peer_id, relay_addr, relay_id, 5035, 5);

        // Clean failover path: removing the session by peer keeps the spend
        // history too.
        assert!(client.remove_session(&peer_id).is_some());
        assert_eq!(client.active_session_count(), 0);
        assert_eq!(client.tokens_spent_total(), 5);
        assert_eq!(client.last_token_spent_unix(), Some(last));
        assert!(!client.has_session(&peer_id));
    }

    /// The spend counter saturates: one more issued token at u64::MAX must
    /// not wrap the counter back to zero, because a wrapped counter would
    /// read as "never spent" and poison every downstream journal delta.
    /// Saturating arithmetic keeps MAX; only wrapping arithmetic would
    /// silently reset it. The test module lives in the same file as the
    /// private field, so the maximum value is planted directly.
    #[test]
    fn relay_client_token_spend_counter_saturates_instead_of_wrapping() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[11u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        client.tokens_spent_total = u64::MAX;
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let relay_id = [0xDD; 16];

        client.script_establish_session_result(Ok(5036));
        client
            .establish_session(&peer_id, relay_addr, relay_id, 60)
            .expect("scripted establishment should succeed");

        // Saturating: MAX + 1 stays MAX and the session is still created.
        assert_eq!(client.tokens_spent_total(), u64::MAX);
        assert!(client.has_session(&peer_id));
        assert!(
            client.last_token_spent_unix().unwrap_or_default() > 0,
            "the saturated spend still stamps the last spend time"
        );
    }

    /// P-003 count-before-validate: the counter is incremented the moment the
    /// issuer hands the token over, BEFORE the issued form is validated. A
    /// token that left the issuer is spent whether or not validation admits
    /// it, so a rejected issued form must still count while no session is
    /// created. The expired and oversized issued forms are the same ones the
    /// issuer-token tests build.
    #[test]
    fn relay_client_counts_a_rejected_issued_token_as_spent_before_io() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let peer_id = test_node_id("peer-b");
        let now = current_unix();

        for (token, expected) in [
            (
                RelaySessionToken::sign_at(
                    &signing_key,
                    "node-a",
                    "peer-b",
                    [0xCC; 16],
                    now.saturating_sub(120),
                    60,
                ),
                "already expired",
            ),
            (
                RelaySessionToken::sign_at(
                    &signing_key,
                    "node-a",
                    "peer-b",
                    [0xCC; 16],
                    now,
                    MAX_RELAY_SESSION_TOKEN_TTL_SECS + 1,
                ),
                "ttl must",
            ),
        ] {
            let mut client = RelayClient::new_with_token_issuer(
                test_node_id("node-a"),
                Arc::new(StaticRelaySessionTokenIssuer { token }),
                RelayClientConfig::default(),
            );

            let err = client
                .establish_session_with_round_trip(
                    &peer_id,
                    "192.168.1.1:4500".parse().unwrap(),
                    [0xCC; 16],
                    60,
                    None,
                    |_target, _hello, _timeout| {
                        unreachable!("issued-token validation must happen before I/O")
                    },
                )
                .expect_err("a rejected issued token must fail closed");

            assert!(err.to_string().contains(expected), "{err}");
            // The token left the issuer, so it was spent even though the
            // session was never created: counted, timestamped, no session.
            assert_eq!(client.tokens_spent_total(), 1);
            assert!(client.last_token_spent_unix().is_some());
            assert!(!client.has_session(&peer_id));
            assert_eq!(client.active_session_count(), 0);
        }
    }

    #[test]
    fn relay_client_close_session_removes_from_map() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[4u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        client.script_establish_session_result(Ok(5003));

        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let relay_id = [0xAA; 16];

        client
            .establish_session(&peer_id, relay_addr, relay_id, 60)
            .expect("should succeed");
        assert!(client.has_session(&peer_id));

        let closed = client.close_session(&peer_id);
        assert!(closed.is_some());
        assert!(!client.has_session(&peer_id));
        assert_eq!(client.active_session_count(), 0);
    }

    #[test]
    fn relay_client_touch_session_updates_last_activity() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signing_key = Arc::new(SigningKey::from_bytes(&[5u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        let peer_id = test_node_id("peer-b");

        // Manually insert an old session
        client.sessions.insert(
            peer_id.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x55; 16]),
                relay_addr: "192.168.1.1:4500".parse().unwrap(),
                allocated_port: 5004,
                peer_node_id: peer_id.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now() - Duration::from_secs(100),
                relay_id: [0xAA; 16],
                token_expires_at_unix: now_unix + 300,
            },
        );

        // Session should be idle
        let session = client.session_for_peer(&peer_id).unwrap();
        assert!(session.is_idle(Duration::from_secs(60)));

        // Touch session
        client.touch_session(&peer_id);

        // Session should no longer be idle
        let session = client.session_for_peer(&peer_id).unwrap();
        assert!(!session.is_idle(Duration::from_secs(60)));
    }

    #[test]
    fn relay_client_relay_endpoint_for_peer_returns_correct_endpoint() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signing_key = Arc::new(SigningKey::from_bytes(&[6u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        let peer_id = test_node_id("peer-b");

        // No session yet
        assert!(client.relay_endpoint_for_peer(&peer_id).is_none());

        // Add session
        client.sessions.insert(
            peer_id.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x66; 16]),
                relay_addr: "10.0.0.1:4500".parse().unwrap(),
                allocated_port: 6000,
                peer_node_id: peer_id.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now(),
                relay_id: [0xCC; 16],
                token_expires_at_unix: now_unix + 300,
            },
        );

        let endpoint = client
            .relay_endpoint_for_peer(&peer_id)
            .expect("should have endpoint");
        assert_eq!(endpoint.addr.to_string(), "10.0.0.1");
        assert_eq!(endpoint.port, 6000);
    }

    #[test]
    fn relay_client_sessions_needing_keepalive_returns_stale_sessions() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signing_key = Arc::new(SigningKey::from_bytes(&[7u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig {
                keepalive_interval: Duration::from_secs(25),
                ..Default::default()
            },
        );

        let peer_a = test_node_id("peer-a");
        let peer_b = test_node_id("peer-b");

        // Add session with recent activity (should NOT need keepalive)
        client.sessions.insert(
            peer_a.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x77; 16]),
                relay_addr: "10.0.0.1:4500".parse().unwrap(),
                allocated_port: 7001,
                peer_node_id: peer_a.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now(),
                relay_id: [0xDD; 16],
                token_expires_at_unix: now_unix + 300,
            },
        );

        // Add session with old activity (should need keepalive)
        client.sessions.insert(
            peer_b.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x88; 16]),
                relay_addr: "10.0.0.2:4500".parse().unwrap(),
                allocated_port: 7002,
                peer_node_id: peer_b.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now() - Duration::from_secs(30),
                relay_id: [0xEE; 16],
                token_expires_at_unix: now_unix + 300,
            },
        );

        let needs_keepalive = client.sessions_needing_keepalive();
        assert_eq!(needs_keepalive.len(), 1);
        assert_eq!(needs_keepalive[0], peer_b);

        // FIS-0015 seam: sessions_with_elapsed reports EVERY session with
        // its observed gap so the daemon can apply per-peer thresholds.
        let with_elapsed = client.sessions_with_elapsed();
        assert_eq!(with_elapsed.len(), 2);
        let gap_a = with_elapsed
            .iter()
            .find(|(peer, _)| *peer == peer_a)
            .map(|(_, elapsed)| *elapsed)
            .expect("peer-a present");
        let gap_b = with_elapsed
            .iter()
            .find(|(peer, _)| *peer == peer_b)
            .map(|(_, elapsed)| *elapsed)
            .expect("peer-b present");
        assert!(
            gap_a < Duration::from_secs(5),
            "recent session gap: {gap_a:?}"
        );
        assert!(
            gap_b >= Duration::from_secs(30),
            "stale session gap: {gap_b:?}"
        );
    }

    #[test]
    fn relay_client_sessions_needing_token_refresh_returns_expiring_sessions() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signing_key = Arc::new(SigningKey::from_bytes(&[8u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        let peer_a = test_node_id("peer-a");
        let peer_b = test_node_id("peer-b");

        // Add session with long-lived token (should NOT need refresh)
        client.sessions.insert(
            peer_a.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x99; 16]),
                relay_addr: "10.0.0.1:4500".parse().unwrap(),
                allocated_port: 8001,
                peer_node_id: peer_a.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now(),
                relay_id: [0xAA; 16],
                token_expires_at_unix: now_unix + 300, // Expires in 5 minutes
            },
        );

        // Add session with soon-expiring token (should need refresh)
        client.sessions.insert(
            peer_b.clone(),
            RelayClientSession {
                session_id: SessionId::from([0xAA; 16]),
                relay_addr: "10.0.0.2:4500".parse().unwrap(),
                allocated_port: 8002,
                peer_node_id: peer_b.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now(),
                relay_id: [0xBB; 16],
                token_expires_at_unix: now_unix + 30, // Expires in 30 seconds
            },
        );

        let needs_refresh = client.sessions_needing_token_refresh(now_unix);
        assert_eq!(needs_refresh.len(), 1);
        assert_eq!(needs_refresh[0].0, peer_b);
        assert_eq!(needs_refresh[0].1, now_unix + 30);
    }

    #[test]
    fn relay_client_keepalive_interval_returns_config_value() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[9u8; 32]));
        let client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig {
                keepalive_interval: Duration::from_secs(42),
                ..Default::default()
            },
        );

        assert_eq!(client.keepalive_interval(), Duration::from_secs(42));
    }

    #[test]
    fn relay_client_establish_session_with_round_trip_uses_provided_transport() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[10u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let allocated_port: u16 = 5010;
        let session_id = [0x66; 16];

        let endpoint = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                None,
                |target, _payload, _timeout| {
                    assert_eq!(target, relay_addr);
                    let mut ack = vec![RELAY_HELLO_ACK_MSG_TYPE];
                    ack.extend_from_slice(&session_id);
                    ack.extend_from_slice(&allocated_port.to_be_bytes());
                    Ok((ack, relay_addr))
                },
            )
            .expect("round-trip establish should succeed");

        assert_eq!(endpoint.addr, relay_addr.ip());
        assert_eq!(endpoint.port, allocated_port);
        assert!(client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_establish_round_trip_timeout_leaves_no_session() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[10u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                None,
                |_target, _payload, _timeout| Err(RelayClientError::Timeout),
            )
            .expect_err("relay timeout must fail closed");

        assert!(matches!(err, RelayClientError::Timeout));
        assert!(!client.has_session(&peer_id));
    }

    /// 19-byte relay ack: `[0x02] ++ session_id[16] ++ allocated_port[2]`.
    fn relay_ack_bytes(
        relay_addr: SocketAddr,
        allocated_port: u16,
        session_id: [u8; 16],
    ) -> Result<(Vec<u8>, SocketAddr), RelayClientError> {
        let mut ack = vec![RELAY_HELLO_ACK_MSG_TYPE];
        ack.extend_from_slice(&session_id);
        ack.extend_from_slice(&allocated_port.to_be_bytes());
        Ok((ack, relay_addr))
    }

    #[test]
    fn relay_client_sends_v2_hello_when_advertised_and_confirms_v2() {
        use rustynet_relay::transport::{RELAY_HELLO_V2_MSG_TYPE, parse_relay_hello_v2};

        let mut client = RelayClient::new(
            test_node_id("node-a"),
            Arc::new(SigningKey::from_bytes(&[11u8; 32])),
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let mut calls = 0usize;

        let endpoint = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                Some(RELAY_PROTOCOL_VERSION),
                |target, payload, _timeout| {
                    calls += 1;
                    assert_eq!(target, relay_addr);
                    if calls == 1 {
                        // First contact: a v2 frame whose mandatory artifact
                        // field is the all-zero first-contact placeholder.
                        assert_eq!(payload.first(), Some(&RELAY_HELLO_V2_MSG_TYPE));
                        let parsed = parse_relay_hello_v2(payload)
                            .expect("advertised-v2 hello should parse");
                        assert!(parsed.artifact_is_first_contact_placeholder());
                        let mut challenge = vec![RELAY_HELLO_CHALLENGE_MSG_TYPE];
                        challenge.extend_from_slice(&[0x5A; 32]);
                        return Ok((challenge, relay_addr));
                    }
                    // Challenge retry: same v2 dialect, real artifact attached.
                    assert_eq!(calls, 2);
                    assert_eq!(payload.first(), Some(&RELAY_HELLO_V2_MSG_TYPE));
                    let parsed =
                        parse_relay_hello_v2(payload).expect("v2 challenge retry should parse");
                    assert_eq!(parsed.addr_validation_artifact.as_bytes(), &[0x5A; 32]);
                    relay_ack_bytes(relay_addr, 5010, [0x66; 16])
                },
            )
            .expect("v2 establishment should succeed");

        assert_eq!(calls, 2);
        assert_eq!(endpoint.port, 5010);
        assert!(client.has_session(&peer_id));
        assert_eq!(client.v1_fallback_events_total(), 0);

        // v2 admission is remembered per relay: the next establishment
        // targets v2 even with NO advertisement, and never falls back.
        let peer2 = test_node_id("peer-c");
        let mut confirmed_calls = 0usize;
        client
            .establish_session_with_round_trip(
                &peer2,
                relay_addr,
                [0xAA; 16],
                60,
                None,
                |_target, payload, _timeout| {
                    confirmed_calls += 1;
                    assert_eq!(payload.first(), Some(&RELAY_HELLO_V2_MSG_TYPE));
                    relay_ack_bytes(relay_addr, 5011, [0x67; 16])
                },
            )
            .expect("v2-confirmed establishment should stay on v2 without an advertisement");
        assert_eq!(confirmed_calls, 1);
        assert_eq!(client.v1_fallback_events_total(), 0);
    }

    #[test]
    fn relay_client_falls_back_to_v1_after_v2_timeout_and_counts_it() {
        use rustynet_relay::transport::RELAY_HELLO_V2_MSG_TYPE;

        let mut client = RelayClient::new(
            test_node_id("node-a"),
            Arc::new(SigningKey::from_bytes(&[12u8; 32])),
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let mut calls = 0usize;

        let endpoint = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                Some(RELAY_PROTOCOL_VERSION),
                |_target, payload, _timeout| {
                    calls += 1;
                    if calls == 1 {
                        // The v2 attempt gets NO reply at all (typed timeout).
                        assert_eq!(payload.first(), Some(&RELAY_HELLO_V2_MSG_TYPE));
                        return Err(RelayClientError::Timeout);
                    }
                    // The bounded fallback reuses the SAME token on a v1 hello.
                    assert_eq!(calls, 2);
                    assert_eq!(payload.first(), Some(&RELAY_HELLO_MSG_TYPE));
                    relay_ack_bytes(relay_addr, 5010, [0x66; 16])
                },
            )
            .expect("bounded v1 fallback should establish the session");

        assert_eq!(calls, 2);
        assert_eq!(endpoint.port, 5010);
        assert!(client.has_session(&peer_id));
        assert_eq!(client.v1_fallback_events_total(), 1);

        // While the fallback window is open the client does NOT re-probe v2
        // against a relay that just dropped it, even though the snapshot
        // still advertises v2 — one timeout, not a retry loop.
        let peer2 = test_node_id("peer-c");
        let mut window_calls = 0usize;
        client
            .establish_session_with_round_trip(
                &peer2,
                relay_addr,
                [0xAA; 16],
                60,
                Some(RELAY_PROTOCOL_VERSION),
                |_target, payload, _timeout| {
                    window_calls += 1;
                    assert_eq!(payload.first(), Some(&RELAY_HELLO_MSG_TYPE));
                    relay_ack_bytes(relay_addr, 5011, [0x67; 16])
                },
            )
            .expect("window must keep the next establishment on v1");
        assert_eq!(window_calls, 1);
        assert_eq!(client.v1_fallback_events_total(), 1);
    }

    #[test]
    fn relay_client_never_falls_back_after_a_positive_v2_admission() {
        use rustynet_relay::transport::RELAY_HELLO_V2_MSG_TYPE;

        let mut client = RelayClient::new(
            test_node_id("node-a"),
            Arc::new(SigningKey::from_bytes(&[13u8; 32])),
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();

        client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                Some(RELAY_PROTOCOL_VERSION),
                |target, payload, _timeout| {
                    assert_eq!(payload.first(), Some(&RELAY_HELLO_V2_MSG_TYPE));
                    relay_ack_bytes(target, 5010, [0x66; 16])
                },
            )
            .expect("first v2 establishment should be admitted");

        // The relay admitted v2 once; a later silence must surface as an
        // error, never silently downgrade this relay to v1.
        let peer2 = test_node_id("peer-c");
        let err = client
            .establish_session_with_round_trip(
                &peer2,
                relay_addr,
                [0xAA; 16],
                60,
                Some(RELAY_PROTOCOL_VERSION),
                |_target, _payload, _timeout| Err(RelayClientError::Timeout),
            )
            .expect_err("a v2-confirmed relay must never be downgraded");

        assert!(matches!(err, RelayClientError::Timeout));
        assert_eq!(client.v1_fallback_events_total(), 0);
    }

    #[test]
    fn relay_client_fallback_knob_disabled_keeps_v2_failures_fatal() {
        use rustynet_relay::transport::RELAY_HELLO_V2_MSG_TYPE;

        let config = RelayClientConfig {
            relay_v1_fallback_enabled: false,
            ..RelayClientConfig::default()
        };
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            Arc::new(SigningKey::from_bytes(&[14u8; 32])),
            config,
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let mut saw_v2 = false;

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                Some(RELAY_PROTOCOL_VERSION),
                |_target, payload, _timeout| {
                    saw_v2 |= payload.first() == Some(&RELAY_HELLO_V2_MSG_TYPE);
                    Err(RelayClientError::Timeout)
                },
            )
            .expect_err("disabled fallback must keep the v2 failure fatal");

        assert!(saw_v2, "an advertised-v2 relay must be tried on v2 first");
        assert!(matches!(err, RelayClientError::Timeout));
        assert_eq!(client.v1_fallback_events_total(), 0);
        assert!(!client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_unadvertised_snapshot_keeps_v1_and_does_not_count_fallbacks() {
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            Arc::new(SigningKey::from_bytes(&[15u8; 32])),
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let mut saw_v1 = false;

        let endpoint = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                None,
                |_target, payload, _timeout| {
                    saw_v1 |= payload.first() == Some(&RELAY_HELLO_MSG_TYPE);
                    relay_ack_bytes(relay_addr, 5010, [0x66; 16])
                },
            )
            .expect("v1-only establishment should succeed");

        assert!(saw_v1);
        assert_eq!(endpoint.port, 5010);
        assert_eq!(client.v1_fallback_events_total(), 0);
    }

    #[test]
    fn relay_response_deadline_returns_timeout_on_socket_timeout() {
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let err = recv_relay_response_with_deadline(
            relay_addr,
            Duration::from_secs(1),
            |_remaining, _buf| Err(io::Error::new(io::ErrorKind::TimedOut, "synthetic timeout")),
        )
        .expect_err("socket timeout must terminate relay response wait");

        assert!(matches!(err, RelayClientError::Timeout));
    }

    #[test]
    fn relay_response_deadline_ignores_unrelated_source_then_times_out() {
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let unrelated_addr: SocketAddr = "192.168.1.2:4500".parse().unwrap();
        let mut calls = 0usize;

        let err = recv_relay_response_with_deadline(
            relay_addr,
            Duration::from_secs(1),
            |_remaining, buf| {
                calls += 1;
                if calls == 1 {
                    buf[..3].copy_from_slice(b"ack");
                    Ok((3, unrelated_addr))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "synthetic timeout",
                    ))
                }
            },
        )
        .expect_err("unrelated relay response source must not satisfy establishment");

        assert!(matches!(err, RelayClientError::Timeout));
        assert_eq!(calls, 2);
    }

    #[test]
    fn relay_client_rejects_ack_allocating_control_port() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[10u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let session_id = [0x66; 16];

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                None,
                |_target, _payload, _timeout| {
                    let mut ack = vec![RELAY_HELLO_ACK_MSG_TYPE];
                    ack.extend_from_slice(&session_id);
                    ack.extend_from_slice(&relay_addr.port().to_be_bytes());
                    Ok((ack, relay_addr))
                },
            )
            .expect_err("control-port allocation must fail closed");

        assert!(matches!(err, RelayClientError::InvalidResponse(_)));
        assert!(!client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_send_keepalive_with_sender_uses_allocated_port() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[11u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        client.script_establish_session_result(Ok(5008));
        client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                None,
                |_target, _payload, _timeout| Err(RelayClientError::Timeout),
            )
            .expect("scripted establish should succeed");

        let mut observed = None;
        client
            .send_keepalive_with_sender(&peer_id, |target, payload| {
                observed = Some((target, payload.to_vec()));
                Ok(())
            })
            .expect("keepalive send should succeed");

        let (target, payload) = observed.expect("keepalive should be observed");
        assert_eq!(target, "192.168.1.1:5008".parse().unwrap());
        assert_eq!(payload.len(), 5);
        assert_eq!(payload[0], RELAY_KEEPALIVE_MSG_TYPE);
    }

    #[test]
    fn relay_client_local_port_config_returns_configured_value() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[12u8; 32]));
        let client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig {
                local_port: Some(51820),
                ..Default::default()
            },
        );

        assert_eq!(client.local_port(), Some(51820));
    }

    #[test]
    fn relay_client_local_port_hint_does_not_imply_authoritative_binding() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[13u8; 32]));
        let client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig {
                local_port: Some(51820),
                ..Default::default()
            },
        );

        assert_eq!(client.local_port(), Some(51820));
        assert!(
            !client.is_bound(),
            "configured local port must not be treated as an authoritative transport socket"
        );
    }

    #[test]
    fn relay_client_attach_authoritative_transport_marks_bound() {
        // D3 pin: the relay client is bound when (and only when) the
        // daemon explicitly attaches it to the WireGuard backend's
        // authoritative transport socket. No separate ephemeral
        // socket is involved.
        let signing_key = Arc::new(SigningKey::from_bytes(&[123u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        assert!(
            !client.is_bound(),
            "fresh client must not be bound until authoritative transport is attached"
        );
        client
            .attach_authoritative_transport(51820)
            .expect("attach succeeds when no port mismatch");
        assert!(
            client.is_bound(),
            "after attach_authoritative_transport, is_bound() must return true"
        );
    }

    #[test]
    fn relay_client_attach_authoritative_transport_rejects_port_mismatch() {
        // D3 pin: if the relay client config carries a `local_port`,
        // attach must verify it matches the WG transport port the
        // daemon supplies. A mismatch indicates a misconfiguration
        // (the relay client was wired to a different socket than the
        // direct path) — fail closed.
        let signing_key = Arc::new(SigningKey::from_bytes(&[124u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig {
                local_port: Some(51820),
                ..Default::default()
            },
        );
        let err = client
            .attach_authoritative_transport(40000)
            .expect_err("port mismatch must be rejected");
        match err {
            RelayClientError::AuthoritativeTransport(msg) => {
                assert!(
                    msg.contains("51820") && msg.contains("40000"),
                    "error must surface both ports for diagnostics, got: {msg}"
                );
            }
            other => panic!("expected AuthoritativeTransport, got {other:?}"),
        }
        assert!(
            !client.is_bound(),
            "after a rejected attach, the client must remain unbound"
        );
    }

    #[test]
    fn relay_client_establish_session_without_authoritative_transport_fails_closed() {
        // D3 pin: production callers must use
        // `establish_session_with_round_trip`. The convenience
        // `establish_session` method MUST refuse to fall back to a
        // private socket — it returns AuthoritativeTransport instead.
        let signing_key = Arc::new(SigningKey::from_bytes(&[125u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let err = client
            .establish_session(&peer_id, relay_addr, [0xAA; 16], 60)
            .expect_err("must refuse without authoritative transport");
        assert!(
            matches!(err, RelayClientError::AuthoritativeTransport(_)),
            "expected AuthoritativeTransport, got: {err:?}"
        );
    }

    #[test]
    fn relay_client_send_keepalive_without_authoritative_transport_fails_closed() {
        // D3 pin counterpart for the keepalive path.
        let signing_key = Arc::new(SigningKey::from_bytes(&[126u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let err = client
            .send_keepalive(&peer_id)
            .expect_err("must refuse without authoritative transport");
        assert!(
            matches!(err, RelayClientError::AuthoritativeTransport(_)),
            "expected AuthoritativeTransport, got: {err:?}"
        );
    }

    #[test]
    fn relay_client_local_port_default_is_none() {
        let signing_key = Arc::new(SigningKey::from_bytes(&[14u8; 32]));
        let client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        assert_eq!(client.local_port(), None);
    }

    /// Verifies that session cleanup preserves live sessions while removing only
    /// expired/idle ones. This ensures fail-closed behavior during transitions.
    #[test]
    fn relay_client_cleanup_preserves_live_sessions_removes_inactive() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signing_key = Arc::new(SigningKey::from_bytes(&[12u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        // Insert a live session (active recently)
        let live_peer = test_node_id("live-peer");
        client.sessions.insert(
            live_peer.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x11; 16]),
                relay_addr: "192.168.1.1:4500".parse().unwrap(),
                allocated_port: 5000,
                peer_node_id: live_peer.clone(),
                established_at: Instant::now() - Duration::from_secs(10),
                last_activity: Instant::now() - Duration::from_secs(5), // Recent activity
                relay_id: [0xAA; 16],
                token_expires_at_unix: now_unix + 300,
            },
        );

        // Insert an idle session (inactive for too long)
        let idle_peer = test_node_id("idle-peer");
        client.sessions.insert(
            idle_peer.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x22; 16]),
                relay_addr: "192.168.1.1:4500".parse().unwrap(),
                allocated_port: 5001,
                peer_node_id: idle_peer.clone(),
                established_at: Instant::now() - Duration::from_secs(120),
                last_activity: Instant::now() - Duration::from_secs(120), // Idle
                relay_id: [0xBB; 16],
                token_expires_at_unix: now_unix + 300,
            },
        );

        let expired_peer = test_node_id("expired-peer");
        client.sessions.insert(
            expired_peer.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x33; 16]),
                relay_addr: "192.168.1.1:4500".parse().unwrap(),
                allocated_port: 5002,
                peer_node_id: expired_peer.clone(),
                established_at: Instant::now() - Duration::from_secs(10),
                last_activity: Instant::now() - Duration::from_secs(5),
                relay_id: [0xCC; 16],
                token_expires_at_unix: now_unix,
            },
        );

        assert_eq!(client.active_session_count(), 3);

        // Cleanup with 60-second idle threshold
        client.cleanup_inactive_sessions(Duration::from_secs(60), now_unix);

        // Live session should remain, idle and expired sessions should be removed
        assert_eq!(client.active_session_count(), 1);
        assert!(client.has_session(&live_peer));
        assert!(!client.has_session(&idle_peer));
        assert!(!client.has_session(&expired_peer));
    }

    /// Verifies that expired tokens are correctly identified for refresh,
    /// supporting Phase D token refresh across long uptime.
    #[test]
    fn relay_client_token_refresh_identifies_multiple_expiring_sessions() {
        let now_unix = 1000u64;
        let signing_key = Arc::new(SigningKey::from_bytes(&[13u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        // Session expiring soon (within margin)
        let expiring_peer_1 = test_node_id("expiring-1");
        client.sessions.insert(
            expiring_peer_1.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x01; 16]),
                relay_addr: "10.0.0.1:4500".parse().unwrap(),
                allocated_port: 6000,
                peer_node_id: expiring_peer_1.clone(),
                established_at: Instant::now() - Duration::from_secs(100),
                last_activity: Instant::now() - Duration::from_secs(5),
                relay_id: [0x11; 16],
                token_expires_at_unix: now_unix + 30, // Expires in 30s, within 60s margin
            },
        );

        // Another session expiring soon
        let expiring_peer_2 = test_node_id("expiring-2");
        client.sessions.insert(
            expiring_peer_2.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x02; 16]),
                relay_addr: "10.0.0.2:4500".parse().unwrap(),
                allocated_port: 6001,
                peer_node_id: expiring_peer_2.clone(),
                established_at: Instant::now() - Duration::from_secs(200),
                last_activity: Instant::now() - Duration::from_secs(10),
                relay_id: [0x22; 16],
                token_expires_at_unix: now_unix + 45, // Expires in 45s, within 60s margin
            },
        );

        // Session not expiring soon
        let healthy_peer = test_node_id("healthy-peer");
        client.sessions.insert(
            healthy_peer.clone(),
            RelayClientSession {
                session_id: SessionId::from([0x03; 16]),
                relay_addr: "10.0.0.3:4500".parse().unwrap(),
                allocated_port: 6002,
                peer_node_id: healthy_peer.clone(),
                established_at: Instant::now() - Duration::from_secs(50),
                last_activity: Instant::now() - Duration::from_secs(2),
                relay_id: [0x33; 16],
                token_expires_at_unix: now_unix + 3600, // Expires in 1 hour
            },
        );

        let needs_refresh = client.sessions_needing_token_refresh(now_unix);

        // Should find exactly 2 sessions needing refresh
        assert_eq!(needs_refresh.len(), 2);
        let refresh_peers: Vec<_> = needs_refresh.iter().map(|(n, _)| n.clone()).collect();
        assert!(refresh_peers.contains(&expiring_peer_1));
        assert!(refresh_peers.contains(&expiring_peer_2));
        assert!(!refresh_peers.contains(&healthy_peer));
    }

    /// Verifies that `remove_session` correctly removes a specific session,
    /// supporting clean failover transitions.
    #[test]
    fn relay_client_remove_session_supports_clean_failover() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signing_key = Arc::new(SigningKey::from_bytes(&[14u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );

        // Create two sessions
        let peer_1 = test_node_id("peer-1");
        let peer_2 = test_node_id("peer-2");

        client.sessions.insert(
            peer_1.clone(),
            RelayClientSession {
                session_id: SessionId::from([0xAA; 16]),
                relay_addr: "10.0.0.1:4500".parse().unwrap(),
                allocated_port: 7000,
                peer_node_id: peer_1.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now(),
                relay_id: [0x11; 16],
                token_expires_at_unix: now_unix + 300,
            },
        );

        client.sessions.insert(
            peer_2.clone(),
            RelayClientSession {
                session_id: SessionId::from([0xBB; 16]),
                relay_addr: "10.0.0.2:4500".parse().unwrap(),
                allocated_port: 7001,
                peer_node_id: peer_2.clone(),
                established_at: Instant::now(),
                last_activity: Instant::now(),
                relay_id: [0x22; 16],
                token_expires_at_unix: now_unix + 300,
            },
        );

        assert_eq!(client.active_session_count(), 2);

        // Remove one session (simulating failover cleanup)
        client.remove_session(&peer_1);

        // Only peer_2 should remain
        assert_eq!(client.active_session_count(), 1);
        assert!(!client.has_session(&peer_1));
        assert!(client.has_session(&peer_2));
    }
    // ── OI-10: challenge-retry + artifact wire framing ──────────────────────

    #[test]
    fn relay_client_hello_serialization_carries_artifact_field_that_parses() {
        use rustynet_relay::AddressValidationArtifact;
        use rustynet_relay::transport::parse_relay_hello;

        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let token = RelaySessionToken::sign(&signing_key, "node-a", "node-b", [0xAA; 16], 60);
        let hello = RelayHello {
            node_id: "node-a".to_owned(),
            peer_node_id: "node-b".to_owned(),
            session_token: token,
            addr_validation_artifact: Some(AddressValidationArtifact::from_bytes([0xA1u8; 32])),
        };

        let bytes = serialize_relay_hello(&hello);
        let parsed = parse_relay_hello(&bytes).expect("artifact-carrying hello must round-trip");
        assert_eq!(
            parsed.addr_validation_artifact.map(|a| *a.as_bytes()),
            Some([0xA1u8; 32]),
            "the artifact must survive client serialization + relay parse byte-exact"
        );
    }

    #[test]
    fn relay_client_retries_once_with_artifact_after_challenge() {
        use rustynet_relay::RELAY_HELLO_CHALLENGE_MSG_TYPE;

        let signing_key = Arc::new(SigningKey::from_bytes(&[12u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let allocated_port: u16 = 5020;
        let session_id = [0x77; 16];

        let mut calls = 0usize;
        let mut second_payload_had_artifact = false;
        let endpoint = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                None,
                |_target, payload, _timeout| {
                    calls += 1;
                    if calls == 1 {
                        assert!(
                            payload.len() > 3,
                            "first hello must be a well-formed artifact-less hello"
                        );
                        let mut challenge = vec![RELAY_HELLO_CHALLENGE_MSG_TYPE];
                        challenge.extend_from_slice(&[0x5Au8; 32]);
                        return Ok((challenge, relay_addr));
                    }
                    // Retry: last 33 bytes must be the artifact field
                    // `[0x07] ++ artifact[32]`.
                    second_payload_had_artifact = payload.len() > 33
                        && payload[payload.len() - 33]
                            == rustynet_relay::RELAY_HELLO_ARTIFACT_FIELD_TYPE;
                    let mut ack = vec![RELAY_HELLO_ACK_MSG_TYPE];
                    ack.extend_from_slice(&session_id);
                    ack.extend_from_slice(&allocated_port.to_be_bytes());
                    Ok((ack, relay_addr))
                },
            )
            .expect("challenge-retry establish should succeed");

        assert_eq!(calls, 2, "exactly one challenge + one retry");
        assert!(
            second_payload_had_artifact,
            "retry must append the artifact field"
        );
        assert_eq!(endpoint.port, allocated_port);
        assert!(client.has_session(&peer_id));
    }

    #[test]
    fn relay_client_rejects_challenge_from_wrong_source() {
        use rustynet_relay::RELAY_HELLO_CHALLENGE_MSG_TYPE;

        let signing_key = Arc::new(SigningKey::from_bytes(&[13u8; 32]));
        let mut client = RelayClient::new(
            test_node_id("node-a"),
            signing_key,
            RelayClientConfig::default(),
        );
        let peer_id = test_node_id("peer-b");
        let relay_addr: SocketAddr = "192.168.1.1:4500".parse().unwrap();
        let impostor: SocketAddr = "192.168.1.1:9999".parse().unwrap();

        let err = client
            .establish_session_with_round_trip(
                &peer_id,
                relay_addr,
                [0xAA; 16],
                60,
                None,
                |_target, _payload, _timeout| {
                    let mut challenge = vec![RELAY_HELLO_CHALLENGE_MSG_TYPE];
                    challenge.extend_from_slice(&[0x5Au8; 32]);
                    Ok((challenge, impostor))
                },
            )
            .expect_err("a challenge from a non-relay source must fail closed");
        assert!(
            matches!(err, RelayClientError::InvalidResponse(_)),
            "wrong-source challenge must be InvalidResponse: {err:?}"
        );
    }
}
