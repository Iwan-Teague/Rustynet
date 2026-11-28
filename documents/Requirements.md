# Rustynet Requirements (Brainstorm v0.3)

## 0) Document Map and Governance
- This file is the normative source of truth for product requirements across all phases.
- [Phase1.md](./Phase1.md) defines the first execution slice (architecture and security foundations).
- [Phase2.md](./Phase2.md) defines identity, enrollment, and control-plane core delivery.
- [Phase3.md](./archive/Phase3.md) defines Linux data-plane MVP and backend-conformance delivery.
- [Phase4.md](./archive/Phase4.md) defines exit-node, LAN toggle, and Magic DNS delivery.
- [Phase5.md](./archive/Phase5.md) defines observability, reliability hardening, tamper-evident auditability, and early release-integrity delivery.
- [Phase6.md](./archive/Phase6.md) defines admin UX, baseline RBAC/MFA controls, and cross-platform expansion delivery.
- [Phase7.md](./archive/Phase7.md) defines scale and commercial foundation delivery.
- [Phase8.md](./archive/Phase8.md) defines advanced security assurance and compliance delivery.
- [Phase9.md](./archive/Phase9.md) defines completion readiness, long-term operations, and protocol-agility validation.
- [phase10.md](./phase10.md) defines production dataplane enablement for real encrypted exit-node traffic and LAN-toggle enforcement.
- [SecurityMinimumBar.md](./SecurityMinimumBar.md) defines mandatory release-blocking security controls and evidence expectations.
- [MembershipConsensus.md](./MembershipConsensus.md) defines quorum-signed membership governance and tamper-evident membership state verification.
- [MembershipImplementationPlan.md](./archive/MembershipImplementationPlan.md) defines phased implementation work for quorum-signed membership governance.
- If a phase document conflicts with this file, this file takes precedence until requirements are explicitly updated.
- Any new phase capability that changes product behavior must be reflected back into this file.

## 1) Vision
Rustynet is a self-hostable, Rust-first mesh VPN for home servers and homelabs, inspired by Tailscale-style usability while remaining transparent and local-control friendly.

Primary goal:
- Securely connect personal devices and home servers into one private network, with optional exit-node routing, optional LAN access through exit nodes, and Magic DNS-like naming.

## 2) Core User Stories
- As a homelab owner, I can join all my devices to one private mesh network.
- As a user, I can select a specific node as an exit node for internet traffic.
- As a user, I can toggle whether I can access the exit node’s local LAN subnets.
- As a user, I can resolve devices by friendly names instead of IP addresses.
- As an admin, I can control who can join, what routes are allowed, and which nodes can be exit nodes.

## 3) Functional Requirements

### 3.1 Identity and Enrollment
- Each device (node) has a stable node identity (public/private keypair).
- Users authenticate to a control plane (self-hosted first; optional hosted later).
- Enrollment methods:
- CLI login flow (device code or auth URL).
- Optional pre-auth keys for headless servers.
- One-time throwaway account/credential generation for temporary access.
- Anchor-mediated bootstrap: new devices may obtain the current signed membership bundle from an anchor's LAN-loopback bundle-pull endpoint, gated by a single-use enrollment token. Anchor-mediated bootstrap does not bypass signature verification — it is a faster path to the same signed state new devices would otherwise obtain via gossip convergence. See [`operations/active/AnchorNodeRoleDesign_2026-05-21.md`](./operations/active/AnchorNodeRoleDesign_2026-05-21.md).
- Throwaway accounts must be single-use and become invalid immediately after first successful enrollment.
- Throwaway accounts should support short TTLs, strict scope, and manual revocation before use.
- Node metadata:
- Hostname, OS, tags, owner, last-seen timestamp, optional anchor capabilities.

### 3.1.1 Throwaway Account Lifecycle
- `created`: single-use credential is generated with creator identity, scope, TTL, and `max_uses = 1`.
- `used`: first successful enrollment consumes the credential and invalidates it immediately.
- `expired`: TTL reached before use; credential is permanently invalid.
- `revoked`: admin/operator revokes before use; credential is permanently invalid.
- Valid transitions: `created -> used`, `created -> expired`, `created -> revoked`.
- Invalid transitions: no transitions are allowed from `used`, `expired`, or `revoked`.
- Single-use credential consumption must be enforced with atomic write-time revalidation (race-safe, TOCTOU-resistant).
- Credential stores must enforce uniqueness constraints preventing double-consumption under concurrent requests.
- Audit events must be recorded for `created`, `used`, `expired`, and `revoked`.

### 3.2 Mesh Networking
- Node-to-node encrypted tunnels (WireGuard protocol model preferred).
- Automatic peer discovery through control plane.
- NAT traversal using UDP hole punching when possible. On Linux this is provided on the `linux-wireguard-userspace-shared` backend only (owner decision 2026-11-13, TODO L24): on the default `linux-wireguard` backend the tunnel's UDP socket belongs to the OS, the daemon cannot run STUN on it, and the node serves directly reachable peers only.
- Relay fallback when direct P2P cannot be established. On Linux: `linux-wireguard-userspace-shared` backend only, for the same reason; a `linux-wireguard` node opens no relay session.
- Keepalive and roaming support (IP changes, Wi-Fi to LTE transitions).
- Traversal coordination must use signed, short-lived endpoint hints with anti-replay checks (nonce + freshness bounds) before endpoint mutation.
- Direct and relay path selection must use one deterministic runtime controller (`direct`/`relay` states) with fail-closed outcomes; no parallel legacy/fallback path logic.
- Relay transport is a first-class production capability for hard NAT cases and must forward ciphertext only. A Linux node can use a relay as a client only on the `linux-wireguard-userspace-shared` backend (see the two Linux notes above).
- Runtime must continuously probe relay-backed sessions and automatically fail back to direct when trusted direct connectivity becomes healthy.

### 3.3 Exit Nodes
- Admin can enable/disable exit-node capability per node.
- Client can choose zero or one active exit node at a time.
- Split mode:
- `off`: no exit node (normal local internet).
- `full`: route all internet traffic via exit node.
- Exit node policy constraints:
- Which users/groups can use which exit nodes.
- Optional time-based or tag-based restrictions.

### 3.4 LAN Access Toggle (via Exit Node)
- Per-client toggle: allow/disallow access to exit node local subnets.
- If enabled:
- Client can reach configured RFC1918 subnets behind exit node.
- If disabled:
- Client only gets internet egress through exit node, no LAN reachability.
- Exit node must explicitly advertise allowed LAN routes.
- Route ACLs determine which users may access which LAN subnets.
- Tunnel fail-close behavior must prevent traffic leakage if VPN path drops unexpectedly.
- DNS fail-close behavior must prevent DNS leakage outside Rustynet policy when VPN mode requires protected DNS.

### 3.5 Magic DNS
- Internal DNS zone (example: `*.rustynet`).
- Automatic hostname records for enrolled nodes.
- Optional aliases (e.g., `nas.rustynet` -> specific node).
- Search domain support for clients.
- Conflict handling:
- deterministic naming if duplicate hostnames appear.
- Optional DNS over UDP first; add DoH/DoT later.

### 3.6 ACL and Policy Engine
- Central policy file/API:
- Who can connect to whom.
- Who can use exit nodes.
- Who can access advertised LAN routes.
- Tag-based policy (e.g., `tag:servers`, `tag:family`, `tag:iot`).
- Default deny with explicit allow rules.
- Protocol-specific ACL rules (for example ICMP/UDP/TCP-specific grants) must be preserved and enforced end-to-end, including shared subnet-router and shared-exit contexts.

### 3.7 Administration and UX
- First-class CLI (`rustynet`) for:
- login/logout
- status/peers
- exit-node select
- lan-access toggle
- dns inspect
- route advertise
- role set / status / list / transition-check (six user-selectable presets)
- capability add / remove / list (advanced; power users only)
- anchor advertise / list / pull-bundle / init / status
- Lightweight web admin UI (phase 6) for policy and node management.
- Six user-selectable node roles per device — `relay`, `anchor`, `exit`, `blind_exit`, `client`, `admin` — exposed through `start.sh`, `rustynet operator menu`, and `rustynet role set`. Each preset maps to a complete composition of local primary role + signed mesh capabilities. Canonical taxonomy + transition matrix: [`operations/active/NodeRoleTaxonomy_2026-05-21.md`](./operations/active/NodeRoleTaxonomy_2026-05-21.md).
- Anchor-aware setup wizard (`rustynet anchor init` and `start.sh` role choice) so operators can stand up an always-on home node with relay co-deployment in a single guided step. See [`operations/active/AnchorNodeRoleDesign_2026-05-21.md`](./operations/active/AnchorNodeRoleDesign_2026-05-21.md) §5.4 for the wizard contract.

### 3.8 Observability
- Node health status (online/offline, relay/direct, latency).
- Connection diagnostics (`rustynet netcheck` style command).
- Audit log for policy changes and auth events.

## 4) Non-Functional Requirements
- Security-first defaults.
- Rust implementation for control plane + client daemon + CLI (as much as possible).
- Minimal external runtime dependencies.
- The WireGuard implementation must be modular and replaceable through a stable backend interface.
- No WireGuard-specific types, config shapes, or assumptions may leak into control-plane APIs or policy schemas.
- A future non-WireGuard backend must be swappable with minimal changes outside backend adapter crates.
- Cross-platform clients:
- Linux (priority), macOS, Windows.
- ARM architecture support (finished-product requirement, not release-blocking for current mandate):
  - 64-bit ARM (aarch64-unknown-linux-gnu): expected to work given boringtun support. Status corrected 2026-07-27 — it IS built in CI, but only by the tag-triggered release pipeline (`.github/workflows/release.yml:52` and the `TARGETS` list at `:204`, which runs `cargo build --release --locked --target`), never by the per-change gate: `.github/workflows/cross-platform-ci.yml` has no ARM leg at all (its runners are `macos-14`, `ubuntu-latest` x2, `windows-2022`). So aarch64 is **build-only and release-tag-only — never `cargo test`ed, never clippy-gated, gating nothing on a PR** — and still not live-lab-evidenced. The previous wording, "not yet CI-gated", understated the build coverage while overstating nothing else.
  - 32-bit ARM (armv7-unknown-linux-gnueabihf): not supported. Primary use case: low-power relay and exit/blind_exit nodes (e.g., Raspberry Pi Zero 2 W class hardware running 32-bit OS). See `documents/operations/PlatformSupportMatrix.md`.
    - Blocker scope corrected 2026-07-27. The previous wording said the blockers were `AtomicU64` usage and `u128`/`i128` arithmetic "in daemon and CLI code". That undercounts. `AtomicU64` appears in **five** crates, not two — `rustynet-cli` (12 files), `rustynet-backend-wireguard` (3), `rustynet-mcp` (2), `rustynetd` (1, only `crates/rustynetd/src/key_rotation.rs:387`), and `rustynet-relay` (1) — and the two omitted sites are the ones that actually matter for this use case: the userspace dataplane (`crates/rustynet-backend-wireguard/src/userspace_shared/socket.rs:20`) and **the relay binary itself** (`crates/rustynet-relay/src/main.rs:285-286`), which is the very target this bullet names as the armv7 use case. `u128`/`i128` likewise spans five crates (`rustynet-cli` 29 hits, `rustynetd` 11, `rustynet-netns-probe` 2, `rustynet-lab-monitor` 2, `rustynet-backend-wireguard` 2), e.g. `crates/rustynetd/src/resilience.rs:91`.
    - The blocker itself is UNVERIFIED and should be re-derived before being restated as fact. No armv7 target appears anywhere in `.github/` or `scripts/` (grep for `armv7` returns nothing), so no failing build has ever been recorded in-tree. Note also — this part is reasoned from rustc target data, NOT build-verified, so confirm it rather than quoting it — that `armv7-unknown-linux-gnueabihf` is documented with `max_atomic_width = 64` (LDREXD/STREXD), and `u128`/`i128` compile on 32-bit targets (lowered to compiler-rt calls), so neither item is self-evidently a hard blocker; and 9 of the 12 `rustynet-cli` `AtomicU64` files are `#[cfg(test)]` blocks or `src/bin/` lab harnesses that never ship to a relay node. Action: attempt a real armv7 cross-build and record the actual errors, rather than carrying an inherited assumption.
  - CI coverage and live-lab evidence required before either ARM target can be called supported.
- Cross-platform role parity (completeness mandate, release-blocking):
- Every node role and capability (client, admin, anchor, exit, blind_exit, relay, and the service-hosting nas/llm roles) must be operable AND live-lab-proven on Linux, macOS, AND Windows. Linux is the reference and is complete, with one qualifier (owner decision 2026-11-13, TODO L24): NAT traversal and relay sessions are provided on the `linux-wireguard-userspace-shared` backend only, and the default `linux-wireguard` backend serves directly reachable peers only; macOS and Windows must graduate from compatibility-mode client to full per-role support — each role and its platform-native dataplane (kill-switch, NAT/egress, DNS fail-closed, route advertise, signed-state verify, anti-replay) proven live in the UTM lab. No OS may limit which role a node can take. Rustynet is not cross-platform complete until this holds for every role on macOS and Windows. Single source of truth + status matrix + acceptance criteria: `operations/active/CrossPlatformRoleParityPlan_2026-06-21.md`.
- Setup/runtime host profiling:
- The startup wizard and runtime bootstrap must detect host OS at launch and enforce a host profile (`linux`, `macos`, or unsupported).
- Linux profile may provision dataplane/runtime artifacts and privileged integration.
- Non-Linux profiles must block Linux-only dataplane/runtime operations by default and remain in compatibility mode unless explicitly supported by phase scope.
- Cross-OS runtime artifact segregation:
- Linux runtime roots (`/etc/rustynet`, `/var/lib/rustynet`, `/run/rustynet`, `/var/log/rustynet`) must only be used on Linux hosts.
- On macOS/Windows compatibility hosts, runtime/config artifacts must be stored in user-scoped platform directories and must not create Linux runtime roots.
- Performance budgets (to be benchmarked and enforced in CI):
- Idle daemon CPU target: <= 2% of one core on Raspberry Pi-class hardware.
- Idle daemon memory target: <= 120 MB RSS under normal operating profile.
- Reconnect target after transient network interruption: <= 5 seconds.
- Route/policy update apply target on active clients: <= 2 seconds p95.
- Throughput overhead target versus baseline WireGuard path: <= 15%.
- Profile scoping (D3 seams, `charter/principles/P-metadata-resistance-seams.md`):
  the budgets above apply to the **baseline (unhardened) profile**. A hardened profile
  that enables a WireGuard PSK, frame padding, or cover traffic is exempt from the
  idle-CPU and throughput-overhead ceilings; it MUST record its own overhead budget in
  the hardened profile definition before that feature is switched on. Enabling
  metadata resistance MUST NOT be blocked by a baseline performance target.
- Benchmarking must run against a documented environment matrix (hardware class, network profile, and OS profile).
- Soak tests for release candidates must run long enough to catch memory/session drift (minimum 24-hour continuous test run).
- Reliability:
- Survive control plane restarts without dropping existing sessions immediately.

## 5) Security Requirements
- Use proven protocols and libraries; no custom cryptographic protocol design.
- Encrypt all node-to-node and node-to-exit traffic with WireGuard-style authenticated encryption.
- Keep the control plane separate and protect it with authenticated,
  encrypted transport and signed peer maps. (**Corrected 2026-07-27:** this
  read "protect it with TLS 1.3". As the normative source of truth this line
  governs the phase plans, so leaving it uncorrected would have kept the TLS
  requirement live at the top of the hierarchy while the plans below were
  edited. There is no TLS stack; control traffic rides the WireGuard tunnel's
  authenticated encryption. Reinstating a TLS requirement is a deliberate
  product decision, not a documentation edit.)
- Use long-lived node identity keys with ephemeral session keys for forward secrecy.
- Support key rotation and rapid revocation/offboarding.
- Relay servers must only forward ciphertext and must not decrypt payload data.
- Store private keys in OS-secure key storage when available; if unavailable, require encrypted-at-rest fallback with strict file permissions, in-memory zeroization, and startup permission checks.
- Treat exit nodes as trusted egress points and rely on end-to-end application encryption (HTTPS/TLS) for internet destinations.
- Enforce authentication attack-surface controls: rate limiting, lockout/backoff controls, and abuse throttling for auth/enrollment endpoints.
- Enforce anti-replay protections for enrollment/auth flows with bounded token lifetime, nonce/state checks, and strict clock-skew policy.
- Enforce web/admin surface protections: CSRF protections, secure cookie/session policy, and clickjacking defenses.
- Enforce API abuse protections (per-identity and per-IP quotas, burst limits, and anomaly alerting).
- Audit logs must be tamper-evident and append-only, with retention rules and forensic integrity verification.
- VPN operating modes requiring protected routing must fail closed for traffic and DNS on tunnel failure.
- Enforce a cryptographic allowlist/denylist policy: reject weak legacy algorithms (for example SHA-1-only integrity, 3DES/BF-CBC-class ciphers, weak DH groups) except behind explicit time-bounded risk acceptance.
- Maintain an algorithm deprecation cadence to remove legacy compatibility debt over time.
- Insecure compatibility modes must be disabled by default; temporary enablement requires explicit, time-bounded risk acceptance and automatic expiry.
- Enrollment key hygiene: one-time credentials default; reusable credentials require strict scope, short expiry, and secret-vault storage policy.
- Require tested vulnerability response workflow with patch SLAs and emergency release capability.
- Require staged release tracks (for example unstable/canary before stable) for security-sensitive changes.
- Patch SLA minimums:
- Critical: mitigation or patched build available within 48 hours.
- High: patched build available within 7 calendar days.
- Medium: patched build available within 30 calendar days.
- Trusted-signing/authorization state must fail closed: when trust state cannot be loaded or persisted, trust-required connectivity must be denied with explicit operator-visible errors.
- Privileged helper and system-integration code must use argv-based exec with strict input validation and must not invoke shell command construction for untrusted values.
- Tunnel/data-path compression for sensitive traffic must be disabled by default to avoid compression side-channel classes.
- Redaction and secret handling requirements apply to all config ingestion paths (MDM, CLI flags, env vars, API payloads, UI forms, and logs).
- Time correctness controls must exist for monotonic-counter dependent handshake logic (clock skew/drift detection and fail-safe handling).
- Traversal endpoint/candidate updates must be authenticated, replay-protected, and freshness-bounded; unsigned or stale traversal hints are rejected fail-closed.
- Direct/relay path transitions must preserve ACL, trust-state, and leak-prevention invariants (no policy bypass during failover/failback).
- Threat considerations:
- Compromised node
- Stolen pre-auth key
- Replay and MITM attempts during bootstrap

## 6) Suggested Architecture (Rust-Centric)

### 6.1 Components
- `rustynet-control`:
- Auth, node registry, policy engine, peer map distribution, DNS records, and signed traversal endpoint-hint distribution.
- `rustynetd`:
- Client daemon handling tunnels, route programming, DNS config, exit-node logic, and deterministic direct/relay traversal path control.
- `rustynet`:
- CLI frontend to daemon + control API.
- `rustynet-relay`:
- Relay/DERP-like ciphertext-forwarding transport for hard NAT cases (deployment may be embedded with control in early environments, but behavior is mandatory).
- Anchor node (operational role, not a separate binary):
- A `rustynetd` instance whose signed membership state advertises one or more `anchor.*` capabilities (`gossip_seed`, `bundle_pull`, `enrollment_endpoint`, `relay_colocation`, `port_mapping_authoritative`).
- Orthogonal to `NodeRole` (local CLI permissions); anchor capabilities live in signed membership state, not in local config.
- Provides a stable bootstrap target for new devices, a LAN-loopback bundle-pull endpoint, and a deterministic relay co-deployment surface. No central trust authority — every peer still verifies signatures independently.
- Multiple anchors are supported; anchors are not a single point of failure.
- Canonical design: [`operations/active/AnchorNodeRoleDesign_2026-05-21.md`](./operations/active/AnchorNodeRoleDesign_2026-05-21.md).
- `rustynet-nas`:
- Sibling service for the `nas` service-hosting role: tunnel-only, default-deny content-addressed backup/restore endpoint with AEAD-encrypted-at-rest per-peer namespaces and quotas. Reachable only by signed-authorised mesh peers; no LAN/public listener exists. Node-side contract for the future RustyBackup client.
- Canonical design: [`operations/active/NasNodeRoleDesign_2026-06-11.md`](./operations/active/NasNodeRoleDesign_2026-06-11.md).
- `rustynet-llm-gateway`:
- Sibling service for the `llm` service-hosting role: tunnel-only, default-deny inference gateway in front of a loopback-only swappable inference engine. Identity derives from the authenticated tunnel (no API key); admin-signed policy scopes models/quotas/rates; revocation severs in-flight streams. Node-side contract for the future RustyAI client.
- Canonical design: [`operations/active/LlmNodeRoleDesign_2026-06-11.md`](./operations/active/LlmNodeRoleDesign_2026-06-11.md).

### 6.2 Data Plane
- WireGuard-compatible transport behavior.
- Prefer direct P2P UDP path.
- Perform authenticated traversal candidate checks for direct path establishment (hole punching).
- Relay path fallback with health probing and automatic failback to direct.
- Reject unsigned/stale traversal endpoint hints before any peer endpoint update.
- Fail closed in protected modes when neither trusted direct nor trusted relay path is available.

### 6.3 Transport Backend Abstraction (Hard Requirement)
- Define a transport backend interface in Rust (e.g., start tunnel, add/remove peer, apply routes, collect stats, shutdown).
- Implement WireGuard as one backend adapter crate, not as globally coupled core logic.
- Core components (`rustynet-control`, `rustynet-policy`, DNS, ACL, identity) must remain protocol-agnostic.
- Backend capability flags must be explicit so alternate backends can degrade gracefully.
- A backend conformance test suite must validate all supported backends against the same networking and policy behaviors.

### 6.4 Control Plane APIs
- gRPC or HTTPS+JSON API for:
- enrollment/auth
- node updates
- peer map fetch/stream
- policy fetch
- DNS record updates

## 7) Roadmap Distribution (10 Phases)
- `Phase 1`: Architecture, crate boundaries, backend abstraction boundary, and security baseline setup.
- `Phase 2`: Identity, enrollment, throwaway credentials, and control-plane core APIs.
- `Phase 3`: Linux data-plane MVP, WireGuard adapter, relay fallback basics, and backend conformance.
- `Phase 4`: Exit nodes, LAN access toggle enforcement, Magic DNS, and CLI feature completion.
- `Phase 5`: Observability, diagnostics, reliability hardening, tamper-evident auditing, and early release-integrity guardrails.
- `Phase 6`: Web admin UX, multi-user workflows, baseline RBAC+MFA controls, and macOS/Windows client expansion.
- `Phase 7`: High-availability scale-out, relay fleet maturity (including traversal coordination and authenticated ciphertext relay transport), commercial controls, and control-plane trust-hardening mode.
- `Phase 8`: Security assurance program, key custody hardening, compliance, and privacy maturity.
- `Phase 9`: Completion readiness, API compatibility guarantees, operational excellence, and long-term protocol agility validation.
- `Phase 10`: Real Linux dataplane enablement for encrypted exit-node traffic, signed traversal endpoint-hint enforcement, deterministic direct-hole-punch/relay fallback behavior, persistent daemon IPC control, NAT/forwarding enforcement, and fail-closed leak prevention validation.

## 8) Phase Planning Rules
- Earlier phases must land the abstractions required by later phases before feature expansion.
- No phase may weaken default-deny policy behavior, key-management controls, or protocol-agnostic backend boundaries.
- WireGuard remains the initial backend implementation, but architecture must remain backend-swappable across all phases.

## 9) Open Decisions to Resolve Early
- Auth model:
- local accounts only vs OIDC first.
- Persistence:
- SQLite for MVP vs Postgres from day one.
- Policy format:
- JSON, YAML, or HCL.
- DNS strategy:
- embedded DNS server only vs OS resolver integrations per platform.
- Relay deployment:
- bundled with control vs dedicated service.
- Licensing:
- permissive OSS vs source-available.

## 10) API / Config Sketch

### 10.1 Node Config Example
```toml
[node]
name = "mini-pc-1"
tags = ["servers", "exit-capable"]

[network]
advertise_routes = ["192.168.1.0/24"]
can_be_exit_node = true

[dns]
magic_dns = true
search_domain = "rustynet"
```

### 10.2 Client Preferences Example
```toml
[client]
exit_node = "mini-pc-1"
allow_exit_node_lan_access = true
```

### 10.3 Policy Sketch
```yaml
groups:
  family:
    - "alice@example.local"
    - "bob@example.local"

tags:
  servers:
    owners: ["group:family"]

rules:
  - action: allow
    src: ["group:family"]
    dst: ["tag:servers:*"]

exit_node_use:
  - users: ["group:family"]
    nodes: ["tag:servers"]

lan_route_access:
  - users: ["group:family"]
    routes: ["192.168.1.0/24"]
```

## 11) Rust Implementation Notes

This section was a v0.3 brainstorm list. Reconciled against the built system
2026-07-27 — five of its six lines did not describe what was actually adopted,
which was misleading readers into assuming an HTTP control API and an async SQL
layer exist. Actual stack, with the original candidates kept for provenance:

- Adopted:
- `tokio` (async runtime) — in use, e.g. `crates/rustynet-relay/Cargo.toml:13`, feature-gated behind `daemon`.
- `serde` + `toml` (config/policy parsing) — in use.
- `rusqlite` 0.32, `features = ["bundled"]` (DB) — `crates/rustynet-control/Cargo.toml:15`, used at `crates/rustynet-control/src/persistence.rs`. This **replaced the `sqlx` candidate**; `sqlx` is not a dependency anywhere. Note the architectural consequence: persistence is synchronous/embedded, not async-pooled.
- Considered and NOT adopted (absent from `Cargo.toml` and `Cargo.lock` repo-wide):
- `axum` / `actix-web` (control APIs) — absent. There is no HTTP or gRPC server framework in the workspace at all; the only HTTP listener is the relay's hand-rolled health/metrics endpoint (`crates/rustynet-relay/src/main.rs:1367`).
- `tonic` (gRPC) — absent; gRPC was not chosen.
- `sqlx` — absent, see `rusqlite` above.
- `rustls` (TLS) — never adopted as a direct dependency, but present transitively: `rustls` 0.23.41 (`Cargo.lock:1278`) arrives via `ureq` in `crates/rustynet-mcp/Cargo.toml:29`. It is used for outbound HTTPS in operator tooling, not for any Rustynet transport. Note this is NOT a partial satisfaction of anything in §5: that section's control-plane requirement was amended on 2026-07-27 (see the note at `Requirements.md:168`) and no longer mandates TLS 1.3. `rustls` is nonetheless inside this project's supply-chain, SBOM and CVE-triage scope — see `SecurityMinimumBar.md` §3 control 2.
- Keep unsafe code minimized and isolated.
- Prefer integration tests around networking behaviors and ACL decisions.

## 12) Testing and Validation Requirements
- Unit tests:
- policy evaluation
- DNS naming collision handling
- route/exit-node toggling logic
- Integration tests:
- 2-node and 3-node mesh connection scenarios
- exit node internet routing
- LAN access on/off behavior validation
- relay fallback behavior under blocked UDP
- tunnel fail-close behavior on drop events
- DNS leak prevention behavior under protected-routing modes
- authentication endpoint abuse/rate-limit behavior
- one-time key race/concurrency (TOCTOU) resistance
- protocol-filter enforcement correctness for shared subnet-router and shared-exit contexts
- trusted-state unavailable behavior (must fail closed where trust is required)
- privileged-helper command-input safety tests
- Security tests:
- invalid token rejection
- key revocation propagation
- unauthorized route access attempts
- replay-attempt rejection and CSRF defense validation
- tamper-evident audit log integrity verification
- secret-redaction coverage across all ingestion paths (MDM/env/CLI/API/UI)
- Performance tests:
- daemon idle CPU and memory budget checks
- reconnect latency benchmarks
- policy/route apply latency benchmarks
- throughput overhead benchmarks against baseline
- benchmark matrix coverage checks and 24-hour soak stability checks

## 13) Operational Requirements
- Single binary per component where practical.
- Systemd service files for Linux deployment.
- Startup wizard must enforce OS-aware provisioning:
- Linux hosts: allow full service/dataplane provisioning.
- Non-Linux hosts: block Linux service/dataplane provisioning and emit explicit operator guidance.
- Startup config ingestion must enforce host-storage policy:
- Linux-runtime-root paths found on non-Linux hosts must be rejected or normalized to platform-safe user-scoped paths with explicit warning/audit visibility.
- Structured logging (JSON option).
- Metrics endpoint (Prometheus format preferred).
- Backup/restore strategy for control-plane state.

## 14) Suggested Next Steps
1. The phase split is the 10 phases of section 7 (corrected 2026-11-02: this step said "9-phase", predating Phase 10). Phase boundaries change only by amending section 7 and the phase documents together (section 15).
2. Keep the execution backlog current: the live repository-wide backlog is [TODO.md](../TODO.md) and the roll-up inventory is [FullTodoInventory_2026-07-28.md](./operations/active/FullTodoInventory_2026-07-28.md). (This step used to say "build the backlog for Phases 1-3"; those phases are long landed.)
3. Define milestone acceptance tests per phase before coding each phase.
4. Track phase handoff risks explicitly (security, modularity, API coupling).
5. Run recurring roadmap reviews to keep `Requirements.md` and phase docs synchronized.

## 15) Cross-Document Consistency Rules
- Requirement changes here must trigger updates in [Phase1.md](./Phase1.md), [Phase2.md](./Phase2.md), [Phase3.md](./archive/Phase3.md), [Phase4.md](./archive/Phase4.md), [Phase5.md](./archive/Phase5.md), [Phase6.md](./archive/Phase6.md), [Phase7.md](./archive/Phase7.md), [Phase8.md](./archive/Phase8.md), [Phase9.md](./archive/Phase9.md), or [phase10.md](./phase10.md) where applicable.
- Phase documents may add implementation detail, but may not relax security, ACL, or modular-backend requirements defined here.
- Transport backend abstraction and protocol-agnostic control-plane design are mandatory across all phases.

## 16) Battle-Tested Lessons Applied
- Keep the cryptographic core small, auditable, and protocol-conservative (WireGuard principle).
- Protect handshake/control paths against unauthenticated flood and state-exhaustion attacks with cheap early-drop controls (WireGuard/OpenVPN lesson).
- Treat relays and coordination as untrusted for traffic confidentiality, and preserve end-to-end encryption guarantees (WireGuard/Tailscale principle).
- Enforce strict key lifecycle hygiene (short-lived credentials, revocation, and rotation), especially for automation credentials (Tailscale lesson).
- Enforce explicit policy behavior and test policy changes continuously before release (Tailscale lesson).
- Detect and mitigate routing/DNS leak classes across operating systems (OpenVPN TunnelCrack-era lesson).
- Maintain aggressive patching, security advisories, and staged rollout practices to handle real-world vulnerabilities quickly (OpenVPN operational lesson).
- Keep algorithm policy modern and remove weak/legacy options over time (strongSwan/OpenVPN lesson).
