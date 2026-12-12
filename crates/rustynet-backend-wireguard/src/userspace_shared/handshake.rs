use std::collections::BTreeMap;

use rustynet_backend_api::NodeId;

#[derive(Debug, Default)]
pub(crate) struct HandshakeTelemetry {
    latest_handshakes_by_node: BTreeMap<NodeId, u64>,
}

impl HandshakeTelemetry {
    pub(crate) fn latest_handshake(&self, node_id: &NodeId) -> Option<u64> {
        self.latest_handshakes_by_node.get(node_id).copied()
    }

    /// Record an authenticated handshake time for `node_id`, keeping the
    /// latest value seen (the stored time never moves backwards).
    ///
    /// Called once per data packet in each direction, so the common case (the
    /// peer already has an entry) must not allocate. Two-phase borrowed-key
    /// lookup, deliberately NOT the `entry()` idiom: `BTreeMap::entry` takes
    /// the key by value, so `entry(node_id.clone())` paid a `String` clone on
    /// every packet only to drop it again. `get_mut` looks the entry up through
    /// `Borrow` with no allocation; only the first handshake of a peer builds
    /// the owned key. Same stored value as before for every input sequence:
    /// absent -> `unix_secs`; present -> `max(stored, unix_secs)`. (Same
    /// pattern and rationale as `rustynet-relay`'s `RateLimiter::check_packet`.)
    pub(crate) fn record_authenticated_handshake(&mut self, node_id: &NodeId, unix_secs: u64) {
        if let Some(stored) = self.latest_handshakes_by_node.get_mut(node_id) {
            if unix_secs > *stored {
                *stored = unix_secs;
            }
            return;
        }
        self.latest_handshakes_by_node
            .insert(node_id.clone(), unix_secs);
    }

    pub(crate) fn clear_peer(&mut self, node_id: &NodeId) {
        self.latest_handshakes_by_node.remove(node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str) -> NodeId {
        NodeId::new(id).expect("valid test node id")
    }

    #[test]
    fn handshake_telemetry_keeps_the_latest_time_per_peer() {
        let mut telemetry = HandshakeTelemetry::default();
        let a = node("node-a");
        let b = node("node-b");

        assert_eq!(telemetry.latest_handshake(&a), None);

        // First handshake of a peer is stored as-is, even when it is small.
        telemetry.record_authenticated_handshake(&a, 100);
        assert_eq!(telemetry.latest_handshake(&a), Some(100));

        // An older observation never moves the stored time backwards.
        telemetry.record_authenticated_handshake(&a, 99);
        assert_eq!(telemetry.latest_handshake(&a), Some(100));

        // An equal observation leaves it unchanged; a newer one advances it.
        telemetry.record_authenticated_handshake(&a, 100);
        assert_eq!(telemetry.latest_handshake(&a), Some(100));
        telemetry.record_authenticated_handshake(&a, 250);
        assert_eq!(telemetry.latest_handshake(&a), Some(250));

        // Peers are independent: recording b does not touch a.
        telemetry.record_authenticated_handshake(&b, 7);
        assert_eq!(telemetry.latest_handshake(&b), Some(7));
        assert_eq!(telemetry.latest_handshake(&a), Some(250));

        // Clearing a peer forgets it; the next handshake is a fresh first insert.
        telemetry.clear_peer(&a);
        assert_eq!(telemetry.latest_handshake(&a), None);
        telemetry.record_authenticated_handshake(&a, 5);
        assert_eq!(telemetry.latest_handshake(&a), Some(5));
        assert_eq!(telemetry.latest_handshake(&b), Some(7));
    }
}
