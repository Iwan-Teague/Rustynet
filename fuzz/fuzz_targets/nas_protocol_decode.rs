#![no_main]

use libfuzzer_sys::fuzz_target;
use rustynet_nas::protocol::{decode_request, decode_response};

// ATTACKER: an authenticated-but-untrusted NAS peer, or anyone who can
// inject frames into the tunnel. Frame bodies reach `decode_request` /
// `decode_response` before any state check; both codecs are bounded
// (Reader with length caps + a trailing `finish()` check) and total
// (Result, no panics), and this target proves the bound/total contract
// under coverage-guided mutation on top of the unit-level
// `decode_never_panics_on_arbitrary_bytes` test.
fuzz_target!(|data: &[u8]| {
    let _ = decode_request(data);
    let _ = decode_response(data);
});