#![no_main]

use libfuzzer_sys::fuzz_target;
use rustynet_llm_gateway::protocol::{decode_event, decode_request};

// ATTACKER: an authenticated-but-untrusted gateway client, or anyone who
// can inject frames into the tunnel. Request bodies reach
// `decode_request`; event bodies reach `decode_event`. Both codecs are
// bounded (Reader with length caps + a trailing `finish()` check) and
// total (Result, no panics), and this target proves the bound/total
// contract under coverage-guided mutation on top of the unit-level
// `decoders_never_panic_on_random_input` test.
fuzz_target!(|data: &[u8]| {
    let _ = decode_request(data);
    let _ = decode_event(data);
});