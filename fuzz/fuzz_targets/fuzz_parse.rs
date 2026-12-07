#![no_main]

use libfuzzer_sys::fuzz_target;

// The JSON-RPC frame parser is the proxy's primary attack surface. It must
// never panic on arbitrary bytes — only return Ok or Err.
fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = blivast_core::Message::parse(s);
    }
});
