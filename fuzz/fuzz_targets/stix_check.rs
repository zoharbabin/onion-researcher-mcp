//! The STIX 2.1 bundle checker and the JSON reader under it (`core::report::stix::check`).
//! The server runs the checker on every bundle it builds, and a bundle may carry network text.
//! Promise: any text gives an answer and not a panic or a stack overflow, and a bundle that
//! passes is still valid JSON for `serde_json`, which was not used to read it.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::report::check_bundle;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if check_bundle(text).is_ok() {
        // The checker has its own JSON reader. An accepted bundle must also be JSON for a
        // second, independent reader.
        serde_json::from_str::<serde_json::Value>(text)
            .expect("the checker accepted text that is not JSON");
    }
});
