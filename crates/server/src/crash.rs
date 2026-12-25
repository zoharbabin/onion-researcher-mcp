//! The stderr line of a crash: the source location and nothing else.

use std::io::Write;

/// Replaces the default panic hook, which prints the panic message. A message can quote the
/// value that caused it. Call it first in `main` of every binary.
pub fn install() {
    std::panic::set_hook(Box::new(|info| {
        let at = info.location().map_or_else(
            || "an unknown location".to_owned(),
            |l| format!("{}:{}:{}", l.file(), l.line(), l.column()),
        );
        // Not `eprintln!`: it panics when the write fails.
        let _ = writeln!(
            std::io::stderr(),
            "{}: crashed at {at}",
            env!("CARGO_PKG_NAME")
        );
    }));
}
