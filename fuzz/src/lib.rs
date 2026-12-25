//! Shared pieces of the fuzz targets and of the seed generator (`examples/gen_seeds.rs`).
//!
//! Everything here is synthetic. Keys come from a fixed seed so that a signature in a corpus file
//! stays valid in every run, and addresses are generated v3 hosts with valid checksums. Nothing
//! here is a real key, address or page.

#![forbid(unsafe_code)]

pub mod canned;
pub mod cursor;
pub mod fixtures;
pub mod oracle;
