//! Network layer for `onion-researcher-mcp`.
//!
//! Rules for this crate:
//!
//! - The only outbound connection it may open is a TCP connection to the Arti
//!   SOCKS5 address, given as a literal IP and port, and only the `net` service does that
//!   (`service`). `mcp` and `watch` have no network: their one connection is to the Unix socket of
//!   the `net` service (`remote`). It contains no DNS resolver.
//! - Hostnames are sent to the proxy as SOCKS5 domain names, never resolved here.
//! - It never reads proxy settings from the environment.
//! - It decides nothing about policy. `onion-researcher-core` decides, this crate dials.
//!
//! Planned modules, in build order (see `plans/IMPLEMENTATION.md`):
//!
//! | Module | Purpose | Plan section |
//! |---|---|---|
//! | `socks` | hand-written SOCKS5 CONNECT with username/password isolation | 7.1, 7.3 |
//! | `client` | HTTP/1.1 GET and HEAD over a SOCKS stream (hyper), with all caps and deadlines | 7.2 |
//! | `wire`, `remote`, `service` | the typed messages, the client and the server of the `net` service | 18 |
//! | `engines` | one adapter per search engine | 10.1 |

pub mod client;
pub mod isolation;
pub mod limiter;
pub mod remote;
pub mod service;
pub mod session;
pub mod socks;
pub mod tls;
pub mod wire;
