//! `net-serve`: the `net` service (plan 18, "split fetcher", task P7-1).
//!
//! The one container that has a route to Arti. It listens on a Unix socket in a volume that
//! `mcp` and `watch` mount read-only, dials Arti for them, and gives back typed replies. The
//! floor it enforces is in `onion_researcher_net::service`. It reads no config file and no key,
//! writes only its own socket, and prints no host, path or term.
//!
//! Environment:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `ONION_SOCKS_ADDR` | The Arti SOCKS address. A literal IPv4 address and port. Required. |
//! | `ONION_NET_SOCKET` | Where to listen. An absolute path. Default `/run/net/fetch.sock`. |
//!
//! Exit codes: 0 stopped by a signal, 1 the socket failed, 77 the start-up self-check failed,
//! 78 bad configuration.
//!
//! `net-check` is the container health check. It connects to the socket, asks `net` to greet Arti
//! and exits 0 when Arti answered, 1 when not. It prints nothing. The image has no shell, so the
//! check is a subcommand of the one binary.

use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use onion_researcher_core::proxy_addr;
use onion_researcher_net::remote::Upstream;
use onion_researcher_net::service::Service;
use tokio::net::UnixListener;

use crate::config::{DEFAULT_NET_SOCKET, NET_SOCKET_ENV, SOCKS_ADDR_ENV};
use crate::selfcheck::{self, Platform, Real};

const NAME: &str = "net-serve";
const EXIT_FAILED: u8 = 1;
const EXIT_SELF_CHECK: u8 = 77;
const EXIT_CONFIG: u8 = 78;

pub fn run() -> ExitCode {
    run_with(Real)
}

/// How long the health check waits for the greeting. Compose gives the check a longer timeout.
const CHECK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// The health check of the `net` container: 0 when `net` answers and Arti answers its greeting.
pub fn check() -> ExitCode {
    let socket = match std::env::var_os(NET_SOCKET_ENV) {
        Some(raw) => match raw.to_str().map(Path::new) {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            _ => return ExitCode::from(EXIT_CONFIG),
        },
        None => Path::new(DEFAULT_NET_SOCKET).to_path_buf(),
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::from(EXIT_FAILED);
    };
    if rt.block_on(onion_researcher_net::remote::greet(&socket, CHECK_DEADLINE)) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILED)
    }
}

/// Starts the service with `platform` as the source of the self-check facts. Tests pass their
/// own through `mcp-harness`.
pub fn run_with<P: Platform>(platform: P) -> ExitCode {
    ExitCode::from(serve(platform))
}

fn config_error(code: &str) -> u8 {
    eprintln!("{NAME}: refusing to start: {code}");
    EXIT_CONFIG
}

fn serve<P: Platform>(platform: P) -> u8 {
    let proxy = match std::env::var_os(SOCKS_ADDR_ENV) {
        Some(raw) => match raw
            .to_str()
            .and_then(|t| proxy_addr::parse_socks_addr(t).ok())
        {
            Some(a) => std::net::SocketAddr::V4(a),
            None => return config_error("socks_addr_invalid"),
        },
        None => return config_error("socks_addr_unset"),
    };
    let socket = match std::env::var_os(NET_SOCKET_ENV) {
        Some(raw) => match raw.to_str().map(Path::new) {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            _ => return config_error("socket_path_invalid"),
        },
        None => Path::new(DEFAULT_NET_SOCKET).to_path_buf(),
    };
    let service = match Service::new(proxy) {
        Ok(s) => Arc::new(s),
        Err(_) => return config_error("tls_setup_failed"),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{NAME}: runtime: {}", e.kind());
            return EXIT_FAILED;
        }
    };
    rt.block_on(async move {
        // Items 1 to 4: process hardening, read-only root, no default route, and Arti answers a
        // greeting. The service has a route to the proxy network only, never to the world.
        let startup = selfcheck::run_startup(&platform, Some(Upstream::Socks(proxy)), true).await;
        if !startup.startup_ok() {
            for item in startup.failed() {
                eprintln!("{NAME}: self-check failed: {}", item.code());
            }
            eprintln!("{NAME}: refusing to start: the startup self-check did not pass");
            return EXIT_SELF_CHECK;
        }
        let listener = match bind(&socket) {
            Ok(l) => l,
            Err(code) => {
                eprintln!("{NAME}: refusing to start: {code}");
                return EXIT_FAILED;
            }
        };
        eprintln!("{NAME}: listening");
        let stopped = stop_signal();
        let task = tokio::spawn(Arc::clone(&service).serve(listener));
        stopped.await;
        task.abort();
        let _ = std::fs::remove_file(&socket);
        0
    })
}

/// Binds the socket. A socket left by an earlier run is removed. Anything else at the path is
/// never touched.
fn bind(path: &Path) -> Result<UnixListener, &'static str> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|_| "stale_socket_not_removable")?;
        }
        Ok(_) => return Err("socket_path_is_not_a_socket"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("socket_path_unreadable"),
    }
    UnixListener::bind(path).map_err(|_| "socket_bind_failed")
}

/// Resolves on SIGTERM or SIGINT. `net-serve` is PID 1 of its container, and PID 1 ignores a signal
/// it has no handler for.
async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        // Without handlers the process still stops on SIGKILL. Wait for ever.
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stale_socket_is_replaced_and_anything_else_is_left_alone() {
        let dir = std::env::temp_dir().join(format!("onr-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Nothing there: bind. A second bind finds the stale socket and replaces it.
            let sock = dir.join("a.sock");
            drop(bind(&sock).unwrap());
            assert!(bind(&sock).is_ok());
            // A regular file and a directory are refused and stay.
            let file = dir.join("file");
            std::fs::write(&file, b"keep").unwrap();
            assert_eq!(bind(&file).unwrap_err(), "socket_path_is_not_a_socket");
            assert_eq!(std::fs::read(&file).unwrap(), b"keep");
            assert_eq!(bind(&dir).unwrap_err(), "socket_path_is_not_a_socket");
            // A link is not followed.
            let link = dir.join("link");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert_eq!(bind(&link).unwrap_err(), "socket_path_is_not_a_socket");
            assert_eq!(std::fs::read(&file).unwrap(), b"keep");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
