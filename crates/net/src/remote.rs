//! The client side of the `net` service (plan 18, "split fetcher", task P7-1).
//!
//! `mcp` runs with no network at all. It reaches the world through one Unix socket that the `net`
//! container makes in a shared volume. Each call opens a new connection, sends one request and
//! reads one reply, so many `mcp` sessions share one `net` with no address on their side.
//!
//! If the socket cannot be reached, the call ends in a typed I/O error. There is no other path.

use std::io;
use std::path::Path;
use std::time::Duration;

use tokio::net::UnixStream;

use crate::client::{ConnectError, FetchError};
use crate::socks::SocksError;
use crate::wire::{self, MAX_REPLY, Reply, Request};

/// How long a connect to the socket may take. The service is on the same host.
const CONNECT_DEADLINE: Duration = Duration::from_secs(5);
/// The service enforces the request deadline itself. This is the time it gets on top to answer.
const REPLY_GRACE: Duration = Duration::from_secs(5);

/// Where requests go: the Arti SOCKS address, or the `net` service.
///
/// `Net` holds a path that lives as long as the process, so the value is `Copy` like the address
/// it stands next to. It is set once at start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upstream {
    /// A literal IP and port. Only the `net` service and tests use it.
    Socks(std::net::SocketAddr),
    /// The Unix socket of the `net` service. `mcp` and `watch` use it.
    Net(&'static Path),
}

impl From<std::net::SocketAddr> for Upstream {
    fn from(addr: std::net::SocketAddr) -> Self {
        Self::Socks(addr)
    }
}

impl Upstream {
    /// A `Net` upstream for `path`. The path is kept for the life of the process.
    pub fn net(path: std::path::PathBuf) -> Self {
        Self::Net(Box::leak(path.into_boxed_path()))
    }
}

fn io_error(e: io::Error) -> ConnectError {
    ConnectError::Socks(SocksError::Io(e))
}

/// Sends `request` to the service at `socket` and reads the reply. `deadline` is the deadline of
/// the request itself. A failure of the socket, of the frame or of the reply is a typed error.
pub async fn call(
    socket: &Path,
    request: &Request,
    deadline: Duration,
) -> Result<Reply, ConnectError> {
    let payload = request
        .encode()
        .map_err(|_| ConnectError::Socks(SocksError::BadArgument(wire::REFUSED)))?;
    let work = async {
        let mut stream = tokio::time::timeout(CONNECT_DEADLINE, UnixStream::connect(socket))
            .await
            .map_err(|_| io_error(io::Error::from(io::ErrorKind::TimedOut)))?
            .map_err(io_error)?;
        wire::write_frame(&mut stream, &payload)
            .await
            .map_err(|_| io_error(io::Error::from(io::ErrorKind::BrokenPipe)))?;
        let frame = wire::read_frame(&mut stream, MAX_REPLY)
            .await
            .map_err(|_| io_error(io::Error::from(io::ErrorKind::UnexpectedEof)))?;
        Reply::decode(request, &frame).map_err(|_| wire::malformed())
    };
    tokio::time::timeout(deadline.saturating_add(REPLY_GRACE), work)
        .await
        .map_err(|_| ConnectError::Fetch(FetchError::Deadline))?
}

/// Asks the service to send a SOCKS5 greeting to Arti. True when Arti answered.
pub async fn greet(socket: &Path, deadline: Duration) -> bool {
    matches!(
        call(socket, &Request::Greet, deadline).await,
        Ok(Reply::Greet(Ok(())))
    )
}
