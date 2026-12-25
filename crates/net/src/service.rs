//! The `net` service: the one process that has a route to Arti (plan 18, "split fetcher", P7-1).
//!
//! It owns the SOCKS5 dial, TLS and the HTTP framing, the parts that read bytes from the network
//! first. It takes a typed [`Request`] on a Unix socket and gives back a typed [`Reply`]. It has
//! no policy of its own beyond a fixed floor that holds even if `mcp` is taken over:
//!
//! - the host must be a valid v3 onion address and the URL must be in its canonical form, so a
//!   request cannot name a clearnet host, an address with a bad checksum or a second authority;
//! - the method is `GET` or `HEAD` by type, and the request headers are the fixed set of
//!   `client.rs` (no cookies, no validators, no `Referer`);
//! - every cap is the smaller of the request and the default, so a caller cannot raise one;
//! - the number of connections served at once is bounded.
//!
//! Allowlist, approvals, budgets, the denylist, the outbound scanner, redirects, the sanitizer
//! and the audit trail stay in `mcp`, where the person at the client and the trail are. This
//! service never writes text to a client or to the model: its only peers are Arti and `mcp`.
//! It never logs a host, a path or a term (invariant 20).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use onion_researcher_core::url::{OnionUrl, Scheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;

use crate::client::{ConnectError, Fetcher, Limits, Request1};
use crate::socks::{self, Isolation, SocksError};
use crate::tls::TlsError;
use crate::wire::{self, MAX_REQUEST, ProbeRequest, Reply, Request};

/// Connections served at once, across all `mcp` sessions. One more waits in the socket backlog.
pub const MAX_CONNECTIONS: usize = 32;
/// A client has this long to send its request. It sends one frame at once, on a local socket. A
/// short time keeps an idle connection from holding one of the slots (see `docs/limits.md`).
pub const READ_DEADLINE: Duration = Duration::from_secs(2);
/// A client has this long to take the reply.
const WRITE_DEADLINE: Duration = Duration::from_secs(30);
/// The greeting only needs a local round trip.
const GREET_DEADLINE: Duration = Duration::from_secs(5);

pub struct Service {
    fetcher: Fetcher,
    proxy: SocketAddr,
    slots: Arc<Semaphore>,
}

impl Service {
    /// Trusts the Mozilla root set. `proxy` is the literal Arti SOCKS address.
    pub fn new(proxy: SocketAddr) -> Result<Self, TlsError> {
        Ok(Self::with_fetcher(proxy, Fetcher::new(proxy)?))
    }

    /// Like [`Service::new`] with this fetcher. Tests give one that trusts a throwaway CA.
    pub fn with_fetcher(proxy: SocketAddr, fetcher: Fetcher) -> Self {
        Self {
            fetcher,
            proxy,
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        }
    }

    /// Accepts connections for as long as the task lives.
    pub async fn serve(self: Arc<Self>, listener: UnixListener) {
        loop {
            // The permit is taken before the accept, so a burst waits in the backlog.
            let Ok(permit) = Arc::clone(&self.slots).acquire_owned().await else {
                return;
            };
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let me = Arc::clone(&self);
                    tokio::spawn(async move {
                        me.handle(&mut stream).await;
                        drop(permit);
                    });
                }
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// One request and one reply on `stream`. A frame that does not read as a request gets no
    /// reply: the connection is closed.
    pub async fn handle<S>(&self, stream: &mut S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let Ok(Ok(payload)) =
            tokio::time::timeout(READ_DEADLINE, wire::read_frame(stream, MAX_REQUEST)).await
        else {
            return;
        };
        let Ok(request) = Request::decode(&payload) else {
            return;
        };
        // The client sends one frame and then only waits. If it closes the connection first (its
        // call was cancelled), the dial stops here: dropping `execute` closes the SOCKS stream.
        let Some(reply) = serve_until_closed(self.execute(&request), stream).await else {
            return;
        };
        let Ok(reply) = reply.encode() else {
            return;
        };
        let _ = tokio::time::timeout(WRITE_DEADLINE, wire::write_frame(stream, &reply)).await;
    }

    /// Checks the floor, then dials.
    pub async fn execute(&self, request: &Request) -> Reply {
        match request {
            Request::Fetch(r) => Reply::Fetch(self.fetch(r).await),
            Request::Probe(r) => Reply::Probe(self.probe(r).await),
            Request::Greet => Reply::Greet(
                socks::greet(self.proxy, GREET_DEADLINE)
                    .await
                    .map_err(ConnectError::Socks),
            ),
        }
    }

    async fn fetch(&self, r: &wire::FetchRequest) -> Result<crate::client::Outcome, ConnectError> {
        let scheme = if r.https { "https" } else { "http" };
        let url = OnionUrl::parse(&format!(
            "{scheme}://{}:{}{}",
            r.host, r.port, r.path_and_query
        ))
        .map_err(|_| refused())?;
        // Only the canonical form goes out: no case change, no added slash, no dropped fragment.
        if url.host().host() != r.host
            || url.port() != r.port
            || url.path_and_query() != r.path_and_query
        {
            return Err(refused());
        }
        let iso = Isolation::new(&r.user, &r.password).map_err(ConnectError::Socks)?;
        let req = Request1 {
            method: r.method,
            host: url.host().host(),
            port: url.port(),
            default_port: Scheme::default_port(url.scheme()),
            path_and_query: url.path_and_query(),
        };
        let limits = r.limits.clamp_to(&Limits::default());
        self.fetcher
            .fetch(&req, url.scheme() == Scheme::Https, &iso, limits)
            .await
    }

    async fn probe(&self, r: &ProbeRequest) -> Result<crate::tls::Probe, ConnectError> {
        let url = OnionUrl::parse(&format!("https://{}/", r.host)).map_err(|_| refused())?;
        if url.host().host() != r.host {
            return Err(refused());
        }
        let iso = Isolation::new(&r.user, &r.password).map_err(ConnectError::Socks)?;
        let deadline =
            Duration::from_millis(u64::from(r.deadline_ms)).min(Limits::default().deadline);
        self.fetcher
            .probe_certificates(url.host().host(), &iso, deadline)
            .await
    }
}

/// Runs `work` until it ends or the peer closes `stream`. `None` means the peer is gone. Bytes
/// the peer sends after its one request are read and dropped, so they neither stop the work nor
/// get an answer.
async fn serve_until_closed<S, T>(work: impl Future<Output = T>, stream: &mut S) -> Option<T>
where
    S: AsyncRead + Unpin,
{
    let mut work = std::pin::pin!(work);
    let mut gone = std::pin::pin!(async {
        let mut sink = [0u8; 1024];
        loop {
            match stream.read(&mut sink).await {
                Ok(n) if n > 0 => {}
                _ => return,
            }
        }
    });
    std::future::poll_fn(|cx| {
        if let Poll::Ready(v) = work.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        match gone.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

fn refused() -> ConnectError {
    ConnectError::Socks(SocksError::BadArgument(wire::REFUSED))
}
