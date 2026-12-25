#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Test fakes. A fake SOCKS5 proxy that records each handshake and then plays
//! a scripted origin server, including hostile ones. Loopback only.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub mod pgp;
pub mod pki;

use std::sync::Arc as StdArc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// What the proxy saw from one client.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Handshake {
    pub methods: Vec<u8>,
    pub username: Vec<u8>,
    pub password: Vec<u8>,
    pub atyp: u8,
    pub host: Vec<u8>,
    pub port: u16,
    /// The HTTP request head the client sent after the tunnel opened.
    pub request_head: Vec<u8>,
    /// Milliseconds since the fake started, when CONNECT arrived.
    pub at_ms: u128,
}

/// What the fake does after the handshake.
#[derive(Clone)]
pub enum Script {
    /// Answer CONNECT with this non-zero reply code and close.
    Reject(u8),
    /// Tunnel opens; the origin answers with this fixed HTTP response.
    Http {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Same, but the body is sent in chunked encoding in `pieces` pieces.
    Chunked { body: Vec<u8>, pieces: usize },
    /// The origin speaks TLS with this server config, then answers like `Http` with status 200.
    Https {
        config: StdArc<rustls::ServerConfig>,
        body: Vec<u8>,
    },
    /// The nth connection uses the nth script. The last one repeats.
    Sequence(Vec<Script>),
    /// Tunnel opens; the origin sends exactly these bytes, then closes.
    Raw(Vec<u8>),
    /// Tunnel opens; the function sees the handshake (with the request head) and
    /// returns a delay and the raw bytes to send. Use it for routes, redirects and flaky servers.
    Dynamic(StdArc<DynamicFn>),
    /// Tunnel opens; the origin sends a valid head, then one body byte per `gap`, forever.
    SlowDrip { gap: Duration },
    /// Tunnel opens; the origin sends a head with no end, forever.
    EndlessHead,
    /// Tunnel opens; the origin sends a head, then a body without end at full speed.
    EndlessBody,
}

pub type DynamicFn = dyn Fn(&Handshake) -> (Duration, Vec<u8>) + Send + Sync;

#[derive(Default)]
struct Load {
    now: usize,
    max: usize,
    per_host: std::collections::HashMap<Vec<u8>, (usize, usize)>,
}

pub struct FakeSocks {
    pub addr: SocketAddr,
    seen: Arc<Mutex<Vec<Handshake>>>,
    load: Arc<Mutex<Load>>,
    task: JoinHandle<()>,
}

impl FakeSocks {
    pub async fn start(script: Script) -> Self {
        Self::start_at("127.0.0.1:0".parse().unwrap(), script).await
    }

    /// Like `start`, on this address. Use it to bring a stopped proxy back where it was.
    pub async fn start_at(bind: SocketAddr, script: Script) -> Self {
        let listener = TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let load = Arc::new(Mutex::new(Load::default()));
        let load2 = load.clone();
        let t0 = std::time::Instant::now();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task = tokio::spawn(async move {
            loop {
                let Ok((conn, _)) = listener.accept().await else {
                    return;
                };
                let n = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let script = match &script {
                    Script::Sequence(v) => {
                        v.get(n).or(v.last()).cloned().unwrap_or(Script::Reject(1))
                    }
                    other => other.clone(),
                };
                let (seen, load) = (seen2.clone(), load2.clone());
                tokio::spawn(async move {
                    let _ = serve(conn, script, seen, load, t0).await;
                });
            }
        });
        Self {
            addr,
            seen,
            load,
            task,
        }
    }

    /// Most connections open at once across all hosts, from CONNECT to close.
    pub fn max_in_flight(&self) -> usize {
        self.load.lock().unwrap().max
    }

    /// Connections open right now, from CONNECT to close.
    pub fn open_now(&self) -> usize {
        self.load.lock().unwrap().now
    }

    /// Most connections open at once to one host name.
    pub fn max_in_flight_for(&self, host: &str) -> usize {
        self.load
            .lock()
            .unwrap()
            .per_host
            .get(host.as_bytes())
            .map_or(0, |v| v.1)
    }

    pub fn handshakes(&self) -> Vec<Handshake> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for FakeSocks {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(
    mut c: TcpStream,
    script: Script,
    seen: Arc<Mutex<Vec<Handshake>>>,
    load: Arc<Mutex<Load>>,
    t0: std::time::Instant,
) -> std::io::Result<()> {
    let mut hs = Handshake {
        at_ms: t0.elapsed().as_millis(),
        ..Handshake::default()
    };

    let mut head = [0u8; 2];
    c.read_exact(&mut head).await?;
    hs.methods = vec![0; usize::from(head[1])];
    c.read_exact(&mut hs.methods).await?;
    if !hs.methods.contains(&2) {
        // A bare greeting (no user/password offered), like the startup self-check
        // sends. Answer as Arti does, and expect no request after it.
        let method = if hs.methods.contains(&0) { 0 } else { 0xFF };
        return c.write_all(&[5, method]).await;
    }
    c.write_all(&[5, 2]).await?;

    let mut ver = [0u8; 2];
    c.read_exact(&mut ver).await?;
    hs.username = vec![0; usize::from(ver[1])];
    c.read_exact(&mut hs.username).await?;
    let mut plen = [0u8; 1];
    c.read_exact(&mut plen).await?;
    hs.password = vec![0; usize::from(plen[0])];
    c.read_exact(&mut hs.password).await?;
    c.write_all(&[1, 0]).await?;

    let mut req = [0u8; 4];
    c.read_exact(&mut req).await?;
    hs.atyp = req[3];
    match req[3] {
        3 => {
            let mut len = [0u8; 1];
            c.read_exact(&mut len).await?;
            hs.host = vec![0; usize::from(len[0])];
            c.read_exact(&mut hs.host).await?;
        }
        1 => {
            hs.host = vec![0; 4];
            c.read_exact(&mut hs.host).await?;
        }
        _ => {
            hs.host = vec![0; 16];
            c.read_exact(&mut hs.host).await?;
        }
    }
    let mut port = [0u8; 2];
    c.read_exact(&mut port).await?;
    hs.port = u16::from_be_bytes(port);

    let host_key = hs.host.clone();
    // Recorded before the reply, so a client that sees success can already read it.
    let idx = {
        let mut all = seen.lock().unwrap();
        all.push(hs);
        all.len() - 1
    };
    let _in_flight = InFlight::enter(load, host_key);
    if let Script::Reject(code) = script {
        return c.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    }
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;

    if let Script::Https { config, body } = script {
        let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(config).accept(c).await else {
            return Ok(());
        };
        let head = read_head(&mut tls).await?;
        seen.lock().unwrap()[idx].request_head = head;
        let mut out =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n".to_vec();
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        out.extend_from_slice(&body);
        tls.write_all(&out).await?;
        return tls.shutdown().await;
    }
    origin(c, script, seen, idx).await
}

/// Counts one open connection from CONNECT to close, in total and per host.
struct InFlight {
    load: Arc<Mutex<Load>>,
    host: Vec<u8>,
}

impl InFlight {
    fn enter(load: Arc<Mutex<Load>>, host: Vec<u8>) -> Self {
        {
            let mut l = load.lock().unwrap();
            l.now += 1;
            l.max = l.max.max(l.now);
            let e = l.per_host.entry(host.clone()).or_default();
            e.0 += 1;
            e.1 = e.1.max(e.0);
        }
        Self { load, host }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Ok(mut l) = self.load.lock() {
            l.now = l.now.saturating_sub(1);
            if let Some(e) = l.per_host.get_mut(&self.host) {
                e.0 = e.0.saturating_sub(1);
            }
        }
    }
}

async fn read_head<S: AsyncRead + Unpin>(c: &mut S) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") && buf.len() < 65536 {
        if c.read(&mut byte).await? == 0 {
            break;
        }
        buf.push(byte[0]);
    }
    Ok(buf)
}

async fn origin<S: AsyncRead + AsyncWrite + Unpin>(
    mut c: S,
    script: Script,
    seen: Arc<Mutex<Vec<Handshake>>>,
    idx: usize,
) -> std::io::Result<()> {
    seen.lock().unwrap()[idx].request_head = read_head(&mut c).await?;

    match script {
        Script::Reject(_) | Script::Https { .. } | Script::Sequence(_) => Ok(()),
        Script::Http {
            status,
            headers,
            body,
        } => {
            let mut out = format!("HTTP/1.1 {status} X\r\n").into_bytes();
            for (k, v) in &headers {
                out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
            }
            out.extend_from_slice(
                format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            out.extend_from_slice(&body);
            c.write_all(&out).await
        }
        Script::Raw(bytes) => c.write_all(&bytes).await,
        Script::Dynamic(f) => {
            let hs = seen.lock().unwrap()[idx].clone();
            let (delay, bytes) = f(&hs);
            // A client that hangs up during the wait ends the connection, so it is no longer
            // counted as open.
            match tokio::time::timeout(delay, c.read(&mut [0u8; 1])).await {
                Ok(_) => Ok(()),
                Err(_) => c.write_all(&bytes).await,
            }
        }
        Script::Chunked { body, pieces } => {
            c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await?;
            let size = body.len().div_ceil(pieces.max(1)).max(1);
            for part in body.chunks(size) {
                c.write_all(format!("{:x}\r\n", part.len()).as_bytes())
                    .await?;
                c.write_all(part).await?;
                c.write_all(b"\r\n").await?;
            }
            c.write_all(b"0\r\n\r\n").await
        }
        Script::SlowDrip { gap } => {
            c.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
            )
            .await?;
            loop {
                c.write_all(b"x").await?;
                tokio::time::sleep(gap).await;
            }
        }
        Script::EndlessHead => loop {
            c.write_all(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n")
                .await?;
            tokio::task::yield_now().await;
        },
        Script::EndlessBody => {
            c.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
            )
            .await?;
            let block = [b'a'; 8192];
            loop {
                c.write_all(&block).await?;
            }
        }
    }
}
