//! SOCKS5 client (RFC 1928) with username/password auth (RFC 1929).
//!
//! Only CONNECT with a domain-name address is sent. The hostname always goes
//! to the proxy as text. Nothing here resolves a name (invariant 2).
//! The username and password are the stream-isolation key: Arti keeps streams
//! with different credentials on different circuits.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const METHOD_NO_AUTH: u8 = 0;
const METHOD_USER_PASS: u8 = 2;
const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 1;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;

/// Credentials that select a circuit. Each part is 1 to 255 bytes.
#[derive(Clone, Debug)]
pub struct Isolation {
    username: Vec<u8>,
    password: Vec<u8>,
}

impl Isolation {
    /// Fails when a part is empty or longer than 255 bytes.
    pub fn new(username: &[u8], password: &[u8]) -> Result<Self, SocksError> {
        if !(1..=255).contains(&username.len()) || !(1..=255).contains(&password.len()) {
            return Err(SocksError::BadArgument(
                "isolation credentials must be 1 to 255 bytes",
            ));
        }
        Ok(Self {
            username: username.to_vec(),
            password: password.to_vec(),
        })
    }

    /// The username and the password, for a request to the `net` service.
    pub fn parts(&self) -> (&[u8], &[u8]) {
        (&self.username, &self.password)
    }
}

/// Why a SOCKS5 exchange failed. Codes `0xF0` to `0xF7` are the onion-service
/// extensions defined in Tor's `socks-extensions.md`, which Arti also sends.
#[derive(Debug)]
pub enum SocksError {
    BadArgument(&'static str),
    Io(io::Error),
    Deadline,
    /// The proxy did not speak SOCKS5 or broke the reply format.
    Protocol(&'static str),
    /// The proxy refused user/password auth, or offered no usable method.
    AuthRejected,
    /// The proxy answered CONNECT with a non-zero reply code.
    Refused(u8),
}

impl SocksError {
    /// Short label for a refusal code. Never contains network text.
    pub fn refusal_label(code: u8) -> &'static str {
        match code {
            1 => "general_failure",
            2 => "not_allowed",
            3 => "network_unreachable",
            4 => "host_unreachable",
            5 => "connection_refused",
            6 => "ttl_expired",
            7 => "command_not_supported",
            8 => "address_type_not_supported",
            0xF0 => "descriptor_not_found",
            0xF1 => "descriptor_invalid",
            0xF2 => "introduction_failed",
            0xF3 => "rendezvous_failed",
            0xF4 => "client_auth_missing",
            0xF5 => "client_auth_wrong",
            0xF6 => "invalid_onion_address",
            0xF7 => "introduction_timed_out",
            _ => "unknown_reply_code",
        }
    }
}

impl fmt::Display for SocksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadArgument(m) | Self::Protocol(m) => f.write_str(m),
            Self::Io(e) => write!(f, "proxy i/o error: {}", e.kind()),
            Self::Deadline => f.write_str("deadline exceeded"),
            Self::AuthRejected => f.write_str("proxy rejected authentication"),
            Self::Refused(c) => write!(
                f,
                "proxy refused connect: {} (0x{c:02x})",
                Self::refusal_label(*c)
            ),
        }
    }
}

impl std::error::Error for SocksError {}

impl From<io::Error> for SocksError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Runs the handshake on an open stream. Total time is bounded by the caller
/// (see [`dial`]). On success the stream carries the tunneled bytes.
pub async fn handshake<S>(
    s: &mut S,
    host: &str,
    port: u16,
    iso: &Isolation,
) -> Result<(), SocksError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if host.is_empty() || host.len() > 255 {
        return Err(SocksError::BadArgument("host must be 1 to 255 bytes"));
    }

    // Offer only user/password: isolation is never implicit.
    s.write_all(&[VERSION, 1, METHOD_USER_PASS]).await?;
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).await?;
    if reply[0] != VERSION {
        return Err(SocksError::Protocol("proxy is not SOCKS5"));
    }
    match reply[1] {
        METHOD_USER_PASS => {}
        METHOD_NONE_ACCEPTABLE => return Err(SocksError::AuthRejected),
        _ => {
            return Err(SocksError::Protocol(
                "proxy chose a method we did not offer",
            ));
        }
    }

    let mut auth = Vec::with_capacity(3 + iso.username.len() + iso.password.len());
    auth.push(AUTH_VERSION);
    auth.push(iso.username.len() as u8);
    auth.extend_from_slice(&iso.username);
    auth.push(iso.password.len() as u8);
    auth.extend_from_slice(&iso.password);
    s.write_all(&auth).await?;
    s.read_exact(&mut reply).await?;
    if reply[0] != AUTH_VERSION {
        return Err(SocksError::Protocol("bad auth reply version"));
    }
    if reply[1] != 0 {
        return Err(SocksError::AuthRejected);
    }

    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[VERSION, CMD_CONNECT, 0, ATYP_DOMAIN, host.len() as u8]);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(SocksError::Protocol("bad connect reply version"));
    }
    // Check the address type before the code, so a malformed reply is never
    // mistaken for a refusal. Then drain exactly the bound address.
    let addr_len = match head[3] {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            usize::from(len[0])
        }
        _ => return Err(SocksError::Protocol("bad address type in reply")),
    };
    let mut rest = vec![0u8; addr_len + 2];
    s.read_exact(&mut rest).await?;
    if head[2] != 0 {
        return Err(SocksError::Protocol("reserved byte is not zero"));
    }
    if head[1] != 0 {
        return Err(SocksError::Refused(head[1]));
    }
    Ok(())
}

/// Sends a SOCKS5 greeting that offers only "no authentication" and checks the
/// answer is `05 00`. Nothing else is sent, so no stream is requested and no
/// circuit is built. The startup self-check uses it to see that the proxy
/// address belongs to a SOCKS5 server.
pub async fn greet(proxy: SocketAddr, deadline: Duration) -> Result<(), SocksError> {
    let work = async {
        let mut stream = TcpStream::connect(proxy).await?;
        greet_over(&mut stream).await
    };
    tokio::time::timeout(deadline, work)
        .await
        .map_err(|_| SocksError::Deadline)?
}

/// The greeting on an open stream. See [`greet`].
pub async fn greet_over<S>(s: &mut S) -> Result<(), SocksError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    s.write_all(&[VERSION, 1, METHOD_NO_AUTH]).await?;
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).await?;
    match reply {
        [VERSION, METHOD_NO_AUTH] => Ok(()),
        [VERSION, METHOD_NONE_ACCEPTABLE] => Err(SocksError::AuthRejected),
        [VERSION, _] => Err(SocksError::Protocol(
            "proxy chose a method we did not offer",
        )),
        _ => Err(SocksError::Protocol("proxy is not SOCKS5")),
    }
}

/// Connects to the proxy and tunnels to `host:port`, inside one deadline that
/// covers the TCP connect and the whole handshake.
pub async fn dial(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    iso: &Isolation,
    deadline: Duration,
) -> Result<TcpStream, SocksError> {
    let work = async {
        let mut stream = TcpStream::connect(proxy).await?;
        handshake(&mut stream, host, port, iso).await?;
        Ok(stream)
    };
    tokio::time::timeout(deadline, work)
        .await
        .map_err(|_| SocksError::Deadline)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    fn iso() -> Isolation {
        Isolation::new(b"user", b"pass").unwrap()
    }

    /// Runs the client against a script of server bytes. Returns the result and
    /// what the client wrote.
    async fn run(server_bytes: &[u8]) -> (Result<(), SocksError>, Vec<u8>) {
        let (mut client, mut server) = duplex(4096);
        let script = server_bytes.to_vec();
        let srv = tokio::spawn(async move {
            server.write_all(&script).await.unwrap();
            // Close so a client that wants more bytes sees EOF.
            server.shutdown().await.unwrap();
            let mut seen = Vec::new();
            server.read_to_end(&mut seen).await.ok();
            seen
        });
        let res = handshake(&mut client, HOST, 80, &iso()).await;
        drop(client);
        (res, srv.await.unwrap())
    }

    const METHOD_OK: [u8; 2] = [5, 2];
    const AUTH_OK: [u8; 2] = [1, 0];

    fn script(connect_reply: &[u8]) -> Vec<u8> {
        [METHOD_OK.as_slice(), AUTH_OK.as_slice(), connect_reply].concat()
    }

    #[tokio::test]
    async fn success_with_ipv4_bound_address() {
        let (res, sent) = run(&script(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])).await;
        assert!(res.is_ok(), "{res:?}");
        let mut want = vec![5, 1, 2, 1, 4];
        want.extend_from_slice(b"user");
        want.push(4);
        want.extend_from_slice(b"pass");
        want.extend_from_slice(&[5, 1, 0, 3, HOST.len() as u8]);
        want.extend_from_slice(HOST.as_bytes());
        want.extend_from_slice(&80u16.to_be_bytes());
        assert_eq!(sent, want);
    }

    #[tokio::test]
    async fn success_with_ipv6_and_domain_bound_addresses() {
        let mut v6 = vec![5, 0, 0, 4];
        v6.extend_from_slice(&[0; 18]);
        assert!(run(&script(&v6)).await.0.is_ok());
        let mut dom = vec![5, 0, 0, 3, 3];
        dom.extend_from_slice(b"abc");
        dom.extend_from_slice(&[0, 0]);
        assert!(run(&script(&dom)).await.0.is_ok());
    }

    #[tokio::test]
    async fn every_nonzero_reply_code_is_refused() {
        for code in 1..=255u8 {
            let (res, _) = run(&script(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])).await;
            assert!(
                matches!(res, Err(SocksError::Refused(c)) if c == code),
                "code {code}: {res:?}"
            );
        }
    }

    #[test]
    fn onion_extension_codes_have_labels() {
        assert_eq!(SocksError::refusal_label(0xF0), "descriptor_not_found");
        assert_eq!(SocksError::refusal_label(0xF7), "introduction_timed_out");
        assert_eq!(SocksError::refusal_label(0x42), "unknown_reply_code");
    }

    #[tokio::test]
    async fn rejects_malformed_replies() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("not socks5 on greeting", vec![4, 2]),
            ("method not offered", vec![5, 0]),
            ("no acceptable method", vec![5, 0xFF]),
            (
                "auth version wrong",
                [METHOD_OK.as_slice(), &[5, 0]].concat(),
            ),
            ("auth failed", [METHOD_OK.as_slice(), &[1, 1]].concat()),
            (
                "connect version wrong",
                script(&[4, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
            ),
            ("reserved byte set", script(&[5, 0, 1, 1, 0, 0, 0, 0, 0, 0])),
            ("unknown atyp", script(&[5, 0, 0, 9, 0, 0, 0, 0, 0, 0])),
            ("atyp zero", script(&[5, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
        ];
        for (name, bytes) in cases {
            let (res, _) = run(&bytes).await;
            assert!(res.is_err(), "{name}: accepted");
        }
    }

    #[tokio::test]
    async fn short_reads_are_errors_at_every_cut() {
        let full = script(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for cut in 0..full.len() {
            let (res, _) = run(&full[..cut]).await;
            assert!(matches!(res, Err(SocksError::Io(_))), "cut {cut}: {res:?}");
        }
    }

    #[tokio::test]
    async fn oversized_domain_reply_is_read_by_length_only() {
        // Domain length 255 is legal: the client must consume exactly 255 + 2 bytes.
        let mut dom = vec![5, 0, 0, 3, 255];
        dom.extend_from_slice(&[b'a'; 255]);
        dom.extend_from_slice(&[0, 0]);
        assert!(run(&script(&dom)).await.0.is_ok());
        // One byte short of that is an error, not a hang.
        dom.pop();
        assert!(run(&script(&dom)).await.0.is_err());
    }

    /// Runs `greet_over` against a script of server bytes. Returns the result and
    /// what the client wrote.
    async fn greet_run(server_bytes: &[u8]) -> (Result<(), SocksError>, Vec<u8>) {
        let (mut client, mut server) = duplex(64);
        let script = server_bytes.to_vec();
        let srv = tokio::spawn(async move {
            server.write_all(&script).await.unwrap();
            server.shutdown().await.unwrap();
            let mut seen = Vec::new();
            server.read_to_end(&mut seen).await.ok();
            seen
        });
        let res = greet_over(&mut client).await;
        drop(client);
        (res, srv.await.unwrap())
    }

    #[tokio::test]
    async fn greeting_offers_only_no_auth_and_sends_nothing_else() {
        let (res, sent) = greet_run(&[5, 0]).await;
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(
            sent,
            vec![5, 1, 0],
            "one method, no auth, no request after it"
        );
    }

    /// Known-false answers: every one must fail.
    #[tokio::test]
    async fn greeting_rejects_everything_but_05_00() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("not socks5", vec![4, 0]),
            ("http text", b"HT".to_vec()),
            ("no acceptable method", vec![5, 0xFF]),
            ("user/password chosen, not offered", vec![5, 2]),
            ("gssapi chosen, not offered", vec![5, 1]),
            ("empty", vec![]),
            ("one byte", vec![5]),
        ];
        for (name, bytes) in cases {
            let (res, _) = greet_run(&bytes).await;
            assert!(res.is_err(), "{name}: accepted");
        }
    }

    #[tokio::test]
    async fn bad_arguments_never_touch_the_wire() {
        let (mut c, _s) = duplex(64);
        let long = "a".repeat(256);
        for host in ["", long.as_str()] {
            let res = handshake(&mut c, host, 80, &iso()).await;
            assert!(matches!(res, Err(SocksError::BadArgument(_))), "{res:?}");
        }
        assert!(Isolation::new(b"", b"x").is_err());
        assert!(Isolation::new(b"x", b"").is_err());
        assert!(Isolation::new(&[0; 256], b"x").is_err());
        assert!(Isolation::new(&[0; 255], &[0; 255]).is_ok());
    }

    #[tokio::test]
    async fn silent_proxy_hits_the_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _hold = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let res = dial(addr, HOST, 80, &iso(), Duration::from_millis(150)).await;
        assert!(matches!(res, Err(SocksError::Deadline)), "{res:?}");
    }
}
