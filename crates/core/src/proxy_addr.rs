//! The proxy address the server may dial.
//!
//! Only a literal IPv4 address and a non-zero port are accepted. A hostname
//! would need a resolver, and the server has none (invariant 1).

use std::fmt;
use std::net::SocketAddrV4;
use std::str::FromStr;

/// Why a proxy address was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum ProxyAddrError {
    /// Not of the form `a.b.c.d:port` with a literal IPv4 address.
    NotLiteralIpv4,
    /// Port 0 cannot be dialed.
    ZeroPort,
}

impl fmt::Display for ProxyAddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLiteralIpv4 => {
                f.write_str("proxy address must be a literal IPv4 address and port")
            }
            Self::ZeroPort => f.write_str("proxy port must not be 0"),
        }
    }
}

impl std::error::Error for ProxyAddrError {}

/// Parses `ONION_SOCKS_ADDR`. Whitespace, hostnames and IPv6 are refused.
pub fn parse_socks_addr(s: &str) -> Result<SocketAddrV4, ProxyAddrError> {
    let addr = SocketAddrV4::from_str(s).map_err(|_| ProxyAddrError::NotLiteralIpv4)?;
    if addr.port() == 0 {
        return Err(ProxyAddrError::ZeroPort);
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_literal_ipv4() {
        let a = parse_socks_addr("10.199.0.2:9150").unwrap();
        assert_eq!(a.ip().octets(), [10, 199, 0, 2]);
        assert_eq!(a.port(), 9150);
    }

    #[test]
    fn refuses_everything_else() {
        let cases = [
            ("", ProxyAddrError::NotLiteralIpv4),
            ("arti:9150", ProxyAddrError::NotLiteralIpv4),
            ("localhost:9150", ProxyAddrError::NotLiteralIpv4),
            ("arti.example.com:9150", ProxyAddrError::NotLiteralIpv4),
            ("[::1]:9150", ProxyAddrError::NotLiteralIpv4),
            ("::1", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0.2", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0.2:", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0.2:99999", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0.2:-1", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0.2:http", ProxyAddrError::NotLiteralIpv4),
            (" 10.199.0.2:9150", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0.2:9150 ", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0.2:9150\n", ProxyAddrError::NotLiteralIpv4),
            ("010.199.0.2:9150", ProxyAddrError::NotLiteralIpv4),
            ("0x0a.199.0.2:9150", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0.256:9150", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0:9150", ProxyAddrError::NotLiteralIpv4),
            ("10.199.0.2:0", ProxyAddrError::ZeroPort),
        ];
        for (input, want) in cases {
            assert_eq!(parse_socks_addr(input), Err(want), "input {input:?}");
        }
    }
}
