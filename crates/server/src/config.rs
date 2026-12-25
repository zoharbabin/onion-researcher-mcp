//! Operator config, read once at start. Plan section 8.1.
//!
//! The server only reads. The folder is mounted read-only. A missing folder or
//! a missing `policy.toml` means the default policy: `strict`, empty allowlist.
//! A file that exists but cannot be read or parsed is an error. There is no
//! fallback to a weaker or default mode.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use onion_researcher_core::policy::{Policy, PolicyError};
use onion_researcher_core::proxy_addr;
use onion_researcher_net::remote::Upstream;

use crate::hex::sha256_hex;

/// Env var that names the config folder.
pub const CONFIG_DIR_ENV: &str = "ONION_CONFIG_DIR";
/// Env var that holds the Arti SOCKS address, a literal IPv4 address and port.
pub const SOCKS_ADDR_ENV: &str = "ONION_SOCKS_ADDR";
/// Env var that holds the path of the Unix socket of the `net` service. `mcp` and `watch` set it
/// in the shipped compose file, and they have no network.
pub const NET_SOCKET_ENV: &str = "ONION_NET_SOCKET";
/// The socket path of `net-serve` and the compose file.
pub const DEFAULT_NET_SOCKET: &str = "/run/net/fetch.sock";
/// A Unix socket path is limited by the kernel (108 bytes on Linux, 104 on macOS).
const MAX_SOCKET_PATH: usize = 100;
const DEFAULT_CONFIG_DIR: &str = "/config";
const POLICY_FILE: &str = "policy.toml";

/// What the server needs from the config folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub policy: Policy,
    /// SHA-256 of the raw bytes of `policy.toml`. `None` when the file is absent.
    pub policy_sha256: Option<String>,
}

/// Why start-up must stop. Messages never carry file text.
#[derive(Debug)]
pub enum ConfigError {
    /// The file exists but could not be read.
    Read(io::ErrorKind),
    NotUtf8,
    Policy(PolicyError),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Read(kind) => write!(f, "{POLICY_FILE} cannot be read ({kind})"),
            ConfigError::NotUtf8 => write!(f, "{POLICY_FILE} is not valid UTF-8"),
            ConfigError::Policy(e) => write!(f, "{POLICY_FILE} is invalid: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Where requests go, from the two environment variables. Neither set means no upstream: fetches
/// end in `tor_unavailable`. Both set, or a value that is not valid, stops the start: there is no
/// fallback to another path. `ONION_SOCKS_ADDR` is a literal IPv4 address and port (invariant 1).
/// `ONION_NET_SOCKET` is an absolute path.
pub fn upstream_from_env(
    socks: Option<OsString>,
    net: Option<OsString>,
) -> Result<Option<Upstream>, String> {
    match (socks, net) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(format!(
            "{SOCKS_ADDR_ENV} and {NET_SOCKET_ENV} are both set: set one"
        )),
        (Some(raw), None) => {
            let text = raw
                .to_str()
                .ok_or_else(|| format!("{SOCKS_ADDR_ENV} is not valid UTF-8"))?;
            let addr =
                proxy_addr::parse_socks_addr(text).map_err(|e| format!("{SOCKS_ADDR_ENV}: {e}"))?;
            Ok(Some(Upstream::Socks(std::net::SocketAddr::V4(addr))))
        }
        (None, Some(raw)) => {
            let text = raw
                .to_str()
                .ok_or_else(|| format!("{NET_SOCKET_ENV} is not valid UTF-8"))?;
            let path = Path::new(text);
            if !path.is_absolute() || text.len() > MAX_SOCKET_PATH {
                return Err(format!(
                    "{NET_SOCKET_ENV}: must be an absolute path of at most {MAX_SOCKET_PATH} bytes"
                ));
            }
            Ok(Some(Upstream::net(path.to_path_buf())))
        }
    }
}

/// The folder to read. An unset or empty value means `/config`.
pub fn config_dir(env_value: Option<OsString>) -> PathBuf {
    match env_value {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(DEFAULT_CONFIG_DIR),
    }
}

/// Reads `policy.toml` from `dir`.
pub fn load(dir: &Path) -> Result<Config, ConfigError> {
    let bytes = match std::fs::read(dir.join(POLICY_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Config {
                policy: Policy::default(),
                policy_sha256: None,
            });
        }
        Err(e) => return Err(ConfigError::Read(e.kind())),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| ConfigError::NotUtf8)?;
    let policy = Policy::from_toml(text).map_err(ConfigError::Policy)?;
    Ok(Config {
        policy,
        policy_sha256: Some(sha256_hex(&bytes)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use onion_researcher_core::policy::Mode;

    /// A unique folder under the system temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("onion-config-test-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const TOR_PROJECT_HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    #[test]
    fn dir_defaults_to_config() {
        let cases = [
            (None, "/config"),
            (Some(OsString::new()), "/config"),
            (Some(OsString::from("/etc/x")), "/etc/x"),
        ];
        for (env, want) in cases {
            assert_eq!(config_dir(env.clone()), PathBuf::from(want), "env {env:?}");
        }
    }

    #[test]
    fn missing_folder_is_strict_and_empty() {
        let dir = std::env::temp_dir().join(format!("onion-config-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = load(&dir).unwrap();
        assert_eq!(cfg.policy, Policy::default());
        assert_eq!(cfg.policy.mode(), Mode::Strict);
        assert!(cfg.policy.allow().is_empty());
        assert_eq!(cfg.policy_sha256, None);
    }

    #[test]
    fn missing_file_in_existing_folder_is_strict_and_empty() {
        let dir = TempDir::new("nofile");
        let cfg = load(&dir.0).unwrap();
        assert_eq!(cfg.policy.mode(), Mode::Strict);
        assert!(cfg.policy.allow().is_empty());
        assert_eq!(cfg.policy_sha256, None);
    }

    #[test]
    fn valid_file_is_parsed_and_hashed() {
        let dir = TempDir::new("valid");
        let text = format!("mode = \"strict\"\n\n[[allow]]\nhost = \"{TOR_PROJECT_HOST}\"\n");
        std::fs::write(dir.0.join(POLICY_FILE), &text).unwrap();
        let cfg = load(&dir.0).unwrap();
        assert_eq!(cfg.policy.allow().len(), 1);
        assert_eq!(cfg.policy_sha256, Some(sha256_hex(text.as_bytes())));
    }

    #[test]
    fn empty_file_is_the_default_policy_with_a_hash() {
        let dir = TempDir::new("empty");
        std::fs::write(dir.0.join(POLICY_FILE), "").unwrap();
        let cfg = load(&dir.0).unwrap();
        assert_eq!(cfg.policy, Policy::default());
        assert_eq!(
            cfg.policy_sha256.as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    /// Known-false inputs. Each must stop start-up, never fall back to a default.
    #[test]
    fn bad_files_fail_closed() {
        let cases: [(&str, &[u8]); 6] = [
            ("syntax", b"mode = "),
            ("bad_mode", b"mode = \"wide\"\n"),
            ("unknown_key", b"surprise = 1\n"),
            ("open_without_flag", b"mode = \"open\"\n"),
            ("bad_host", b"[[allow]]\nhost = \"example.com\"\n"),
            ("not_utf8", &[0xff, 0xfe, 0x00]),
        ];
        for (tag, bytes) in cases {
            let dir = TempDir::new(tag);
            std::fs::write(dir.0.join(POLICY_FILE), bytes).unwrap();
            assert!(load(&dir.0).is_err(), "case {tag}");
        }
    }

    #[test]
    fn unreadable_policy_path_fails_closed() {
        let dir = TempDir::new("isdir");
        std::fs::create_dir(dir.0.join(POLICY_FILE)).unwrap();
        assert!(matches!(load(&dir.0), Err(ConfigError::Read(_))));
    }

    #[test]
    fn error_text_carries_no_file_content() {
        let dir = TempDir::new("secretish");
        std::fs::write(dir.0.join(POLICY_FILE), "mode = \"hunter2-not-a-mode\"\n").unwrap();
        let msg = load(&dir.0).unwrap_err().to_string();
        assert!(!msg.contains("hunter2"), "message: {msg}");
    }
}
