#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Interop of the OpenPGP reader with GnuPG (plan 13.1, task P6-1).
//!
//! The reader and the test builder are both written from RFC 9580, so they could share a
//! mistake. `gpg` is the independent party: it makes keys and signatures that the reader must
//! accept, and it checks the keys and signatures of the builder. Every key is made in a throwaway
//! home directory in this run. Nothing is stored. No network, no keyserver.
//!
//! Without `gpg` on the path the tests print a line and pass, unless the environment variable
//! `CI` is set: the CI image has `gpg`, and a skipped interop test there is an error.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use onion_researcher_core::openpgp::{Error, read_keys, verify_cleartext};
use onion_researcher_testkit::pgp::{Kind, SigOpts, Signer};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A throwaway `GNUPGHOME`. It is short, because gpg puts a socket in it.
struct Gpg {
    home: PathBuf,
}

impl Gpg {
    fn new() -> Option<Self> {
        let ok = Command::new("gpg")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            assert!(
                std::env::var_os("CI").is_none(),
                "gpg is required for the interop tests in CI"
            );
            eprintln!("gpg is not installed: interop test skipped");
            return None;
        }
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let home = PathBuf::from(format!("/tmp/og{}-{n}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Some(Self { home })
    }

    fn run(&self, args: &[&str], stdin: Option<&str>) -> String {
        let out = self.run_raw(args, stdin);
        assert!(
            out.status.success(),
            "gpg {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn run_raw(&self, args: &[&str], stdin: Option<&str>) -> std::process::Output {
        use std::io::Write;
        let mut child = Command::new("gpg")
            .env("GNUPGHOME", &self.home)
            .args([
                "--batch",
                "--no-tty",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
            ])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(s) = stdin {
            child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
        } else {
            drop(child.stdin.take());
        }
        child.wait_with_output().unwrap()
    }

    /// The `--status-fd` lines gpg gives for a message, whatever its exit code.
    fn verify_status(&self, msg: &str) -> String {
        let path = write(&self.home, "status-msg.asc", msg);
        let out = self.run_raw(
            &["--status-fd", "1", "--verify", path.to_str().unwrap()],
            None,
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// A key. `algo` and `usage` are as `--quick-generate-key` takes them. Returns the fingerprint.
    fn generate(&self, algo: &str, usage: &str, expire: &str, faked_time: Option<&str>) -> String {
        self.generate_with(&[], algo, usage, expire, faked_time)
    }

    fn generate_with(
        &self,
        extra: &[&str],
        algo: &str,
        usage: &str,
        expire: &str,
        faked_time: Option<&str>,
    ) -> String {
        let mut args = extra.to_vec();
        if let Some(t) = faked_time {
            args.extend(["--faked-system-time", t]);
        }
        args.extend([
            "--quick-generate-key",
            "Interop Test <interop@example.invalid>",
            algo,
            usage,
            expire,
        ]);
        self.run(&args, None);
        let list = self.run(&["--list-keys", "--with-colons", "--fingerprint"], None);
        // The fingerprint line of the newest primary key is the last `fpr` that follows a `pub`.
        let mut fpr = String::new();
        let mut after_pub = false;
        for line in list.lines() {
            if line.starts_with("pub:") {
                after_pub = true;
            } else if line.starts_with("sub:") {
                after_pub = false;
            } else if after_pub && line.starts_with("fpr:") {
                fpr = line.split(':').nth(9).unwrap().to_owned();
                after_pub = false;
            }
        }
        fpr
    }

    fn export(&self, fpr: &str) -> String {
        self.run(&["--armor", "--export", fpr], None)
    }

    fn clearsign(&self, fpr: &str, text: &str, extra: &[&str], faked_time: Option<&str>) -> String {
        let mut args = vec![];
        if let Some(t) = faked_time {
            args.extend(["--faked-system-time", t]);
        }
        args.extend(["--local-user", fpr, "--clearsign"]);
        args.extend(extra);
        self.run(&args, Some(text))
    }
}

impl Drop for Gpg {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .args([
                "--homedir",
                &self.home.to_string_lossy(),
                "--kill",
                "gpg-agent",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const TEXT: &str = "http://example.invalid/mirror\n- a dash line\n\ntrailing white space   \t\n-----BEGIN PGP SIGNATURE-----\nunicode: \u{e9}\u{4e2d}\n";

/// What `gpg --clearsign` signs for `TEXT`: the text without the last line ending, and without
/// trailing space and tab.
fn expected_text() -> String {
    TEXT.trim_end_matches('\n')
        .split('\n')
        .map(|l| l.trim_end_matches([' ', '\t']))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn messages_signed_by_gpg_verify_for_each_key_kind_and_hash() {
    let Some(gpg) = Gpg::new() else { return };
    for (algo, hashes) in [
        ("ed25519", &["SHA256", "SHA384", "SHA512"][..]),
        ("rsa3072", &["SHA256", "SHA512"][..]),
    ] {
        let fpr = gpg.generate(algo, "sign", "never", None);
        let keys = read_keys(&gpg.export(&fpr));
        assert_eq!(keys.keys.len(), 1, "{algo}");
        let key = &keys.keys[0];
        assert_eq!(key.fingerprint.to_hex(), fpr, "{algo}");
        assert!(key.self_signed && !key.revoked, "{algo}");
        assert_eq!(key.expires_at, None, "{algo}");
        assert_eq!(key.can_sign, Some(true), "{algo}");
        assert_eq!(
            key.algorithm(),
            if algo == "ed25519" { "ed25519" } else { "rsa" }
        );
        for hash in hashes {
            let msg = gpg.clearsign(&fpr, TEXT, &["--digest-algo", hash], None);
            let got = verify_cleartext(&msg, &keys.keys, now()).unwrap();
            assert_eq!(got.text, expected_text(), "{algo} {hash}");
            assert_eq!(got.signer.to_hex(), fpr);
            // Known false: one letter changed.
            let forged = msg.replace("a dash line", "a dash lime");
            assert_eq!(
                verify_cleartext(&forged, &keys.keys, now()).unwrap_err(),
                Error::BadSignature,
                "{algo} {hash}"
            );
        }
    }
}

#[test]
fn gpg_accepts_what_the_test_builder_makes() {
    let Some(gpg) = Gpg::new() else { return };
    for kind in [Kind::Ed25519, Kind::Rsa2048] {
        let created = u32::try_from(now()).unwrap() - 3600;
        let s = Signer::new(kind, created);
        gpg.run(&["--import"], Some(&s.public_key()));
        let list = gpg.run(&["--list-keys", "--with-colons", "--fingerprint"], None);
        assert!(
            list.contains(&s.fingerprint()),
            "{kind:?}: gpg reads another fingerprint"
        );
        let msg = s.clearsign(TEXT.trim_end_matches('\n'), &SigOpts::text(created + 60));
        let path = write(&gpg.home, "msg.asc", &msg);
        let out = gpg.run(
            &["--status-fd", "1", "--verify", path.to_str().unwrap()],
            None,
        );
        assert!(
            out.contains("GOODSIG") || out.contains("[GNUPG:] GOODSIG"),
            "{kind:?}: {out}"
        );
        assert!(out.contains(&s.fingerprint()), "{kind:?}: {out}");
    }
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p
}

#[test]
fn a_key_that_gpg_made_expired_is_refused() {
    let Some(gpg) = Gpg::new() else { return };
    // Made and used in 2020 with a one year life: expired now.
    let fpr = gpg.generate("ed25519", "sign", "1y", Some("20200101T000000"));
    let keys = read_keys(&gpg.export(&fpr)).keys;
    assert_eq!(keys.len(), 1);
    let created = keys[0].created;
    assert_eq!(keys[0].expires_at, Some(u64::from(created) + 365 * 86_400));
    let msg = gpg.clearsign(&fpr, "x", &[], Some("20200301T000000"));
    assert_eq!(
        verify_cleartext(&msg, &keys, now()).unwrap_err(),
        Error::KeyExpired
    );
    // The same message checked in the year it was made, when the key was alive.
    let then = 1_583_020_800; // 2020-03-01
    assert!(verify_cleartext(&msg, &keys, then + 3600).is_ok());
    // And before the key existed, the signature is from the future.
    assert_eq!(
        verify_cleartext(&msg, &keys, 1_500_000_000).unwrap_err(),
        Error::SignatureFromFuture
    );
}

#[test]
fn a_key_that_gpg_revoked_is_refused() {
    let Some(gpg) = Gpg::new() else { return };
    let fpr = gpg.generate("ed25519", "sign", "never", None);
    let before = read_keys(&gpg.export(&fpr)).keys;
    let msg = gpg.clearsign(&fpr, "x", &[], None);
    assert!(verify_cleartext(&msg, &before, now()).is_ok());
    // gpg stores a revocation certificate when it makes a key. A colon in front of the armor
    // line stops an accidental import: remove it, then import.
    let file = gpg.home.join("openpgp-revocs.d").join(format!("{fpr}.rev"));
    let rev: String = std::fs::read_to_string(file)
        .unwrap()
        .lines()
        .map(|l| l.strip_prefix(':').unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n");
    gpg.run(&["--import"], Some(&rev));
    let after = read_keys(&gpg.export(&fpr)).keys;
    assert_eq!(after.len(), 1);
    assert!(after[0].revoked);
    assert_eq!(
        verify_cleartext(&msg, &after, now()).unwrap_err(),
        Error::KeyRevoked
    );
}

#[test]
fn a_message_signed_by_a_subkey_is_not_accepted_for_the_primary_key() {
    let Some(gpg) = Gpg::new() else { return };
    let fpr = gpg.generate("ed25519", "cert", "never", None);
    gpg.run(&["--quick-add-key", &fpr, "ed25519", "sign", "never"], None);
    let keys = read_keys(&gpg.export(&fpr)).keys;
    assert_eq!(keys.len(), 1);
    // The primary key may only certify.
    assert_eq!(keys[0].can_sign, Some(false));
    let msg = gpg.clearsign(&fpr, "x", &[], None);
    assert_eq!(
        verify_cleartext(&msg, &keys, now()).unwrap_err(),
        Error::NoMatchingKey
    );
}

/// The stored revocation certificate of a key, ready to import (gpg puts a colon in front of
/// the armor line so that nobody imports it by accident).
fn stored_revocation(gpg: &Gpg, fpr: &str) -> String {
    let file = gpg.home.join("openpgp-revocs.d").join(format!("{fpr}.rev"));
    std::fs::read_to_string(file)
        .unwrap()
        .lines()
        .map(|l| l.strip_prefix(':').unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A revocation or an expiry made with SHA-1 is honoured by gpg. The reader cannot check a SHA-1
/// signature, so it must still apply what narrows trust, and must not call the key proven.
#[test]
fn a_sha1_revocation_or_expiry_is_honoured_as_gpg_honours_it() {
    let Some(gpg) = Gpg::new() else { return };
    let sha1 = ["--cert-digest-algo", "SHA1"];
    // Made in 2020 with a one year life, self signatures and revocation both by SHA-1.
    let fpr = gpg.generate_with(&sha1, "ed25519", "sign", "1y", Some("20200101T000000"));
    let msg = gpg.clearsign(&fpr, "x", &[], Some("20200301T000000"));
    let rev = stored_revocation(&gpg, &fpr);
    let packets = gpg.run(&["--list-packets"], Some(&rev));
    assert!(
        packets.contains("digest algo 2"),
        "the revocation is not SHA-1: {packets}"
    );

    // Expired, not revoked yet.
    let keys = read_keys(&gpg.export(&fpr)).keys;
    assert_eq!(keys.len(), 1);
    assert!(!keys[0].self_signed, "the self signatures are SHA-1");
    assert!(keys[0].unverifiable_binding);
    assert!(!keys[0].revoked);
    assert_eq!(
        keys[0].expires_at,
        Some(u64::from(keys[0].created) + 365 * 86_400)
    );
    assert_eq!(
        verify_cleartext(&msg, &keys, now()).unwrap_err(),
        Error::KeyExpired
    );
    let status = gpg.verify_status(&msg);
    assert!(status.contains("EXPKEYSIG"), "{status}");

    // Revoked as well. gpg names the expiry in the signature line and the revocation next to it.
    gpg.run(&["--import"], Some(&rev));
    let keys = read_keys(&gpg.export(&fpr)).keys;
    assert!(keys[0].revoked);
    assert!(!keys[0].self_signed);
    assert_eq!(
        verify_cleartext(&msg, &keys, now()).unwrap_err(),
        Error::KeyRevoked
    );
    let status = gpg.verify_status(&msg);
    assert!(status.contains("KEYREVOKED"), "{status}");
    assert!(!status.contains("GOODSIG"), "{status}");
}

#[test]
fn a_sha1_revocation_of_a_key_that_does_not_expire_is_honoured() {
    let Some(gpg) = Gpg::new() else { return };
    let fpr = gpg.generate_with(
        &["--cert-digest-algo", "SHA1"],
        "ed25519",
        "sign",
        "never",
        None,
    );
    let msg = gpg.clearsign(&fpr, "x", &[], None);
    let before = read_keys(&gpg.export(&fpr)).keys;
    assert!(verify_cleartext(&msg, &before, now()).is_ok());
    gpg.run(&["--import"], Some(&stored_revocation(&gpg, &fpr)));
    let keys = read_keys(&gpg.export(&fpr)).keys;
    assert!(keys[0].revoked);
    assert!(!keys[0].self_signed);
    assert_eq!(
        verify_cleartext(&msg, &keys, now()).unwrap_err(),
        Error::KeyRevoked
    );
    let status = gpg.verify_status(&msg);
    assert!(status.contains("REVKEYSIG"), "{status}");
}

#[test]
fn a_key_with_sha1_self_signatures_only_is_usable_but_not_proven() {
    let Some(gpg) = Gpg::new() else { return };
    let fpr = gpg.generate_with(
        &["--cert-digest-algo", "SHA1"],
        "ed25519",
        "sign",
        "never",
        None,
    );
    let keys = read_keys(&gpg.export(&fpr)).keys;
    assert_eq!(keys.len(), 1);
    assert!(!keys[0].self_signed);
    assert!(keys[0].unverifiable_binding);
    let msg = gpg.clearsign(&fpr, "x", &[], None);
    assert!(verify_cleartext(&msg, &keys, now()).is_ok());
    assert!(gpg.verify_status(&msg).contains("GOODSIG"));
}

/// The CRC-24 line and the `Hash:` header are checked by gpg, and by the reader.
#[test]
fn a_bad_checksum_line_or_hash_header_is_refused_by_both() {
    let Some(gpg) = Gpg::new() else { return };
    let fpr = gpg.generate("ed25519", "sign", "never", None);
    let keys = read_keys(&gpg.export(&fpr)).keys;
    let msg = gpg.clearsign(&fpr, "x", &[], None);
    assert!(verify_cleartext(&msg, &keys, now()).is_ok());
    // The hash named in the header is not the hash of the signature.
    let other = if msg.contains("Hash: SHA512") {
        msg.replace("Hash: SHA512", "Hash: SHA256")
    } else {
        msg.replace("Hash: SHA256", "Hash: SHA512")
    };
    assert_eq!(
        verify_cleartext(&other, &keys, now()).unwrap_err(),
        Error::BadHeader
    );
    assert!(!gpg.verify_status(&other).contains("GOODSIG"));
    // A wrong checksum in the armor of the signature.
    let lines: Vec<String> = msg
        .lines()
        .map(|l| {
            if l.len() == 5 && l.starts_with('=') {
                let last = if l.ends_with('A') { 'B' } else { 'A' };
                format!("{}{last}", &l[..4])
            } else {
                l.to_owned()
            }
        })
        .collect();
    let bad = lines.join("\n") + "\n";
    assert_ne!(bad, msg, "gpg wrote no checksum line");
    assert_eq!(
        verify_cleartext(&bad, &keys, now()).unwrap_err(),
        Error::ArmorBad
    );
    assert!(!gpg.verify_status(&bad).contains("GOODSIG"));
}
