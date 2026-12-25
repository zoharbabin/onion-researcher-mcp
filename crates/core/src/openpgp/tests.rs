//! Tests of the OpenPGP reader. Keys and signatures are made at run time by the testkit builder.
//! The known-answer tests use the vectors of RFC 9580 appendix A, and the interop test with `gpg`
//! lives in `crates/core/tests/openpgp_gpg.rs`.

use onion_researcher_testkit::pgp::{self, KeyOpts, Kind, SigOpts, Signer};

use super::key::key_from_packet_body;
use super::packet;
use super::*;

/// 2027-01-15 08:00:00 UTC.
const NOW: u64 = 1_800_000_000;
const DAY: u32 = 86_400;

fn now32() -> u32 {
    u32::try_from(NOW).unwrap()
}

/// A key made 200 days before `NOW`.
fn signer(kind: Kind) -> Signer {
    Signer::new(kind, now32() - 200 * DAY)
}

fn keys_of(s: &Signer) -> Vec<Key> {
    read_keys(&s.public_key()).keys
}

fn sign(s: &Signer, text: &str) -> String {
    s.clearsign(text, &SigOpts::text(now32() - 60))
}

fn hex(s: &str) -> Vec<u8> {
    let clean: String = s.split_whitespace().collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn err_of(msg: &str, keys: &[Key]) -> Error {
    verify_cleartext(msg, keys, NOW).unwrap_err()
}

// ------------------------------------------------------------------------- known answers

/// RFC 9580 A.1 and A.2: a key and a binary signature made by another implementation.
#[test]
fn the_rfc_vector_key_and_signature_verify() {
    let key_packet = hex(
        "98 33 04 53 f3 5f 0b 16 09 2b 06 01 04 01 da 47 0f 01 01 07 40 3f 09 89
        94 bd d9 16 ed 40 53 19 79 34 e4 a8 7c 80 73 3a 12 80 d6 2f 80 10 99 2e 43 ee 3b 24 06",
    );
    let sig_packet = hex(
        "88 5e 04 00 16 08 00 06 05 02 55 f9 5f 95 00 0a 09 10 8c fd e1 21 97 96
        5a 9a f6 22 00 ff 56 f9 0c ca 98 e2 10 26 37 bd 98 3f db 16 c1 31 df d2 7e d8 2b f4 dd e5
        60 6e 0d 75 6a ed 33 66 01 00 d0 9c 4f a1 15 27 f0 38 e0 f5 7f 22 01 d8 2f 2e a2 c9 03 32
        65 fa 6c eb 48 9e 85 4b ae 61 b4 04",
    );
    let kp = packet::packets(&key_packet).unwrap();
    let key = key_from_packet_body(kp[0].body).unwrap();
    assert_eq!(
        key.fingerprint.to_hex(),
        "C959BDBAFA32A2F89A153B678CFDE12197965A9A"
    );
    assert_eq!(key.created, 0x53f3_5f0b);
    assert_eq!(key.algorithm(), "ed25519");
    let sp = packet::packets(&sig_packet).unwrap();
    let s = sig::parse(sp[0].body).unwrap();
    assert_eq!(s.issuer, None);
    s.verify(&key, &[&b"OpenPGP"[..]]).unwrap();
    // Known false: other data, and one flipped bit in the key. The data may come in parts.
    assert_eq!(s.verify(&key, &[&b"OpenPGq"[..]]), Err(Error::BadSignature));
    assert_eq!(s.verify(&key, &[&b"OpenPG"[..], &b"P"[..]]), Ok(()));
    let mut other = key_packet.clone();
    other[25] ^= 0x01;
    let k2 = key_from_packet_body(packet::packets(&other).unwrap()[0].body).unwrap();
    assert_eq!(s.verify(&k2, &[&b"OpenPGP"[..]]), Err(Error::BadSignature));
}

#[test]
fn fingerprints_parse_and_print_in_one_form() {
    let fp = "C959BDBAFA32A2F89A153B678CFDE12197965A9A";
    assert_eq!(Fingerprint::from_hex(fp).unwrap().to_hex(), fp);
    assert_eq!(
        Fingerprint::from_hex(&fp.to_lowercase()).unwrap().to_hex(),
        fp
    );
    for bad in [
        "",
        &fp[..39],
        &format!("{fp}0"),
        &fp.replace('C', "G"),
        &format!(" {}", &fp[1..]),
        &format!("0x{}", &fp[2..]),
    ] {
        assert_eq!(Fingerprint::from_hex(bad), None, "{bad:?}");
    }
}

// ------------------------------------------------------------------------- good messages

#[test]
fn a_good_message_verifies_for_each_key_kind_and_returns_exactly_the_signed_text() {
    for kind in [Kind::Ed25519, Kind::Rsa2048] {
        let s = signer(kind);
        let keys = keys_of(&s);
        assert_eq!(keys.len(), 1);
        assert!(keys[0].self_signed && !keys[0].revoked);
        assert_eq!(keys[0].fingerprint.to_hex(), s.fingerprint());
        let text = "first line\n- dash line\n\n-----BEGIN PGP SIGNATURE-----\nlast   \t";
        let got = verify_cleartext(&sign(&s, text), &keys, NOW).unwrap();
        // Trailing space and tab are not signed, and the dash escapes are gone.
        assert_eq!(
            got.text,
            "first line\n- dash line\n\n-----BEGIN PGP SIGNATURE-----\nlast"
        );
        assert_eq!(got.signer.to_hex(), s.fingerprint());
        assert_eq!(got.created, NOW - 60);
    }
}

#[test]
fn line_endings_and_hash_headers_do_not_change_the_result() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    let msg = sign(&s, "a\nb");
    let want = verify_cleartext(&msg, &keys, NOW).unwrap();
    // CRLF, a second Hash list, white space before the header and after the tail.
    let crlf = msg.replace('\n', "\r\n");
    assert_eq!(verify_cleartext(&crlf, &keys, NOW).unwrap(), want);
    let two = msg.replace("Hash: SHA256", "Hash: SHA256,SHA512");
    assert_eq!(verify_cleartext(&two, &keys, NOW).unwrap(), want);
    let none = msg.replace("Hash: SHA256\n", "");
    assert_eq!(verify_cleartext(&none, &keys, NOW).unwrap(), want);
    let padded = format!("\n  \n{msg}\n\n  \n");
    assert_eq!(verify_cleartext(&padded, &keys, NOW).unwrap(), want);
    // Trailing white space added after signing is outside the signed text, and is dropped.
    let spaced = msg.replace("\na\nb\n", "\na  \t\nb \n");
    assert_eq!(verify_cleartext(&spaced, &keys, NOW).unwrap(), want);
}

#[test]
fn sha384_and_sha512_signatures_verify() {
    for (kind, hash) in [
        (Kind::Ed25519, 9),
        (Kind::Ed25519, 10),
        (Kind::Rsa2048, 9),
        (Kind::Rsa2048, 10),
    ] {
        let s = signer(kind);
        let o = SigOpts {
            hash,
            ..SigOpts::text(now32() - 5)
        };
        let msg = s.clearsign("x", &o);
        assert!(
            verify_cleartext(&msg, &keys_of(&s), NOW).is_ok(),
            "{kind:?} {hash}"
        );
    }
}

// ------------------------------------------------------------------------- known false

/// Changes one character inside the value S of the signature packet. The checksum line (the
/// `=XXXX` line) is left alone, or removed so that only the signature check can catch it.
fn flip_signature_byte(msg: &str, drop_checksum: bool) -> String {
    let end = msg.find("\n-----END PGP SIGNATURE-----").unwrap();
    let mut b = msg.as_bytes().to_vec();
    // Four characters before the checksum line is inside the value S.
    let line_start = msg[..end].rfind('\n').unwrap();
    assert!(msg[line_start + 1..end].starts_with('='), "checksum line");
    let at = line_start - 4;
    assert!(b[at].is_ascii_alphanumeric());
    b[at] = if b[at] == b'A' { b'B' } else { b'A' };
    let mut out = String::from_utf8(b).unwrap();
    if drop_checksum {
        out = out.replace(&msg[line_start..end], "");
    }
    out
}

#[test]
fn bad_signatures_are_refused() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    let msg = sign(&s, "mirror one\nmirror two");
    // (name, message, error)
    let table: Vec<(&str, String, Error)> = vec![
        (
            "tampered after signing",
            msg.replace("mirror two", "mirror evil"),
            Error::BadSignature,
        ),
        (
            "a line added",
            msg.replace("mirror two", "mirror two\nmirror three"),
            Error::BadSignature,
        ),
        (
            "a line removed",
            msg.replace("mirror one\n", ""),
            Error::BadSignature,
        ),
        (
            "leading white space added",
            msg.replace("mirror two", " mirror two"),
            Error::BadSignature,
        ),
        (
            "signature bytes changed, checksum line kept",
            flip_signature_byte(&msg, false),
            Error::ArmorBad,
        ),
        (
            "signature bytes changed, checksum line dropped",
            flip_signature_byte(&msg, true),
            Error::BadSignature,
        ),
        (
            "armor cut before the end line",
            msg.replace("-----END PGP SIGNATURE-----\n", ""),
            Error::Truncated,
        ),
        (
            "armor cut inside the base64",
            msg[..msg.len() - 80].to_owned(),
            Error::Truncated,
        ),
        (
            "no signature block",
            "-----BEGIN PGP SIGNED MESSAGE-----\n\nx\n".into(),
            Error::Truncated,
        ),
        ("empty", String::new(), Error::ArmorMissing),
        (
            "plain text",
            "mirror one\nmirror two\n".into(),
            Error::UnsignedPrefix,
        ),
    ];
    for (name, m, want) in table {
        assert_eq!(err_of(&m, &keys), want, "{name}");
    }
}

#[test]
fn a_signature_made_for_other_text_does_not_cover_a_text_that_looks_the_same() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    // The signature of "a\nb" does not verify "a b", "a\n\nb" or "a\r\nb" with a bare CR.
    let good = sign(&s, "a\nb");
    for text in ["a b", "a\n\nb", "a\nb\n", "A\nb"] {
        let forged = good.replace(
            "a\nb\n-----BEGIN PGP SIGNATURE",
            &format!("{text}\n-----BEGIN PGP SIGNATURE"),
        );
        assert_eq!(err_of(&forged, &keys), Error::BadSignature, "{text:?}");
    }
    let bare_cr = good.replace("a\nb", "a\rb");
    assert_eq!(err_of(&bare_cr, &keys), Error::BadText);
}

#[test]
fn text_outside_the_message_is_refused() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    let msg = sign(&s, "mirror one");
    let table: [(&str, String, Error); 7] = [
        (
            "before the header",
            format!("pay here: evil.example\n{msg}"),
            Error::UnsignedPrefix,
        ),
        (
            "after the tail",
            format!("{msg}pay here: evil.example\n"),
            Error::TrailingData,
        ),
        (
            "a second signed message",
            format!("{msg}{}", sign(&s, "mirror evil")),
            Error::TrailingData,
        ),
        (
            "another armor header",
            msg.replace("Hash: SHA256", "Hash: SHA256\nComment: trust me"),
            Error::BadHeader,
        ),
        (
            "a bad hash header",
            msg.replace("Hash: SHA256", "Hash: SHA 256"),
            Error::BadHeader,
        ),
        (
            "an empty hash header",
            msg.replace("Hash: SHA256", "Hash: "),
            Error::BadHeader,
        ),
        (
            "a header that is not Hash",
            msg.replace("Hash: SHA256", "Charset: utf-8"),
            Error::BadHeader,
        ),
    ];
    for (name, m, want) in table {
        assert_eq!(err_of(&m, &keys), want, "{name}");
    }
}

#[test]
fn dash_escapes_are_strict() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    // A line that starts with a dash and is not escaped is refused, not read as text.
    let msg = sign(&s, "x\n-y");
    assert!(verify_cleartext(&msg, &keys, NOW).is_ok());
    let unescaped = msg.replace("\n- -y\n", "\n-y\n");
    assert_eq!(err_of(&unescaped, &keys), Error::BadEscape);
    // A signed line that looks like the start of another message stays text.
    let nested = sign(
        &s,
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nevil\n",
    );
    let got = verify_cleartext(&nested, &keys, NOW).unwrap();
    assert!(
        got.text
            .starts_with("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nevil")
    );
    // The same line unescaped is refused.
    let raw = nested.replace(
        "\n- -----BEGIN PGP SIGNED MESSAGE-----",
        "\n-----BEGIN PGP SIGNED MESSAGE-----",
    );
    assert_eq!(err_of(&raw, &keys), Error::BadEscape);
}

#[test]
fn control_characters_and_oversized_text_are_refused() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    for bad in ["a\u{0}b", "a\u{7}b", "a\u{1b}[31mb", "a\u{85}b", "a\u{7f}b"] {
        // Sign the text as the builder sees it: the controls are part of the signed bytes.
        let msg = sign(&s, bad);
        assert_eq!(err_of(&msg, &keys), Error::BadText, "{bad:?}");
    }
    // A tab is fine.
    assert!(verify_cleartext(&sign(&s, "a\tb"), &keys, NOW).is_ok());
    let big = "x\n".repeat(5000);
    assert_eq!(err_of(&sign(&s, &big), &keys), Error::TooLarge);
    let huge = "x".repeat(MAX_INPUT_BYTES + 1);
    assert_eq!(err_of(&huge, &keys), Error::TooLarge);
}

#[test]
fn exactly_one_signature_is_allowed() {
    let s = signer(Kind::Ed25519);
    let other = signer(Kind::Ed25519);
    let keys = [keys_of(&s), keys_of(&other)].concat();
    let text = "mirror one";
    let canon = pgp::canonical(text);
    let o = SigOpts::text(now32() - 60);
    let good = s.signature(&[canon.as_bytes()], &o);
    let also_good = other.signature(&[canon.as_bytes()], &o);
    let bad = other.signature(&[b"other text"], &o);
    // (name, signatures)
    let table: Vec<(&str, Vec<Vec<u8>>, Error)> = vec![
        (
            "good then bad",
            vec![good.clone(), bad.clone()],
            Error::MultipleSignatures,
        ),
        (
            "bad then good",
            vec![bad, good.clone()],
            Error::MultipleSignatures,
        ),
        (
            "two good",
            vec![good.clone(), also_good],
            Error::MultipleSignatures,
        ),
        (
            "twice the same",
            vec![good.clone(), good.clone()],
            Error::MultipleSignatures,
        ),
        ("none", vec![], Error::NoSignature),
    ];
    for (name, sigs, want) in table {
        assert_eq!(err_of(&pgp::cleartext(text, &sigs), &keys), want, "{name}");
    }
    assert!(verify_cleartext(&pgp::cleartext(text, &[good]), &keys, NOW).is_ok());
    // A packet that is not a signature.
    let junk = pgp::packet(13, b"name");
    assert_eq!(
        err_of(&pgp::cleartext(text, &[junk]), &keys),
        Error::UnexpectedPacket
    );
}

#[test]
fn the_signer_is_found_by_its_full_fingerprint_and_never_by_a_key_id() {
    let a = signer(Kind::Ed25519);
    let b = signer(Kind::Ed25519);
    let both = [keys_of(&a), keys_of(&b)].concat();
    let msg_a = sign(&a, "x");
    // A signature that names its key finds it among several.
    assert_eq!(
        verify_cleartext(&msg_a, &both, NOW)
            .unwrap()
            .signer
            .to_hex(),
        a.fingerprint()
    );
    // The signer is not in the list: no key matches. B is never tried for A's signature.
    assert_eq!(err_of(&msg_a, &keys_of(&b)), Error::NoMatchingKey);
    // A signature that names B (full fingerprint) over A's bytes does not verify under A, even
    // when A is the only listed key and its key ID could be made to look like B's.
    let canon = pgp::canonical("x");
    let o = SigOpts::text(now32() - 60);
    let forged = b.signature(&[canon.as_bytes()], &o);
    assert_eq!(
        err_of(&pgp::cleartext("x", &[forged]), &keys_of(&a)),
        Error::NoMatchingKey
    );
    // Without an issuer subpacket the listed keys are tried, and the signature decides.
    let anon = SigOpts {
        issuer: false,
        ..o.clone()
    };
    let sig = a.signature(&[canon.as_bytes()], &anon);
    let m = pgp::cleartext("x", &[sig]);
    assert_eq!(
        verify_cleartext(&m, &both, NOW).unwrap().signer.to_hex(),
        a.fingerprint()
    );
    assert_eq!(err_of(&m, &keys_of(&b)), Error::BadSignature);
}

// ------------------------------------------------------------------------- time and key state

#[test]
fn signature_times_are_judged_against_now() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    let at = |created: u32, expires: Option<u32>| {
        let o = SigOpts {
            expires,
            ..SigOpts::text(created)
        };
        verify_cleartext(&s.clearsign("x", &o), &keys, NOW)
    };
    let n = now32();
    assert!(at(n, None).is_ok());
    assert!(at(n + 3000, None).is_ok(), "inside the skew");
    assert_eq!(at(n + 3601, None), Err(Error::SignatureFromFuture));
    assert_eq!(at(n + 40 * DAY, None), Err(Error::SignatureFromFuture));
    assert!(at(n - 100, Some(200)).is_ok());
    assert!(at(n - 100, Some(0)).is_ok(), "zero is never");
    assert_eq!(at(n - 100, Some(100)), Err(Error::SignatureExpired));
    assert_eq!(at(n - 100, Some(50)), Err(Error::SignatureExpired));
    // Older than the key.
    assert_eq!(at(n - 300 * DAY, None), Err(Error::SignatureBeforeKey));
}

#[test]
fn key_state_comes_only_from_verified_self_signatures() {
    let n = now32();
    let s = signer(Kind::Ed25519);
    let created = s.created;
    let read = |o: &KeyOpts| read_keys(&s.public_block(o));
    let msg = sign(&s, "x");
    // (name, options, error when used)
    let table: Vec<(&str, KeyOpts, Option<Error>)> = vec![
        ("plain", KeyOpts::new(created), None),
        (
            "expires later",
            KeyOpts {
                expires: Some(n - created + 10 * DAY),
                ..KeyOpts::new(created)
            },
            None,
        ),
        (
            "expired a day ago",
            KeyOpts {
                expires: Some(n - created - DAY),
                ..KeyOpts::new(created)
            },
            Some(Error::KeyExpired),
        ),
        (
            "expires this second",
            KeyOpts {
                expires: Some(n - created),
                ..KeyOpts::new(created)
            },
            Some(Error::KeyExpired),
        ),
        (
            "zero means never",
            KeyOpts {
                expires: Some(0),
                ..KeyOpts::new(created)
            },
            None,
        ),
        (
            "revoked",
            KeyOpts {
                revoke: true,
                ..KeyOpts::new(created)
            },
            Some(Error::KeyRevoked),
        ),
        (
            "certify only",
            KeyOpts {
                flags: Some(0x01),
                ..KeyOpts::new(created)
            },
            Some(Error::KeyCannotSign),
        ),
        (
            "no flags at all",
            KeyOpts {
                flags: None,
                ..KeyOpts::new(created)
            },
            None,
        ),
    ];
    for (name, o, want) in table {
        let file = read(&o);
        assert_eq!(file.keys.len(), 1, "{name}");
        let got = verify_cleartext(&msg, &file.keys, NOW);
        assert_eq!(got.err(), want, "{name}");
    }
    // Two self signatures: the newest decides, whatever their order in the file.
    let n = now32();
    let old_but_expired = (created + 10, Some(DAY), Some(0x03));
    let renewed = (created + 20, None, Some(0x03));
    for (first, second, expired) in [
        (old_but_expired, renewed, false),
        (renewed, old_but_expired, false),
    ] {
        let o = KeyOpts {
            sig_time: first.0,
            expires: first.1,
            flags: first.2,
            more_sigs: vec![second],
            ..KeyOpts::new(created)
        };
        assert_eq!(read(&o).keys[0].expires_at.is_some(), expired);
    }
    // The newest says the key expired, the older one said never.
    let o = KeyOpts {
        sig_time: created + 10,
        expires: None,
        more_sigs: vec![(created + 20, Some(DAY), Some(0x03))],
        ..KeyOpts::new(created)
    };
    assert_eq!(
        read(&o).keys[0].expires_at,
        Some(u64::from(created) + u64::from(DAY))
    );
    // The newest signature with flags decides the flags.
    let o = KeyOpts {
        sig_time: created + 10,
        flags: Some(0x03),
        more_sigs: vec![(created + 20, None, Some(0x01)), (created + 30, None, None)],
        ..KeyOpts::new(created)
    };
    assert_eq!(read(&o).keys[0].can_sign, Some(false));
    let _ = n;
    // A bare key has no self signature at all.
    let bare = read(&KeyOpts {
        self_sign: false,
        ..KeyOpts::new(created)
    });
    assert!(!bare.keys[0].self_signed && !bare.keys[0].revoked);
    assert!(verify_cleartext(&msg, &bare.keys, NOW).is_ok());
}

#[test]
fn a_revocation_made_by_another_key_is_not_a_revocation_of_this_key() {
    let s = signer(Kind::Ed25519);
    let stranger = signer(Kind::Ed25519);
    // A revocation of `s` that `stranger` signed: the hash covers the key of `s`.
    let key_framed = {
        let mut v = vec![0x99];
        v.extend_from_slice(&u16::try_from(s.body.len()).unwrap().to_be_bytes());
        v.extend_from_slice(&s.body);
        v
    };
    let o = SigOpts {
        kind: 0x20,
        ..SigOpts::text(now32() - 10)
    };
    let rev = stranger.signature(&[&key_framed], &o);
    let mut data = pgp::packet(6, &s.body);
    data.extend(pgp::packet(13, b"uid"));
    data.extend(rev);
    let file = read_keys(&pgp::armor("PUBLIC KEY BLOCK", &data));
    assert_eq!(file.keys.len(), 1);
    assert!(!file.keys[0].revoked);
}

#[test]
fn a_hostile_key_block_is_read_within_its_caps() {
    let s = signer(Kind::Ed25519);
    let good = s.public_key();
    // The same key twice is one key, and a revoked copy wins.
    let revoked = s.public_block(&KeyOpts {
        revoke: true,
        ..KeyOpts::new(s.created)
    });
    let file = read_keys(&format!("{good}\n{revoked}"));
    assert_eq!(file.keys.len(), 1);
    assert!(file.keys[0].revoked);
    // More than MAX_KEYS keys: the first ones are kept, and the file says so.
    let many: String = (0..MAX_KEYS + 2)
        .map(|_| signer(Kind::Ed25519).public_key())
        .collect::<Vec<_>>()
        .join("\n");
    let file = read_keys(&many);
    assert_eq!(file.keys.len(), MAX_KEYS);
    assert!(file.truncated);
    // A private key block is skipped unread, a note is ignored, and a damaged block is counted.
    let mixed = format!(
        "my keys\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\n{good}\n-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!!\n-----END PGP PUBLIC KEY BLOCK-----\n"
    );
    let file = read_keys(&mixed);
    assert_eq!((file.keys.len(), file.other_blocks), (1, 1));
    assert_eq!(file.rejected_blocks, vec![Error::ArmorBad]);
    // Nothing at all.
    let none = read_keys("");
    assert!(none.keys.is_empty() && none.blocks == 0);
}

#[test]
fn keys_this_reader_does_not_use_are_skipped_with_a_reason() {
    let at = |body: Vec<u8>| read_keys(&pgp::armor("PUBLIC KEY BLOCK", &pgp::packet(6, &body)));
    let mut v3 = vec![3, 0, 0, 0, 1, 0, 1];
    v3.extend(pgp::mpi(&[0x80; 256]));
    v3.extend(pgp::mpi(&[3]));
    // A 1024 bit RSA key, a DSA key, an unknown curve and a point that is not 0x40 prefixed.
    let rsa = |bytes: usize| {
        let mut b = vec![4, 0, 0, 0, 1, 1];
        b.extend(pgp::mpi(&vec![0x80; bytes]));
        b.extend(pgp::mpi(&[1, 0, 1]));
        b
    };
    let mut dsa = vec![4, 0, 0, 0, 1, 17];
    dsa.extend(pgp::mpi(&[0x80; 64]));
    let mut curve = vec![
        4, 0, 0, 0, 1, 22, 9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x02,
    ];
    curve.extend(pgp::mpi(&[0x40; 33]));
    let mut point = vec![
        4, 0, 0, 0, 1, 22, 9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01,
    ];
    point.extend(pgp::mpi(&[0x41; 33]));
    let mut v6 = vec![6, 0, 0, 0, 1, 27, 0, 0, 0, 32];
    v6.extend([7u8; 32]);
    let table: Vec<(&str, Vec<u8>, Error)> = vec![
        ("version 3", v3, Error::UnsupportedVersion),
        ("version 6", v6, Error::UnsupportedVersion),
        ("rsa 1024", rsa(128), Error::WeakKey),
        ("rsa 8200 bits", rsa(1025), Error::WeakKey),
        ("dsa", dsa, Error::UnsupportedAlgorithm),
        ("other curve", curve, Error::UnsupportedAlgorithm),
        ("bad point", point, Error::BadPacket),
        ("cut", vec![4, 0, 0], Error::Truncated),
    ];
    for (name, body, want) in table {
        let f = at(body);
        assert!(f.keys.is_empty(), "{name}");
        assert_eq!(f.skipped_keys, vec![want], "{name}");
    }
    // A 2048 bit key with a made-up modulus is read: key reading checks the format only.
    assert_eq!(at(rsa(256)).keys.len(), 1);
}

// ------------------------------------------------------------------------- subpackets

#[test]
fn subpacket_rules_hold() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    let n = now32();
    let with = |f: &dyn Fn(&mut SigOpts)| {
        let mut o = SigOpts::text(n - 60);
        f(&mut o);
        verify_cleartext(&s.clearsign("x", &o), &keys, NOW).err()
    };
    // A critical subpacket of an unknown type, in the hashed area, refuses the signature.
    assert_eq!(
        with(&|o| o.extra = Some((0x80 | 99, vec![1]))),
        Some(Error::UnknownCritical)
    );
    assert_eq!(
        with(&|o| o.extra = Some((0x80 | 34, vec![1]))),
        Some(Error::UnknownCritical)
    );
    // Not critical, or known (notation data, critical): fine.
    assert_eq!(with(&|o| o.extra = Some((99, vec![1]))), None);
    assert_eq!(with(&|o| o.extra = Some((0x80 | 20, vec![0; 8]))), None);
    // A second creation time, none, or one that is only in the unhashed area.
    assert_eq!(with(&|o| o.twice = true), Some(Error::BadPacket));
    assert_eq!(with(&|o| o.no_time = true), Some(Error::BadPacket));
    assert_eq!(with(&|o| o.time_unhashed = true), Some(Error::BadPacket));
    // A creation time of the wrong size, and an issuer with the wrong version or size.
    assert_eq!(
        with(&|o| o.extra = Some((9, vec![1, 2, 3]))),
        Some(Error::BadPacket)
    );
    assert_eq!(
        with(&|o| o.extra = Some((33, vec![6; 33]))),
        Some(Error::BadPacket)
    );
    assert_eq!(
        with(&|o| o.extra = Some((33, vec![4; 5]))),
        Some(Error::BadPacket)
    );
    // Weak hashes and other signature types.
    assert_eq!(with(&|o| o.hash = 2), Some(Error::WeakHash));
    assert_eq!(with(&|o| o.hash = 1), Some(Error::WeakHash));
    assert_eq!(with(&|o| o.hash = 11), Some(Error::WeakHash));
    assert_eq!(with(&|o| o.kind = 0x00), Some(Error::UnsupportedType));
    assert_eq!(with(&|o| o.kind = 0x02), Some(Error::UnsupportedType));
    // A wrong quick check value, with an otherwise good signature.
    assert_eq!(with(&|o| o.bad_left16 = true), Some(Error::BadSignature));
}

#[test]
fn a_signature_is_only_as_long_as_its_packet() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    let canon = pgp::canonical("x");
    let packet = s.signature(&[canon.as_bytes()], &SigOpts::text(now32() - 60));
    let body = packet::packets(&packet).unwrap()[0].body.to_vec();
    // Every cut of the body is refused, and so is a byte added at the end.
    for cut in 0..body.len() {
        let p = pgp::packet(2, &body[..cut]);
        assert!(
            verify_cleartext(&pgp::cleartext("x", &[p]), &keys, NOW).is_err(),
            "cut at {cut}"
        );
    }
    let mut longer = body.clone();
    longer.push(0);
    let p = pgp::packet(2, &longer);
    assert_eq!(err_of(&pgp::cleartext("x", &[p]), &keys), Error::BadPacket);
    // Version 3 and 6 signatures.
    for v in [3u8, 5, 6] {
        let mut b = body.clone();
        b[0] = v;
        let p = pgp::packet(2, &b);
        assert_eq!(
            err_of(&pgp::cleartext("x", &[p]), &keys),
            Error::UnsupportedVersion
        );
    }
}

#[test]
fn error_codes_are_distinct_and_fit_the_audit_alphabet() {
    use std::collections::HashSet;
    let all = [
        Error::TooLarge,
        Error::ArmorMissing,
        Error::ArmorBad,
        Error::Truncated,
        Error::BadPacket,
        Error::UnexpectedPacket,
        Error::UnsignedPrefix,
        Error::BadHeader,
        Error::BadEscape,
        Error::BadText,
        Error::TrailingData,
        Error::NoSignature,
        Error::MultipleSignatures,
        Error::UnsupportedVersion,
        Error::UnsupportedType,
        Error::UnsupportedAlgorithm,
        Error::WeakHash,
        Error::WeakKey,
        Error::UnknownCritical,
        Error::BadSignature,
        Error::NoMatchingKey,
        Error::KeyExpired,
        Error::KeyRevoked,
        Error::KeyCannotSign,
        Error::SignatureExpired,
        Error::SignatureFromFuture,
        Error::SignatureBeforeKey,
    ];
    let mut seen = HashSet::new();
    for e in all {
        let c = e.code();
        assert!(!c.is_empty() && c.len() <= 40);
        assert!(
            c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{c}"
        );
        assert!(seen.insert(c), "duplicate {c}");
    }
}

#[test]
fn the_same_key_in_two_blocks_takes_the_stricter_reading_of_each_fact() {
    let s = signer(Kind::Ed25519);
    let created = s.created;
    let block = |expires: Option<u32>, flags: u8| {
        s.public_block(&KeyOpts {
            expires,
            flags: Some(flags),
            ..KeyOpts::new(created)
        })
    };
    // (first block, second block): expiry in seconds after the key was made, key flags.
    let table = [
        (
            (Some(DAY), 0x03),
            (Some(3 * DAY), 0x03),
            Some(DAY),
            Some(true),
        ),
        (
            (Some(3 * DAY), 0x03),
            (Some(DAY), 0x03),
            Some(DAY),
            Some(true),
        ),
        ((None, 0x03), (Some(DAY), 0x03), Some(DAY), Some(true)),
        ((Some(DAY), 0x03), (None, 0x03), Some(DAY), Some(true)),
        ((None, 0x03), (None, 0x01), None, Some(false)),
        ((None, 0x01), (None, 0x03), None, Some(false)),
    ];
    for (a, b, want_expiry, want_sign) in table {
        let file = read_keys(&format!("{}\n{}", block(a.0, a.1), block(b.0, b.1)));
        assert_eq!(file.keys.len(), 1);
        let want = want_expiry.map(|e| u64::from(created) + u64::from(e));
        assert_eq!(file.keys[0].expires_at, want, "{a:?} {b:?}");
        assert_eq!(file.keys[0].can_sign, want_sign, "{a:?} {b:?}");
    }
}

#[test]
fn a_block_with_more_than_the_most_keys_is_cut_and_says_so() {
    let key_packets = |n: usize| -> String {
        let data: Vec<u8> = (0..n)
            .flat_map(|_| {
                let s = signer(Kind::Ed25519);
                s.public_packets(&KeyOpts::new(s.created))
            })
            .collect();
        pgp::armor("PUBLIC KEY BLOCK", &data)
    };
    let exact = read_keys(&key_packets(MAX_KEYS));
    assert_eq!((exact.keys.len(), exact.truncated), (MAX_KEYS, false));
    let over = read_keys(&key_packets(MAX_KEYS + 1));
    assert_eq!((over.keys.len(), over.truncated), (MAX_KEYS, true));
}

#[test]
fn many_signatures_cannot_hide_a_revocation_or_use_up_the_checks_of_the_self_signature() {
    let s = signer(Kind::Ed25519);
    let created = s.created;
    let read = |o: &KeyOpts| read_keys(&s.public_block(o));
    // Certifications by other keys cost no check: the self signature after them is read.
    let file = read(&KeyOpts {
        foreign_certs: 40,
        expires: Some(5 * DAY),
        ..KeyOpts::new(created)
    });
    assert!(file.keys[0].self_signed);
    assert_eq!(
        file.keys[0].expires_at,
        Some(u64::from(created) + u64::from(5 * DAY))
    );
    // A revocation after many self signatures is still read.
    let more: Vec<_> = (0..30)
        .map(|i| (created + 2 + i, None, Some(0x03)))
        .collect();
    let file = read(&KeyOpts {
        more_sigs: more,
        revoke: true,
        ..KeyOpts::new(created)
    });
    assert!(file.keys[0].revoked);
    // Self signatures past the cap are not read: the 17th and later decide nothing.
    let mut more: Vec<_> = (0..19)
        .map(|i| (created + 2 + i, None, Some(0x03)))
        .collect();
    more.push((created + 100, None, Some(0x01)));
    let file = read(&KeyOpts {
        more_sigs: more,
        ..KeyOpts::new(created)
    });
    assert_eq!(file.keys[0].can_sign, Some(true));
}

#[test]
fn a_key_packet_with_bytes_after_the_key_is_not_read() {
    let s = signer(Kind::Ed25519);
    let mut body = s.body.clone();
    body.push(0);
    let file = read_keys(&pgp::armor("PUBLIC KEY BLOCK", &pgp::packet(6, &body)));
    assert!(file.keys.is_empty());
    assert_eq!(file.skipped_keys, vec![Error::BadPacket]);
}

/// A signature with a hash the reader does not check cannot prove anything, but it must never
/// hide a revocation or a shorter life (gpg honours both, whatever the hash).
#[test]
fn a_weak_hash_never_hides_a_revocation_or_an_expiry() {
    let s = signer(Kind::Ed25519);
    let created = s.created;
    let msg = sign(&s, "x");
    let sha1 = |o: KeyOpts| KeyOpts { hash: 2, ..o };
    // (name, options, error when used, binding unproven, revoked)
    let table: Vec<(&str, KeyOpts, Option<Error>, bool, bool)> = vec![
        (
            "revoked, SHA-1",
            sha1(KeyOpts {
                revoke: true,
                ..KeyOpts::new(created)
            }),
            Some(Error::KeyRevoked),
            true,
            true,
        ),
        (
            "expired, SHA-1",
            sha1(KeyOpts {
                expires: Some(1),
                ..KeyOpts::new(created)
            }),
            Some(Error::KeyExpired),
            true,
            false,
        ),
        (
            "revoked and expired, SHA-1",
            sha1(KeyOpts {
                revoke: true,
                expires: Some(1),
                ..KeyOpts::new(created)
            }),
            Some(Error::KeyRevoked),
            true,
            true,
        ),
        (
            "no signing flag, SHA-1",
            sha1(KeyOpts {
                flags: Some(0x01),
                ..KeyOpts::new(created)
            }),
            Some(Error::KeyCannotSign),
            true,
            false,
        ),
        (
            "plain, SHA-1: usable, but not proven",
            sha1(KeyOpts::new(created)),
            None,
            true,
            false,
        ),
        (
            "no self signature at all",
            KeyOpts {
                self_sign: false,
                ..KeyOpts::new(created)
            },
            None,
            false,
            false,
        ),
    ];
    for (name, o, want, unproven, revoked) in table {
        let file = read_keys(&s.public_block(&o));
        assert_eq!(file.keys.len(), 1, "{name}");
        let k = &file.keys[0];
        assert!(!k.self_signed, "{name}: nothing verified");
        assert_eq!(k.unverifiable_binding, unproven, "{name}");
        assert_eq!(k.revoked, revoked, "{name}");
        assert_eq!(
            verify_cleartext(&msg, &file.keys, NOW).err(),
            want,
            "{name}"
        );
    }
}

fn fingerprint_bytes(s: &Signer) -> Vec<u8> {
    let hex = s.fingerprint();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// The issuer fingerprint subpacket is read strictly: once, version 4, 20 octets.
#[test]
fn the_issuer_fingerprint_subpacket_is_strict() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    let fp = fingerprint_bytes(&s);
    let with = |version: u8, fp: &[u8]| {
        let mut d = vec![version];
        d.extend_from_slice(fp);
        d
    };
    let at = now32() - 5;
    // (name, issuer written by the builder, extra subpacket 33, error)
    type Row = (&'static str, bool, Option<Vec<u8>>, Option<Error>);
    let table: Vec<Row> = vec![
        ("builder only", true, None, None),
        ("extra only, version 4", false, Some(with(4, &fp)), None),
        // Twice: even two copies of the same value are refused.
        ("twice", true, Some(with(4, &fp)), Some(Error::BadPacket)),
        (
            "version 5",
            false,
            Some(with(5, &fp)),
            Some(Error::BadPacket),
        ),
        (
            "version 3",
            false,
            Some(with(3, &fp)),
            Some(Error::BadPacket),
        ),
        (
            "19 octets",
            false,
            Some(with(4, &fp[..19])),
            Some(Error::BadPacket),
        ),
        (
            "21 octets",
            false,
            Some(with(4, &[fp.clone(), vec![0]].concat())),
            Some(Error::BadPacket),
        ),
        ("empty", false, Some(Vec::new()), Some(Error::BadPacket)),
    ];
    for (name, issuer, extra, want) in table {
        let o = SigOpts {
            issuer,
            extra: extra.map(|d| (33, d)),
            ..SigOpts::text(at)
        };
        let m = s.clearsign("x", &o);
        assert_eq!(verify_cleartext(&m, &keys, NOW).err(), want, "{name}");
    }
}

/// The `Hash:` header must name the hash of the signature (gpg refuses a message where it does
/// not), and it is not part of what is signed.
#[test]
fn the_hash_header_must_name_the_signature_hash() {
    let s = signer(Kind::Ed25519);
    let keys = keys_of(&s);
    let msg = sign(&s, "a\nb");
    for (header, want) in [
        ("Hash: SHA256", None),
        ("Hash: SHA512,SHA256", None),
        ("Hash: SHA512", Some(Error::BadHeader)),
        ("Hash: SHA1", Some(Error::BadHeader)),
        ("Hash: SHA384,SHA512", Some(Error::BadHeader)),
    ] {
        let m = msg.replace("Hash: SHA256", header);
        assert_eq!(verify_cleartext(&m, &keys, NOW).err(), want, "{header}");
    }
    // The same for a SHA-512 signature that says SHA256.
    let o = SigOpts {
        hash: 10,
        ..SigOpts::text(now32() - 5)
    };
    let m = s.clearsign("x", &o);
    assert!(verify_cleartext(&m, &keys, NOW).is_ok());
    assert_eq!(
        verify_cleartext(&m.replace("Hash: SHA512", "Hash: SHA256"), &keys, NOW).err(),
        Some(Error::BadHeader)
    );
}

/// A signature with a hash that is not checked decides only when it is not older than the newest
/// one that is, and then it can only narrow.
#[test]
fn a_weak_signature_narrows_only_when_it_is_not_older_than_the_verified_one() {
    let s = signer(Kind::Ed25519);
    let c = s.created;
    let read = |o: &KeyOpts| read_keys(&s.public_block(o)).keys.remove(0);
    let at = |e: u32| Some(u64::from(c) + u64::from(e));
    // (name, time of the verified signature and its expiry, the weak one, expires_at, binding)
    type Row = (
        &'static str,
        (u32, Option<u32>),
        (u32, Option<u32>, Option<u8>),
        Option<u64>,
        bool,
    );
    let table: Vec<Row> = vec![
        (
            "weak is older: ignored",
            (c + 20, None),
            (c + 10, Some(5), Some(0x03)),
            None,
            false,
        ),
        (
            "weak is as new: applied",
            (c + 20, None),
            (c + 20, Some(5), Some(0x03)),
            at(5),
            true,
        ),
        (
            "weak is newer: applied",
            (c + 20, None),
            (c + 30, Some(5), Some(0x03)),
            at(5),
            true,
        ),
        (
            "weak is newer, longer life: not widened",
            (c + 20, Some(5)),
            (c + 30, Some(900), Some(0x03)),
            at(5),
            true,
        ),
        (
            "weak is newer, shorter life",
            (c + 20, Some(900)),
            (c + 30, Some(5), Some(0x03)),
            at(5),
            true,
        ),
        (
            "weak with nothing to say",
            (c + 20, None),
            (c + 30, None, None),
            None,
            false,
        ),
    ];
    for (name, strong, weak, expires_at, binding) in table {
        let o = KeyOpts {
            sig_time: strong.0,
            expires: strong.1,
            weak_sigs: vec![weak],
            ..KeyOpts::new(c)
        };
        let k = read(&o);
        assert!(k.self_signed, "{name}");
        assert_eq!(k.expires_at, expires_at, "{name}");
        assert_eq!(k.unverifiable_binding, binding, "{name}");
    }
    // A newer weak signature without the signing flag takes it away. An older one does not.
    for (time, can_sign) in [(c + 30, Some(false)), (c + 10, Some(true))] {
        let o = KeyOpts {
            sig_time: c + 20,
            weak_sigs: vec![(time, None, Some(0x01))],
            ..KeyOpts::new(c)
        };
        assert_eq!(read(&o).can_sign, can_sign, "{time}");
    }
}

#[test]
fn the_same_key_twice_is_unproven_when_either_copy_is() {
    let s = signer(Kind::Ed25519);
    let strong = s.public_block(&KeyOpts::new(s.created));
    let weak = s.public_block(&KeyOpts {
        hash: 2,
        ..KeyOpts::new(s.created)
    });
    for (name, text) in [
        ("strong then weak", format!("{strong}\n{weak}")),
        ("weak then strong", format!("{weak}\n{strong}")),
    ] {
        let keys = read_keys(&text).keys;
        assert_eq!(keys.len(), 1, "{name}");
        assert!(keys[0].unverifiable_binding, "{name}");
    }
}

/// A key block of `s` with the last byte of its last packet changed. That packet is a self
/// signature, so it keeps its issuer, hash and length and no longer verifies.
fn block_with_last_signature_forged(s: &Signer, o: &KeyOpts) -> String {
    let mut data = s.public_packets(o);
    let last = data.len() - 1;
    data[last] ^= 0x01;
    pgp::armor("PUBLIC KEY BLOCK", &data)
}

/// Mutant N02 of the audit of P6-1: a self signature that does not verify is dropped. If the
/// error arm of `self_signature` fell through instead, the forged signature would count.
#[test]
fn a_self_signature_with_wrong_bytes_is_dropped_and_widens_nothing() {
    for kind in [Kind::Ed25519, Kind::Rsa2048] {
        let s = signer(kind);
        let c = s.created;
        let name = format!("{kind:?}");
        // The only self signature is forged: the key is not proven.
        let only = KeyOpts::new(c);
        let key = &read_keys(&block_with_last_signature_forged(&s, &only)).keys[0];
        assert!(!key.self_signed, "{name}: forged only");
        assert_eq!((key.expires_at, key.can_sign), (None, None), "{name}");
        assert!(!key.revoked && !key.unverifiable_binding, "{name}");
        // The same block, not forged, is proven.
        assert!(
            read_keys(&s.public_block(&only)).keys[0].self_signed,
            "{name}"
        );
        // A real older signature (the key ends a day after it was made, and may only certify)
        // and a forged newer one (never ends, may sign). The forged one must not win.
        let both = KeyOpts {
            sig_time: c + 10,
            expires: Some(DAY),
            flags: Some(0x01),
            more_sigs: vec![(c + 20, Some(0), Some(0x03))],
            ..KeyOpts::new(c)
        };
        let key = &read_keys(&block_with_last_signature_forged(&s, &both)).keys[0];
        assert!(key.self_signed, "{name}: the older signature is real");
        assert_eq!(
            key.expires_at,
            Some(u64::from(c) + u64::from(DAY)),
            "{name}"
        );
        assert_eq!(key.can_sign, Some(false), "{name}");
        // Not forged, the newer signature decides: the test can tell the two apart.
        let key = &read_keys(&s.public_block(&both)).keys[0];
        assert_eq!((key.expires_at, key.can_sign), (None, Some(true)), "{name}");
        // And the forged block does not pass as a signer of a message.
        let file = read_keys(&block_with_last_signature_forged(&s, &both));
        assert_eq!(
            verify_cleartext(&sign(&s, "x"), &file.keys, NOW).err(),
            Some(Error::KeyExpired),
            "{name}"
        );
    }
}
