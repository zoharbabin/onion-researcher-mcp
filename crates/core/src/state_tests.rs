use super::*;
use std::collections::BTreeSet;

// Test key bytes come from arithmetic, never from pasted literals.
fn bytes<const N: usize>(seed: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::try_from(i % 251)
            .unwrap()
            .wrapping_mul(37)
            .wrapping_add(seed);
    }
    out
}

fn id(s: &str) -> Id {
    Id::new(s).unwrap()
}

fn keys_for(seed: u8, salt_seed: u8, name: &str) -> EngagementKeys {
    EngagementKeys::derive(
        &RootKey::from_bytes(bytes(seed)),
        &Salt::from_bytes(bytes(salt_seed)),
        &id(name),
    )
    .unwrap()
}

fn keys() -> EngagementKeys {
    keys_for(1, 2, "eng-a")
}

/// `n` records with distinct payloads. Entropy differs per record unless `fixed` is set.
fn log_with(keys: &EngagementKeys, n: u64, fixed: bool) -> (Vec<String>, Head) {
    let mut app = Appender::new(Head::EMPTY);
    let lines = (0..n)
        .map(|i| {
            let entropy = if fixed {
                [7; ENTROPY_LEN]
            } else {
                bytes(u8::try_from(i % 200).unwrap())
            };
            app.seal(keys, entropy, format!("payload-{i}").as_bytes())
                .unwrap()
        })
        .collect();
    (lines, app.head())
}

fn refs(lines: &[String]) -> Vec<&str> {
    lines.iter().map(String::as_str).collect()
}

fn raw(line: &str) -> Vec<u8> {
    decode(line).unwrap()
}

fn err_of(r: Result<(Head, Vec<Record>), StateError>) -> StateError {
    r.unwrap_err()
}

#[test]
fn records_round_trip_and_the_head_matches_the_appender() {
    let k = keys();
    let (lines, head) = log_with(&k, 5, false);
    let (read, records) = open(&k, refs(&lines), None).unwrap();
    assert_eq!(read, head);
    assert_eq!(read.count, 5);
    for (i, r) in records.iter().enumerate() {
        assert_eq!(r.seq, u64::try_from(i).unwrap());
        assert_eq!(r.payload, format!("payload-{i}").into_bytes());
    }
    assert_eq!(verify_chain(refs(&lines), None).unwrap(), head);
}

#[test]
fn an_empty_log_is_the_empty_head() {
    let k = keys();
    let (head, records) = open(&k, [], None).unwrap();
    assert_eq!(head, Head::EMPTY);
    assert!(records.is_empty());
}

#[test]
fn the_record_layout_is_pinned() {
    let k = keys();
    let mut app = Appender::new(Head::EMPTY);
    let line = app.seal(&k, [9; ENTROPY_LEN], b"abc").unwrap();
    let b = raw(&line);
    assert_eq!(b.len(), HEADER_LEN + 3 + TAG_LEN);
    assert_eq!(b[0], VERSION);
    assert_eq!(&b[1..9], &0u64.to_be_bytes());
    assert_eq!(&b[9..41], &[0u8; 32]);
    assert_eq!(&b[41..57], &[9u8; 16]);
    assert!(
        line.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    let second = app.seal(&k, [9; ENTROPY_LEN], b"abc").unwrap();
    assert_eq!(&raw(&second)[9..41], Digest::sha256(&b).as_bytes());
}

#[test]
fn a_flipped_bit_in_any_field_of_any_record_is_caught_at_that_record() {
    let k = keys();
    let (lines, _) = log_with(&k, 3, false);
    for (n, line) in lines.iter().enumerate() {
        let original = raw(line);
        for byte in 0..original.len() {
            for bit in 0..8 {
                let mut changed = original.clone();
                changed[byte] ^= 1 << bit;
                let mut tampered = lines.clone();
                tampered[n] = hex_encode(&changed);
                let e = err_of(open(&k, refs(&tampered), None));
                assert_eq!(
                    e.record,
                    Some(u64::try_from(n).unwrap()),
                    "byte {byte} bit {bit}"
                );
            }
        }
    }
}

#[test]
fn flipped_bits_have_typed_causes() {
    let k = keys();
    let (lines, _) = log_with(&k, 2, false);
    let cases = [
        (0usize, ErrorKind::BadVersion),
        (8, ErrorKind::OutOfSequence),
        (1, ErrorKind::OutOfSequence),
        (40, ErrorKind::BrokenChain),
        (45, ErrorKind::Authentication),
        (HEADER_LEN + 1, ErrorKind::Authentication),
    ];
    for (byte, kind) in cases {
        let mut b = raw(&lines[1]);
        b[byte] ^= 0x01;
        let mut t = lines.clone();
        t[1] = hex_encode(&b);
        assert_eq!(err_of(open(&k, refs(&t), None)).kind, kind, "byte {byte}");
    }
}

#[test]
fn a_changed_bit_in_the_chain_fields_is_seen_without_a_key() {
    let k = keys();
    let (lines, _) = log_with(&k, 3, false);
    // A tag or entropy change needs the key. Chain fields do not.
    for byte in 0..HEADER_LEN - ENTROPY_LEN {
        let mut b = raw(&lines[1]);
        b[byte] ^= 0x10;
        let mut t = lines.clone();
        t[1] = hex_encode(&b);
        assert!(verify_chain(refs(&t), None).is_err(), "byte {byte}");
    }
    // A change in the ciphertext of a record that another record follows breaks the next `prev`.
    let mut b = raw(&lines[0]);
    b[HEADER_LEN] ^= 1;
    let mut t = lines.clone();
    t[0] = hex_encode(&b);
    let e = verify_chain(refs(&t), None).unwrap_err();
    assert_eq!((e.kind, e.record), (ErrorKind::BrokenChain, Some(1)));
}

#[test]
fn text_that_is_not_lowercase_hex_is_malformed() {
    let k = keys();
    let (lines, _) = log_with(&k, 1, false);
    let upper = lines[0].to_uppercase();
    let odd = format!("{}0", lines[0]);
    let spaced = format!(" {}", lines[0]);
    let nl = format!("{}\n", lines[0]);
    for bad in [
        "",
        "zz",
        "00",
        upper.as_str(),
        odd.as_str(),
        spaced.as_str(),
        nl.as_str(),
    ] {
        let e = err_of(open(&k, [bad], None));
        assert_eq!(
            (e.kind, e.record),
            (ErrorKind::Malformed, Some(0)),
            "{bad:?}"
        );
    }
}

#[test]
fn a_cut_in_the_middle_of_a_record_is_an_error_at_that_record() {
    let k = keys();
    let (lines, _) = log_with(&k, 3, false);
    let last = &lines[2];
    for cut in 0..last.len() {
        let mut t: Vec<&str> = refs(&lines[..2]);
        t.push(&last[..cut]);
        let e = err_of(open(&k, t, None));
        assert_eq!(e.record, Some(2), "cut {cut}");
    }
}

#[test]
fn a_cut_at_a_record_boundary_needs_the_anchor() {
    let k = keys();
    let (lines, head) = log_with(&k, 4, false);
    let short = &lines[..2];
    // Without an anchor the shorter log is a valid log. That is the stated limit.
    let (h, _) = open(&k, refs(short), None).unwrap();
    assert_eq!(h.count, 2);
    let e = err_of(open(&k, refs(short), Some(&head)));
    assert_eq!(e.kind, ErrorKind::BehindAnchor);
    assert_eq!(
        verify_chain(refs(short), Some(&head)).unwrap_err().kind,
        ErrorKind::BehindAnchor
    );
    assert_eq!(
        err_of(open(&k, [], Some(&head))).kind,
        ErrorKind::BehindAnchor
    );
}

#[test]
fn removing_or_swapping_records_is_out_of_sequence() {
    let k = keys();
    let (lines, _) = log_with(&k, 4, false);
    let mut first_gone = lines.clone();
    first_gone.remove(0);
    let mut middle_gone = lines.clone();
    middle_gone.remove(1);
    let mut swapped = lines.clone();
    swapped.swap(1, 2);
    for (t, at) in [(first_gone, 0), (middle_gone, 1), (swapped, 1)] {
        let e = err_of(open(&k, refs(&t), None));
        assert_eq!((e.kind, e.record), (ErrorKind::OutOfSequence, Some(at)));
    }
}

#[test]
fn a_record_moved_to_another_engagement_fails_the_tag_even_under_the_same_root_and_salt() {
    let a = keys_for(1, 2, "eng-a");
    let b = keys_for(1, 2, "eng-b");
    let (la, _) = log_with(&a, 2, false);
    let (lb, _) = log_with(&b, 2, false);
    // A's first record placed first in B's log, B's other record after it.
    let moved = [la[0].clone(), lb[1].clone()];
    let e = err_of(open(&b, refs(&moved), None));
    assert_eq!((e.kind, e.record), (ErrorKind::Authentication, Some(0)));
    // The whole of A's log read as B's.
    assert_eq!(
        err_of(open(&b, refs(&la), None)).kind,
        ErrorKind::Authentication
    );
    // The keyless chain check cannot see it. A reader that wants the content always has a key.
    assert!(verify_chain(refs(&la), None).is_ok());
}

#[test]
fn a_wrong_key_fails_the_first_record() {
    let (lines, _) = log_with(&keys_for(1, 2, "eng-a"), 3, false);
    for other in [keys_for(9, 2, "eng-a"), keys_for(1, 9, "eng-a")] {
        let e = err_of(open(&other, refs(&lines), None));
        assert_eq!((e.kind, e.record), (ErrorKind::Authentication, Some(0)));
    }
}

#[test]
fn a_replayed_record_is_out_of_sequence() {
    let k = keys();
    let (lines, _) = log_with(&k, 3, false);
    for from in 0..3 {
        let mut t = lines.clone();
        t.push(lines[from].clone());
        let e = err_of(open(&k, refs(&t), None));
        assert_eq!(
            (e.kind, e.record),
            (ErrorKind::OutOfSequence, Some(3)),
            "replay {from}"
        );
    }
}

#[test]
fn an_older_valid_version_of_the_last_record_or_log_is_caught_by_the_anchor() {
    let k = keys();
    let (lines, head) = log_with(&k, 3, false);
    // Another valid record 2 with the same `prev`: sealed by a writer that resumed from record 1.
    let mid = open(&k, refs(&lines[..2]), None).unwrap().0;
    let mut app = Appender::new(mid);
    let rival = app.seal(&k, [200; ENTROPY_LEN], b"other").unwrap();
    let forked = [lines[0].clone(), lines[1].clone(), rival];
    assert!(open(&k, refs(&forked), None).is_ok());
    assert_eq!(
        err_of(open(&k, refs(&forked), Some(&head))).kind,
        ErrorKind::AnchorMismatch
    );
    // A whole older copy with fewer records.
    assert_eq!(
        err_of(open(&k, refs(&lines[..1]), Some(&head))).kind,
        ErrorKind::BehindAnchor
    );
    // An anchor from the middle of a log that has since grown still holds.
    assert!(open(&k, refs(&lines), Some(&mid)).is_ok());
    assert!(open(&k, refs(&lines), Some(&head)).is_ok());
    // An anchor of another history fails at its count, in the middle of the log too.
    let wrong = Head {
        count: 2,
        hash: Digest::sha256(b"x"),
    };
    assert_eq!(
        err_of(open(&k, refs(&lines), Some(&wrong))).kind,
        ErrorKind::AnchorMismatch
    );
}

#[test]
fn no_two_records_share_a_nonce_even_with_the_same_entropy() {
    let k = keys();
    let (lines, _) = log_with(&k, 1000, true);
    let nonces: BTreeSet<Vec<u8>> = lines
        .iter()
        .map(|l| {
            let b = raw(l);
            // seq || entropy, taken from the record fields.
            let mut n = b[1..9].to_vec();
            n.extend_from_slice(&b[41..57]);
            n
        })
        .collect();
    assert_eq!(nonces.len(), 1000);
    // The cipher gets exactly those bytes.
    for (i, l) in lines.iter().enumerate() {
        let b = raw(l);
        let n = nonce_for(u64::try_from(i).unwrap(), &[7; ENTROPY_LEN]);
        assert_eq!(&n[..8], &b[1..9]);
        assert_eq!(&n[8..], &b[41..57]);
    }
    assert_ne!(nonce_for(1, &[0; 16]), nonce_for(0, &[1; 16]));
}

#[test]
fn the_sequence_number_only_goes_up_and_a_failed_seal_changes_nothing() {
    let k = keys();
    let mut app = Appender::new(Head::EMPTY);
    app.seal(&k, [1; 16], b"a").unwrap();
    let before = app.head();
    let too_big = vec![0u8; MAX_PAYLOAD + 1];
    let e = app.seal(&k, [2; 16], &too_big).unwrap_err();
    assert_eq!(e.kind, ErrorKind::PayloadTooLarge);
    assert_eq!(app.head(), before);
    assert!(app.seal(&k, [2; 16], &vec![0u8; MAX_PAYLOAD]).is_ok());
    assert_eq!(app.head().count, before.count + 1);
    let mut last = Appender::new(Head {
        count: u64::MAX,
        hash: Digest::GENESIS,
    });
    assert_eq!(
        last.seal(&k, [3; 16], b"x").unwrap_err().kind,
        ErrorKind::SeqExhausted
    );
    assert_eq!(last.head().count, u64::MAX);
}

#[test]
fn empty_payloads_work() {
    let k = keys();
    let mut app = Appender::new(Head::EMPTY);
    let line = app.seal(&k, [4; 16], b"").unwrap();
    let (_, records) = open(&k, [line.as_str()], None).unwrap();
    assert!(records[0].payload.is_empty());
}

#[test]
fn keys_depend_on_root_salt_engagement_and_domain() {
    let base = keys_for(1, 2, "eng-a");
    let h = |k: &EngagementKeys| k.keyed_hash("item", b"data");
    assert_eq!(h(&base), h(&keys_for(1, 2, "eng-a")));
    for other in [
        keys_for(8, 2, "eng-a"),
        keys_for(1, 8, "eng-a"),
        keys_for(1, 2, "eng-b"),
    ] {
        assert_ne!(h(&base), h(&other));
    }
    assert_ne!(
        base.keyed_hash("item", b"data"),
        base.keyed_hash("field", b"data")
    );
    assert_ne!(
        base.keyed_hash("item", b"data"),
        base.keyed_hash("item", b"datb")
    );
    // "ab" + "c" must not equal "a" + "bc".
    assert_ne!(base.keyed_hash("ab", b"c"), base.keyed_hash("a", b"bc"));
}

#[test]
fn keyed_hash_cannot_be_confused_by_a_zero_byte_in_the_domain_or_data() {
    let k = keys();
    assert_ne!(k.keyed_hash("a\0b", b"c"), k.keyed_hash("a", b"b\0c"));
    assert_ne!(k.keyed_hash("a", b"\0"), k.keyed_hash("a\0", b""));
}

#[test]
fn keyed_hash_is_hmac_under_the_hash_key_and_not_the_cipher_key() {
    let k = keys();
    let mut msg = 4u64.to_be_bytes().to_vec();
    msg.extend_from_slice(b"itemdata");
    assert_eq!(
        k.keyed_hash("item", b"data")[..],
        hmac_sha256(&k.hash, &msg)[..16]
    );
    assert_ne!(
        k.keyed_hash("item", b"data")[..],
        hmac_sha256(&k.aead, &msg)[..16]
    );
}

#[test]
fn the_hash_key_is_not_the_cipher_key() {
    let k = keys();
    assert_ne!(k.aead.as_slice(), k.hash.as_slice());
    assert_ne!(
        k.aead.as_slice(),
        RootKey::from_bytes(bytes(1)).0.as_slice()
    );
}

#[test]
fn root_key_text_is_strict() {
    let good = "ab".repeat(32);
    assert!(RootKey::from_hex(&good).is_ok());
    assert!(RootKey::from_hex(&format!("{good}\n")).is_ok());
    let bad = [
        String::new(),
        "ab".repeat(31),
        "ab".repeat(33),
        "AB".repeat(32),
        format!("{good}\n\n"),
        format!("{good}\r\n"),
        format!(" {good}"),
        "zz".repeat(32),
    ];
    for b in &bad {
        assert_eq!(
            RootKey::from_hex(b).unwrap_err().kind,
            ErrorKind::BadKey,
            "{b:?}"
        );
    }
}

#[test]
fn debug_output_never_shows_key_material_or_payloads() {
    let root = RootKey::from_bytes([0xab; 32]);
    let salt = Salt::from_bytes([0xcd; 32]);
    let k = EngagementKeys::derive(&root, &salt, &id("eng-a")).unwrap();
    let rec = Record {
        seq: 1,
        payload: b"secret-payload".to_vec(),
    };
    // The exact text, so a derived `Debug` (a numeric dump of the bytes) fails too.
    let text = format!("{root:?} {salt:?} {k:?} {rec:?}");
    assert_eq!(
        text,
        "RootKey(..) Salt(..) EngagementKeys(..) Record(seq 1, 14 bytes)"
    );
}

#[test]
fn garbage_never_panics() {
    let k = keys();
    let (lines, _) = log_with(&k, 2, false);
    let mut seed = 12345u64;
    let mut next = || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed >> 33
    };
    let alphabet = ["0", "1", "a", "f", "g", "é", " "];
    for _ in 0..2000 {
        let len = usize::try_from(next() % 400).unwrap();
        let line: String = (0..len)
            .map(|_| alphabet[usize::try_from(next() % 7).unwrap()])
            .collect();
        assert!(open(&k, [line.as_str()], None).is_err());
    }
    // Every cut of a valid record, as bytes and as text.
    let first = raw(&lines[0]);
    for cut in 0..first.len() {
        let t = hex_encode(&first[..cut]);
        assert!(open(&k, [t.as_str()], None).is_err(), "cut {cut}");
    }
}

#[test]
fn the_associated_data_binds_engagement_version_position_and_previous_hash() {
    let a = keys_for(1, 2, "eng-a");
    let b = keys_for(1, 2, "eng-b");
    let p = Digest::sha256(b"p");
    let base = a.aad(1, &p);
    assert_ne!(base, b.aad(1, &p));
    assert_ne!(base, a.aad(2, &p));
    assert_ne!(base, a.aad(1, &Digest::sha256(b"q")));
    // The exact layout: label, id length, id, version, seq, prev.
    let mut expected = AAD_LABEL.to_vec();
    expected.push(5);
    expected.extend_from_slice(b"eng-a");
    expected.push(VERSION);
    expected.extend_from_slice(&1u64.to_be_bytes());
    expected.extend_from_slice(p.as_bytes());
    assert_eq!(base, expected);
}

#[test]
fn the_sealed_line_length_is_known_before_the_seal() {
    let keys = keys();
    let mut app = Appender::new(Head::EMPTY);
    for len in [0, 1, 2, 1000, MAX_PAYLOAD - 1, MAX_PAYLOAD] {
        let line = app.seal(&keys, bytes(1), &vec![7u8; len]).unwrap();
        assert_eq!(line.len(), sealed_line_len(len), "len={len}");
    }
}
