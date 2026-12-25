//! STIX identifiers: `type--uuid`, with a UUID of version 5 (RFC 4122, SHA-1 of the namespace and
//! a name). The same name gives the same id, so the same trail gives the same bundle.
//!
//! SHA-1 is here because RFC 4122 fixes it for version 5. It names objects. It protects nothing.
//! The tree has no SHA-1 crate and a new crate needs the rule 12 process, so the 40 lines are
//! written out and held by known answers (RFC 3174 and the Python `uuid` module).

/// The namespace of every id this server makes. A fixed random (version 4) UUID, never changed:
/// a change would give every object a new id.
const NAMESPACE: [u8; 16] = [
    0x49, 0x61, 0xda, 0xf9, 0x73, 0xac, 0x45, 0xf3, 0x82, 0x32, 0x75, 0xaf, 0x2a, 0x01, 0x16, 0xc9,
];

pub(super) fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&(u64::try_from(data.len()).unwrap_or(u64::MAX) * 8).to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (slot, word) in w.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (slot, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *slot = word.to_be_bytes();
    }
    out
}

/// UUID version 5 of `name` in `namespace`, as the 36 character text form.
pub(super) fn uuid5_in(namespace: &[u8; 16], name: &str) -> String {
    let mut input = namespace.to_vec();
    input.extend_from_slice(name.as_bytes());
    let digest = sha1(&input);
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// `type--uuid` for the object named `name` of this server.
pub(super) fn stix_id(kind: &str, name: &str) -> String {
    format!("{kind}--{}", uuid5_in(&NAMESPACE, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(d: [u8; 20]) -> String {
        d.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha1_known_answers() {
        // RFC 3174 and the sizes around the padding edges (55, 56 and 64 bytes), computed with
        // Python hashlib.
        for (input, want) in [
            ("", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
        ] {
            assert_eq!(hex(sha1(input.as_bytes())), want, "{input}");
        }
        for (n, want) in [
            (55usize, "c1c8bbdc22796e28c0e15163d20899b65621d65a"),
            (56, "c2db330f6083854c99d4b5bfb6e8f29f201be699"),
            (64, "0098ba824b5c16427bd7a1122a5a442a25ec644d"),
            (1000, "291e9a6c66994949b57ba5e650361e98fc36b1ba"),
        ] {
            assert_eq!(hex(sha1(&vec![b'a'; n])), want, "{n} bytes");
        }
    }

    #[test]
    fn uuid5_matches_the_python_uuid_module() {
        // uuid.uuid5(uuid.NAMESPACE_DNS, "python.org")
        let dns = [
            0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4,
            0x30, 0xc8,
        ];
        assert_eq!(
            uuid5_in(&dns, "python.org"),
            "886313e1-3b8a-5372-9b90-0c9aee199e5d"
        );
    }

    #[test]
    fn the_namespace_is_the_fixed_one() {
        // uuid.uuid5(uuid.UUID("4961daf9-73ac-45f3-8232-75af2a0116c9"), name), from Python.
        assert_eq!(
            stix_id("note", "x"),
            "note--86a7b702-11bf-5cfe-8079-e6b3570faf44"
        );
        assert_eq!(
            stix_id("identity", "identity"),
            "identity--47644d06-82d3-5724-9442-312006b4b2f9"
        );
    }

    #[test]
    fn an_id_has_the_stix_shape_and_depends_on_the_name() {
        let a = stix_id("note", "x");
        assert!(a.starts_with("note--"));
        assert_eq!(a, stix_id("note", "x"));
        assert_ne!(a, stix_id("note", "y"));
        assert_eq!(&a[6 + 14..6 + 15], "5", "version nibble");
        assert!(
            matches!(&a[6 + 19..6 + 20], "8" | "9" | "a" | "b"),
            "variant"
        );
    }
}
