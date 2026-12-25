//! Checksum checks for crypto addresses. Each takes one ASCII word and says whether it is
//! not a candidate at all, a candidate that fails, or a candidate that passes.
//!
//! All loops are bounded by the word length, which the caller limits to 95 bytes.

use sha2::{Digest as _, Sha256};
use sha3::Keccak256;

/// Outcome for one word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// The word does not have the shape of this kind. Not counted.
    Skip,
    /// The shape fits and the check fails.
    Invalid,
    Valid,
}

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const NOT_B58: u8 = 0xff;

const B58_TABLE: [u8; 256] = {
    let mut t = [NOT_B58; 256];
    let mut i = 0;
    while i < B58.len() {
        t[B58[i] as usize] = i as u8;
        i += 1;
    }
    t
};

fn b58(c: u8) -> Option<u8> {
    match B58_TABLE.get(usize::from(c)) {
        Some(&d) if d != NOT_B58 => Some(d),
        _ => None,
    }
}

fn all_base58(word: &[u8]) -> bool {
    word.iter().all(|&c| b58(c).is_some())
}

fn sha256d(data: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(data)).into()
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

// ---------------------------------------------------------------------------------------------
// Bitcoin, legacy (base58check)
// ---------------------------------------------------------------------------------------------

/// P2PKH (`1...`, version 0) and P2SH (`3...`, version 5): 25 bytes, double SHA-256 checksum.
///
/// Bad shapes and bad checksums both return `Skip` or `Invalid`. The caller does not count
/// `Invalid` here: any 26 to 35 character ID that starts with `1` or `3` has the shape.
pub(super) fn bitcoin_legacy(word: &[u8]) -> Verdict {
    let (Some(&first), 26..=35) = (word.first(), word.len()) else {
        return Verdict::Skip;
    };
    let version = match first {
        b'1' => 0x00,
        b'3' => 0x05,
        _ => return Verdict::Skip,
    };
    if !all_base58(word) {
        return Verdict::Skip;
    }
    let mut out = [0u8; 25];
    for &c in word {
        let Some(d) = b58(c) else {
            return Verdict::Skip;
        };
        let mut carry = u32::from(d);
        for byte in out.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return Verdict::Invalid;
        }
    }
    let ones = word.iter().take_while(|&&c| c == b'1').count();
    let zeros = out.iter().take_while(|&&b| b == 0).count();
    if out[0] != version || ones != zeros {
        return Verdict::Invalid;
    }
    let sum = sha256d(&out[..21]);
    if sum[..4] == out[21..] {
        Verdict::Valid
    } else {
        Verdict::Invalid
    }
}

// ---------------------------------------------------------------------------------------------
// Bitcoin, segwit (bech32 and bech32m, BIP 173 and BIP 350), mainnet `bc` only
// ---------------------------------------------------------------------------------------------

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn bech32_value(c: u8) -> Option<u8> {
    let c = c.to_ascii_lowercase();
    BECH32_CHARSET.iter().position(|&x| x == c).map(|p| p as u8)
}

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// `bc1...`: witness version 0 uses bech32 with a 20 or 32 byte program. Versions 1 to 16 use
/// bech32m with a 2 to 40 byte program. Mixed case is invalid.
pub(super) fn bitcoin_bech32(word: &[u8]) -> Verdict {
    if !(14..=74).contains(&word.len()) || !word[..3].eq_ignore_ascii_case(b"bc1") {
        return Verdict::Skip;
    }
    let mut data = Vec::with_capacity(word.len() - 3);
    for &c in &word[3..] {
        match bech32_value(c) {
            Some(v) => data.push(v),
            None => return Verdict::Skip,
        }
    }
    let lower = word.iter().any(u8::is_ascii_lowercase);
    let upper = word.iter().any(u8::is_ascii_uppercase);
    if lower && upper {
        return Verdict::Invalid;
    }
    // hrp "bc" expanded: high bits, a zero, low bits.
    let hrp = [3u8, 3, 0, 2, 3];
    let sum = polymod(hrp.iter().copied().chain(data.iter().copied()));
    let (Some(&version), Some(body)) = (data.first(), data.get(1..data.len() - 6)) else {
        return Verdict::Invalid;
    };
    let expected = if version == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    if version > 16 || sum != expected {
        return Verdict::Invalid;
    }
    let Some(program_len) = program_len(body) else {
        return Verdict::Invalid;
    };
    let ok = if version == 0 {
        program_len == 20 || program_len == 32
    } else {
        (2..=40).contains(&program_len)
    };
    if ok { Verdict::Valid } else { Verdict::Invalid }
}

/// Length in bytes after converting 5-bit groups to 8-bit groups, or `None` when the leftover
/// bits are 5 or more, or not zero.
fn program_len(groups: &[u8]) -> Option<usize> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut bytes = 0usize;
    for &g in groups {
        acc = ((acc << 5) | u32::from(g)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes += 1;
        }
    }
    (bits < 5 && (acc & ((1 << bits) - 1)) == 0).then_some(bytes)
}

// ---------------------------------------------------------------------------------------------
// Ethereum
// ---------------------------------------------------------------------------------------------

/// `0x` and 40 hex characters. Returns the verdict and whether a checksum was present and
/// verified. Mixed case carries an EIP-55 checksum. All lower or all upper case carries none.
pub(super) fn ethereum(word: &[u8]) -> (Verdict, bool) {
    let hex = match word {
        [b'0', b'x' | b'X', rest @ ..] if rest.len() == 40 => rest,
        _ => return (Verdict::Skip, false),
    };
    if !hex.iter().all(u8::is_ascii_hexdigit) {
        return (Verdict::Skip, false);
    }
    let lower = hex.iter().any(u8::is_ascii_lowercase);
    let upper = hex.iter().any(u8::is_ascii_uppercase);
    if !(lower && upper) {
        return (Verdict::Valid, false);
    }
    let lowered = hex.to_ascii_lowercase();
    let hash = keccak256(&lowered);
    let ok = hex.iter().enumerate().all(|(i, &c)| {
        if !c.is_ascii_alphabetic() {
            return true;
        }
        let byte = hash.get(i / 2).copied().unwrap_or(0);
        let nibble = if i % 2 == 0 { byte >> 4 } else { byte & 0x0f };
        c.is_ascii_uppercase() == (nibble >= 8)
    });
    (if ok { Verdict::Valid } else { Verdict::Invalid }, true)
}

// ---------------------------------------------------------------------------------------------
// Monero, standard and sub-addresses on the main network
// ---------------------------------------------------------------------------------------------

const XMR_LEN: usize = 95;
const XMR_STANDARD: u8 = 18;
const XMR_SUBADDRESS: u8 = 42;

/// 95 base58 characters in blocks of 11 (8 bytes) and a final block of 7 (5 bytes). That is
/// 69 bytes: network byte, two 32-byte keys, and the first 4 bytes of Keccak-256 over the first
/// 65. The keys are not checked to be curve points.
pub(super) fn monero(word: &[u8]) -> Verdict {
    if word.len() != XMR_LEN || !matches!(word.first(), Some(b'4' | b'8')) || !all_base58(word) {
        return Verdict::Skip;
    }
    let mut bytes = Vec::with_capacity(69);
    for chunk in word.chunks(11) {
        let size = if chunk.len() == 11 { 8 } else { 5 };
        let mut acc: u128 = 0;
        for &c in chunk {
            acc = acc * 58 + u128::from(b58(c).unwrap_or(0));
        }
        if acc >> (8 * size) != 0 {
            return Verdict::Invalid;
        }
        let be = acc.to_be_bytes();
        bytes.extend_from_slice(&be[be.len() - size..]);
    }
    if !matches!(bytes.first(), Some(&XMR_STANDARD | &XMR_SUBADDRESS)) {
        return Verdict::Invalid;
    }
    let sum = keccak256(&bytes[..65]);
    if sum[..4] == bytes[65..] {
        Verdict::Valid
    } else {
        Verdict::Invalid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(f: fn(&[u8]) -> Verdict, s: &str) -> Verdict {
        f(s.as_bytes())
    }

    #[test]
    fn keccak_is_not_sha3() {
        // Keccak-256 of the empty string, the well known value (SHA3-256 differs).
        let h = keccak256(b"");
        assert_eq!(
            h[..4],
            [0xc5, 0xd2, 0x46, 0x01],
            "keccak256 of empty input must start c5d24601"
        );
    }

    #[test]
    fn bitcoin_legacy_table() {
        use Verdict::*;
        let cases: &[(&str, Verdict)] = &[
            // Valid: genesis P2PKH, wiki P2SH, wiki P2PKH.
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", Valid),
            ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", Valid),
            ("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", Valid),
            // Known false: last char changed.
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", Invalid),
            ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLz", Invalid),
            // One character dropped and appended.
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf", Invalid),
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNaa", Invalid),
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNaaa", Skip),
            // Wrong first character.
            ("2A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", Skip),
            // Characters outside base58: 0, O, I, l.
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN0", Skip),
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNl", Skip),
            // Too short and empty.
            ("1A1zP1eP5QGefi2DMPTfTL5SL", Skip),
            ("", Skip),
            // Version 5 body under a `1` prefix is a different leading-zero count.
            ("1J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", Invalid),
        ];
        for (s, want) in cases {
            assert_eq!(v(bitcoin_legacy, s), *want, "{s}");
        }
    }

    #[test]
    fn bech32_table() {
        use Verdict::*;
        let cases: &[(&str, Verdict)] = &[
            // BIP 173 valid.
            ("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", Valid),
            ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", Valid),
            (
                "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
                Valid,
            ),
            // BIP 350 valid (bech32m, version 1 and 16).
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                Valid,
            ),
            ("BC1SW50QGDZ25J", Valid),
            ("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", Valid),
            // BIP 173 invalid: bad checksum, mixed case, version 1 with bech32 checksum,
            // program too short, too long, wrong v0 length, nonzero padding.
            ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", Invalid),
            ("Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", Invalid),
            ("BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2", Invalid),
            ("bc1rw5uspcuh", Skip),
            (
                "bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90",
                Skip,
            ),
            ("BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", Invalid),
            ("bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du", Invalid),
            // BIP 350 invalid: version 1 with bech32 constant.
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
                Invalid,
            ),
            // Testnet prefix and a wrong hrp are not mainnet candidates.
            ("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", Skip),
            ("tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty", Skip),
            // A letter outside the bech32 set (`b`, `i`, `o`, `1`) is not a candidate.
            ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3to", Skip),
            // Truncated.
            ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3", Invalid),
        ];
        for (s, want) in cases {
            assert_eq!(v(bitcoin_bech32, s), *want, "{s}");
        }
    }

    #[test]
    fn ethereum_table() {
        use Verdict::*;
        // (word, verdict, checksum verified)
        let cases: &[(&str, Verdict, bool)] = &[
            // EIP-55 vectors, mixed case.
            ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", Valid, true),
            ("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", Valid, true),
            ("0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", Valid, true),
            ("0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb", Valid, true),
            // EIP-55 all caps and all lower: no checksum.
            ("0x52908400098527886E0F7030069857D2E4169EE7", Valid, false),
            ("0x8617E340B3D01FA5F11F306F4090FD50E238070D", Valid, false),
            ("0xde709f2102306220921060314715629080e2fb77", Valid, false),
            ("0x27b1fdb04752bbc536007a920d24acb045561c26", Valid, false),
            // One letter flipped in case: checksum fails.
            ("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed", Invalid, true),
            ("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", Invalid, true),
            // Shape misses.
            ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe", Skip, false),
            ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAedd", Skip, false),
            ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeg", Skip, false),
            ("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAedxx", Skip, false),
            ("", Skip, false),
        ];
        for (s, want, checked) in cases {
            assert_eq!(ethereum(s.as_bytes()), (*want, *checked), "{s}");
        }
    }

    /// A donation address published in the Monero project sources.
    const XMR: &str = "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H";

    #[test]
    fn monero_table() {
        use Verdict::*;
        assert_eq!(v(monero, XMR), Valid);
        // Last character changed (still base58): checksum fails.
        let mut bad = XMR.to_owned();
        bad.pop();
        bad.push('G');
        assert_eq!(v(monero, &bad), Invalid);
        // First character changed to the other valid prefix: block 1 differs, checksum fails.
        let swapped = format!("4{}", &XMR[1..]);
        assert_eq!(v(monero, &swapped), Invalid);
        // Wrong length, wrong first character, a character outside base58.
        assert_eq!(v(monero, &XMR[..94]), Skip);
        assert_eq!(v(monero, &format!("{XMR}a")), Skip);
        assert_eq!(v(monero, &format!("9{}", &XMR[1..])), Skip);
        assert_eq!(v(monero, &format!("{}0", &XMR[..94])), Skip);
        // A block above its byte range is invalid, not a panic.
        let overflow = format!("8{}", "z".repeat(94));
        assert_eq!(v(monero, &overflow), Invalid);
    }
}
