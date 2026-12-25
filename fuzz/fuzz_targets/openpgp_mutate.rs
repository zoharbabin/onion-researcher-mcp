//! Structure aware OpenPGP forgery search. The target signs the text of the input with the fixture
//! key, so the message is valid, then applies byte edits that the input describes (flip, delete,
//! insert, repeat) and asks the reader.
//!
//! Promises: with no edit the reader accepts the message and returns the signed text; with edits,
//! every `Ok` carries exactly the signed text. Anything else is a forged or malleable accept. The
//! same key written as expired, revoked or unfit for signing refuses every message.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::openpgp::{Fingerprint, Key, read_keys, verify_cleartext};
use onion_researcher_fuzz::cursor::{Cursor, lossy};
use onion_researcher_fuzz::fixtures::{
    NOW, UNUSABLE_KEYS, as_verified, public_key_block, sign, signer, unusable_key_block,
};

thread_local! {
    static KEYS: Vec<Key> = read_keys(&public_key_block()).keys;
    static UNUSABLE: Vec<Vec<Key>> =
        (0..UNUSABLE_KEYS).map(|i| read_keys(&unusable_key_block(i)).keys).collect();
    static FP: Fingerprint = Fingerprint::from_hex(&signer().fingerprint()).expect("fixture fingerprint");
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let n_ops = usize::from(c.u8() % 9);
    let mut ops = Vec::new();
    for _ in 0..n_ops {
        ops.push((c.u16(), c.u8(), c.u8()));
    }
    // The text to sign: printable, no CR (the builder and the reader may read a CR differently,
    // and that is not what is searched for here).
    let text: String = lossy(c.take(2000))
        .chars()
        .filter(|ch| *ch == '\n' || *ch == '\t' || (!ch.is_control() && *ch != '\u{fffd}'))
        .collect();
    let want = as_verified(&text);

    let mut msg = sign(&text).into_bytes();
    for (pos, kind, val) in &ops {
        if msg.is_empty() {
            break;
        }
        let at = usize::from(*pos) % msg.len();
        match kind % 4 {
            0 => msg[at] ^= 1 << (val % 8),
            1 => {
                msg.remove(at);
            }
            2 => msg.insert(at, *val),
            _ => {
                let end = (at + 1 + usize::from(*val % 16)).min(msg.len());
                let piece = msg[at..end].to_vec();
                msg.splice(at..at, piece);
            }
        }
    }
    let msg = lossy(&msg);

    // The same key as an expired, a revoked and a no-signing key refuses every message, edited or not.
    UNUSABLE.with(|sets| {
        for keys in sets {
            assert!(verify_cleartext(&msg, keys, NOW).is_err(), "accepted a signature of an unusable key");
        }
    });

    KEYS.with(|keys| {
        FP.with(|fp| match verify_cleartext(&msg, keys, NOW) {
            Ok(s) => {
                assert_eq!(&s.signer, fp, "accepted another key");
                assert_eq!(s.text, want, "accepted text that differs from the signed text");
            }
            Err(e) => assert!(
                !ops.is_empty(),
                "an unedited signed message was refused: {e:?}"
            ),
        })
    });
});
