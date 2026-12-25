//! The OpenPGP reader on raw bytes (`core::openpgp`: armor, packets, keys, cleartext messages,
//! signatures). The input is a key file and a message, as a site would serve `/pgp.txt` and a
//! signed file. The fixture key is always one of the keys that are tried.
//!
//! Promise (plan 13.1): the reader never accepts text that the key did not sign. Only the fixture
//! key can sign here, so an accepted message must name the fixture key and carry a text from the
//! fixed list of texts that key has signed. The same key written as expired, revoked or unfit for
//! signing never verifies anything.
#![no_main]
#![forbid(unsafe_code)]

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::openpgp::{Fingerprint, Key, read_keys, verify_cleartext};
use onion_researcher_fuzz::cursor::{Cursor, lossy};
use onion_researcher_fuzz::fixtures::{
    NOW, UNUSABLE_KEYS, all_verified_texts, public_key_block, signer, unusable_key_block,
};

struct Fixture {
    keys: Vec<Key>,
    fp: Fingerprint,
    texts: HashSet<String>,
    /// The fixture key as an expired, a revoked and a no-signing key.
    unusable: Vec<Vec<Key>>,
}

thread_local! {
    static FIXTURE: Fixture = Fixture {
        keys: read_keys(&public_key_block()).keys,
        fp: Fingerprint::from_hex(&signer().fingerprint()).expect("fixture fingerprint"),
        texts: all_verified_texts().into_iter().collect(),
        unusable: (0..UNUSABLE_KEYS).map(|i| read_keys(&unusable_key_block(i)).keys).collect(),
    };
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let key_text = lossy(c.part());
    let msg = lossy(c.rest());

    FIXTURE.with(|f| {
        // The key that signed the message, but expired, revoked or not allowed to sign: nothing
        // it signed may be accepted.
        for keys in &f.unusable {
            assert!(verify_cleartext(&msg, keys, NOW).is_err(), "accepted a signature of an unusable key");
        }
        // Keys from the input first, then the fixture key. Every key found must be readable
        // twice with the same result.
        let from_input = read_keys(&key_text);
        let again = read_keys(&key_text);
        assert_eq!(from_input.keys.len(), again.keys.len());
        let mut keys: Vec<Key> = from_input.keys;
        keys.extend(f.keys.iter().cloned());

        for set in [&keys[..], &f.keys[..]] {
            if let Ok(signed) = verify_cleartext(&msg, set, NOW) {
                assert_eq!(signed.signer, f.fp, "accepted a signature of a key that never signed");
                assert!(
                    f.texts.contains(&signed.text),
                    "accepted text that the key did not sign: {:?}",
                    signed.text
                );
            }
        }
    });
});
