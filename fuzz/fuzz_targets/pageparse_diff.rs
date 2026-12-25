//! The page parsers of the watcher (`core::pageparse`) and the line sketch of a fetched text
//! (`core::change`, `if_changed_from`). A monitored page is hostile text.
//!
//! Promises:
//!
//! - A parse gives at most `MAX_ITEMS` items, every item has a key that is not empty, no two
//!   items have the same key, and the same text gives the same items.
//! - A sketch of a text, compared with itself, shows no line added and none removed, and its line
//!   counts are the length of the sketch.
//! - For two texts the counts add up: the lines both have are `before - removed` and
//!   `after - added`, and that number is not more than either side.
//! - Comparing in the other direction swaps what was added and what was removed.
#![no_main]
#![forbid(unsafe_code)]

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::change::{Sketch, Summary};
use onion_researcher_core::diff::MAX_ITEMS;
use onion_researcher_core::pageparse::{ParserKind, parse};

fuzz_target!(|data: &[u8]| {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    for kind in ParserKind::ALL {
        if let Ok(p) = parse(kind, &text) {
            assert!(p.items.len() <= MAX_ITEMS, "{} items", p.items.len());
            let mut keys = HashSet::new();
            for item in &p.items {
                assert!(!item.key.is_empty(), "an item with an empty key ({})", kind.code());
                assert!(keys.insert(item.key.clone()), "two items share a key ({})", kind.code());
            }
            let again = parse(kind, &text).expect("a second parse of the same text");
            assert_eq!(p, again, "parse is not deterministic");
        }
    }
    // The sketch: split the text in two parts at the first byte and compare them.
    let at = (usize::from(*pick) * text.len() / 256).min(text.len());
    let at = (0..=at).rev().find(|i| text.is_char_boundary(*i)).unwrap_or(0);
    let (a, b) = text.split_at(at);
    if let (Some(sa), Some(sb)) = (Sketch::of(a), Sketch::of(b)) {
        let same = Summary::between(&sa, &sa);
        assert_eq!((same.lines_added, same.lines_removed), (0, 0), "a text differs from itself");
        assert_eq!((same.lines_before, same.lines_after), (sa.len(), sa.len()));

        let ab = Summary::between(&sa, &sb);
        assert_eq!((ab.lines_before, ab.lines_after), (sa.len(), sb.len()));
        let common = ab.lines_before - ab.lines_removed;
        assert_eq!(common, ab.lines_after - ab.lines_added, "the common lines do not add up");
        let ba = Summary::between(&sb, &sa);
        assert_eq!((ba.lines_added, ba.lines_removed), (ab.lines_removed, ab.lines_added));
    }
});
