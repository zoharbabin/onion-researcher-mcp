use super::*;

fn sketch(text: &str) -> Sketch {
    Sketch::of(text).unwrap()
}

#[test]
fn summary_counts_lines() {
    // (old, new, added, removed)
    let cases = [
        ("a\nb\nc", "a\nb\nc", 0, 0),
        ("a\nb\nc", "a\nb\nd", 1, 1),
        ("a\nb\nc", "a\nb\nc\nd\ne", 2, 0),
        ("a\nb\nc", "a", 0, 2),
        ("a\nb\nc", "x\ny", 2, 3),
        ("", "a\nb", 2, 0),
        ("a\nb", "", 0, 2),
        ("", "", 0, 0),
        // The same lines in another order: no line added or removed.
        ("a\nb\nc", "c\nb\na", 0, 0),
        // A repeated line counts per copy.
        ("a\na\nb", "a\nb", 0, 1),
        ("a\nb", "a\na\na\nb", 2, 0),
    ];
    for (old, new, added, removed) in cases {
        let s = Summary::between(&sketch(old), &sketch(new));
        assert_eq!(s.lines_added, added, "{old:?} to {new:?}");
        assert_eq!(s.lines_removed, removed, "{old:?} to {new:?}");
        assert_eq!(s.lines_before, sketch(old).len());
        assert_eq!(s.lines_after, sketch(new).len());
    }
}

#[test]
fn blank_lines_and_trailing_white_space_do_not_count() {
    let a = sketch("one\n\n\ntwo  \nthree\t\n");
    let b = sketch("one\ntwo\nthree");
    assert_eq!(a, b);
    assert_eq!(a.len(), 3);
    assert!(sketch("\n  \n").is_empty());
    // Leading white space is part of the line.
    assert_ne!(sketch("a"), sketch(" a"));
}

#[test]
fn a_text_over_the_line_cap_has_no_sketch() {
    let at_cap = "x\n".repeat(MAX_LINES);
    assert_eq!(Sketch::of(&at_cap).unwrap().len(), MAX_LINES);
    let over = "x\n".repeat(MAX_LINES + 1);
    assert!(Sketch::of(&over).is_none());
    // Blank lines are free, so they never push a text over the cap.
    let blanks = "\n".repeat(MAX_LINES * 3);
    assert!(Sketch::of(&blanks).is_some());
}

#[test]
fn the_sketch_holds_fingerprints_not_text() {
    let s = sketch("secret-line-one\nsecret-line-two");
    let shown = format!("{s:?}");
    assert!(!shown.contains("secret"), "{shown}");
}

#[test]
fn the_memory_keeps_the_newest_items() {
    let mut m = Memory::default();
    let h = |n: u8| Digest::from_bytes([n; 32]);
    for n in 0..MEMORY_ITEMS as u8 {
        m.put(h(n), sketch(&format!("line {n}")));
    }
    assert!(m.get(&h(0)).is_some());
    // A new item pushes out the oldest.
    m.put(h(100), sketch("new"));
    assert!(m.get(&h(0)).is_none());
    assert!(m.get(&h(1)).is_some());
    assert!(m.get(&h(100)).is_some());
    // The same hash again moves to the newest place, so it outlives the older ones.
    m.put(h(1), sketch("line 1"));
    m.put(h(101), sketch("newer"));
    assert!(m.get(&h(1)).is_some());
    assert!(m.get(&h(2)).is_none());
    // A hash that was never put has no sketch.
    assert!(m.get(&h(250)).is_none());
}

#[test]
fn one_page_fetched_again_and_again_does_not_push_the_others_out() {
    let mut m = Memory::default();
    let hash = |n: usize| Digest::sha256(format!("page {n}").as_bytes());
    for n in 0..MEMORY_ITEMS - 1 {
        m.put(hash(n), sketch(&format!("line {n}")));
    }
    // The same page, over and over: it holds one place.
    let again = hash(1000);
    for _ in 0..3 * MEMORY_ITEMS {
        m.put(again, sketch("the same page"));
    }
    for n in 0..MEMORY_ITEMS - 1 {
        assert!(m.get(&hash(n)).is_some(), "page {n} was pushed out");
    }
    assert!(m.get(&again).is_some());
    // One more new page pushes out the oldest and only the oldest.
    m.put(hash(2000), sketch("new"));
    assert!(m.get(&hash(0)).is_none());
    assert!(m.get(&hash(1)).is_some());
    assert!(m.get(&hash(2000)).is_some());
}
