use super::*;

fn keys(p: &Parsed) -> Vec<String> {
    p.items
        .iter()
        .map(|i| String::from_utf8_lossy(&i.key).replace('\0', "#"))
        .collect()
}

fn value<'a>(item: &'a RawItem, name: &str) -> Option<&'a [u8]> {
    item.fields
        .iter()
        .find(|(n, _)| n.as_str() == name)
        .map(|(_, v)| v.as_slice())
}

fn ok(kind: ParserKind, text: &str) -> Parsed {
    parse(kind, text).unwrap()
}

#[test]
fn every_parser_name_round_trips_and_an_unknown_name_is_refused() {
    for k in ParserKind::ALL {
        assert_eq!(ParserKind::from_code(k.code()), Some(k));
    }
    for bad in [
        "",
        "Line_List",
        "line-list",
        "lines",
        "table",
        " table_rows",
        "table_rows ",
    ] {
        assert_eq!(ParserKind::from_code(bad), None, "{bad:?}");
    }
}

#[test]
fn field_names_are_valid_ids_so_no_field_is_dropped() {
    // `push` drops a field whose name `Id::new` refuses. Pin every literal.
    let p = ok(ParserKind::LineList, "a");
    assert_eq!(p.items[0].fields.len(), 1);
    let p = ok(ParserKind::ListOfLinks, "- a");
    assert_eq!(p.items[0].fields.len(), 1);
    let p = ok(ParserKind::TableRows, "a | b | c | d | e | f | g | h");
    assert_eq!(p.items[0].fields.len(), MAX_FIELDS);
    for (i, (n, _)) in p.items[0].fields.iter().enumerate() {
        assert_eq!(n.as_str(), format!("c{}", i + 1));
    }
}

#[test]
fn line_list_reads_lines_and_skips_blank_lines_and_headings() {
    let text = "# Listings\n\nAlpha Corp\n   Beta   Ltd  \n## Footer\n\t\nGamma\n";
    let p = ok(ParserKind::LineList, text);
    assert_eq!(keys(&p), ["Alpha Corp", "Beta Ltd", "Gamma"]);
    assert_eq!(p.warnings, 0);
    assert_eq!(value(&p.items[1], "l"), Some(b"Beta Ltd".as_slice()));
    // A hash without a space is text, not a heading. Seven hashes are not a heading either.
    let p = ok(ParserKind::LineList, "#tag\n####### seven\n#\n");
    assert_eq!(keys(&p), ["#tag", "####### seven", "#"]);
}

#[test]
fn list_of_links_reads_list_items_only() {
    let text = "# Index\nIntro text\n- Alpha Corp\n  - nested one\n2. Beta Ltd\n10. Tenth\n* star\n-nodash\n1.nospace\n- \n-\n";
    let p = ok(ParserKind::ListOfLinks, text);
    assert_eq!(
        keys(&p),
        ["Alpha Corp", "nested one", "Beta Ltd", "Tenth", "star"]
    );
    assert_eq!(value(&p.items[0], "t"), Some(b"Alpha Corp".as_slice()));
    // A number of ten digits or more is not a marker.
    assert!(
        ok(ParserKind::ListOfLinks, "1234567890. x")
            .items
            .is_empty()
    );
    assert_eq!(ok(ParserKind::ListOfLinks, "123456789. x").items.len(), 1);
    // No digits, no marker.
    assert!(ok(ParserKind::ListOfLinks, ". x").items.is_empty());
}

#[test]
fn table_rows_key_on_the_first_cell_and_name_every_cell() {
    let text = "Name | Date | Size\nAcme | 2027-01-02 | 12 GB\nOther Co | 2027-01-03 | 3 GB\nprose line without a bar\n";
    let p = ok(ParserKind::TableRows, text);
    assert_eq!(keys(&p), ["Name", "Acme", "Other Co"]);
    let acme = &p.items[1];
    assert_eq!(value(acme, "c1"), Some(b"Acme".as_slice()));
    assert_eq!(value(acme, "c2"), Some(b"2027-01-02".as_slice()));
    assert_eq!(value(acme, "c3"), Some(b"12 GB".as_slice()));
    assert_eq!(value(acme, "c4"), None);
    assert_eq!(p.warnings, 0);
}

#[test]
fn table_rows_warn_on_a_shifted_width_a_ninth_cell_and_skip_an_empty_key() {
    // Second row has 2 cells and the first has 3: one warning. Third row is back to 3.
    let p = ok(ParserKind::TableRows, "a | b | c\nd | e\nf | g | h");
    assert_eq!((p.items.len(), p.warnings), (3, 1));
    // Nine cells: cut at 8, one warning for the row, one more for the width change.
    let p = ok(
        ParserKind::TableRows,
        "a | b | c\n1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9",
    );
    assert_eq!(p.items[1].fields.len(), MAX_FIELDS);
    assert_eq!(p.warnings, 2);
    // Exactly eight cells in every row is the layout, not a warning.
    let row = "1 | 2 | 3 | 4 | 5 | 6 | 7 | 8";
    let p = ok(ParserKind::TableRows, &format!("{row}\n{row}"));
    assert_eq!((p.items.len(), p.warnings), (2, 0));
    // A row with an empty first cell has no key and is skipped without a warning.
    let p = ok(ParserKind::TableRows, " | b | c\nx | y | z");
    assert_eq!(keys(&p), ["x"]);
    assert_eq!(p.warnings, 0);
}

#[test]
fn equal_keys_stay_apart_by_their_place_and_the_result_builds_a_page() {
    let p = ok(ParserKind::LineList, "next\nnext\nA\nnext\n");
    assert_eq!(keys(&p), ["next", "next#2", "A", "next#3"]);
    let mut seen: Vec<&Vec<u8>> = p.items.iter().map(|i| &i.key).collect();
    seen.sort();
    seen.dedup();
    assert_eq!(
        seen.len(),
        p.items.len(),
        "keys are unique, as the diff needs"
    );
    // A real key that looks like a counter cannot collide: a zero byte in the text is replaced,
    // so only a counter has one.
    let p = ok(ParserKind::LineList, "x\nx\nx 2\nx\u{0}2");
    let mut all: Vec<Vec<u8>> = p.items.iter().map(|i| i.key.clone()).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 4);
    let zeros = p.items.iter().filter(|i| i.key.contains(&0)).count();
    assert_eq!(zeros, 1, "only the counter of the second x has a zero byte");
}

#[test]
fn the_item_cap_is_exact_and_a_cut_list_is_never_returned() {
    let at = |n: usize, kind: ParserKind, line: &dyn Fn(usize) -> String| {
        let text: String = (0..n).map(|i| line(i) + "\n").collect();
        parse(kind, &text)
    };
    let plain = |i: usize| format!("row {i}");
    let bullet = |i: usize| format!("- row {i}");
    let cells = |i: usize| format!("row {i} | x");
    for (kind, line) in [
        (ParserKind::LineList, &plain as &dyn Fn(usize) -> String),
        (ParserKind::ListOfLinks, &bullet),
        (ParserKind::TableRows, &cells),
    ] {
        assert_eq!(at(MAX_ITEMS, kind, line).unwrap().items.len(), MAX_ITEMS);
        assert_eq!(at(MAX_ITEMS + 1, kind, line), Err(ParseError::TooManyItems));
        assert_eq!(at(MAX_ITEMS * 4, kind, line), Err(ParseError::TooManyItems));
    }
}

#[test]
fn the_limits_and_the_error_codes_are_the_documented_ones() {
    assert_eq!(MAX_TEXT_BYTES, 8_388_608);
    assert_eq!(MAX_CELL_BYTES, 512);
    assert_eq!(ParseError::TooLarge.code(), "parse_too_large");
    assert_eq!(ParseError::TooManyItems.code(), "parse_too_many_items");
}

#[test]
fn a_text_over_the_cap_is_refused_before_any_work() {
    let big = "a\n".repeat(MAX_TEXT_BYTES / 2 + 1);
    for k in ParserKind::ALL {
        assert_eq!(parse(k, &big), Err(ParseError::TooLarge), "{k:?}");
    }
    let edge = "\n".repeat(MAX_TEXT_BYTES);
    for k in ParserKind::ALL {
        assert_eq!(parse(k, &edge).unwrap().items.len(), 0);
    }
}

#[test]
fn a_long_value_is_cut_on_a_character_boundary_and_warns() {
    // Each of these is 3 bytes, so a cut at 512 falls inside a character for some starts.
    let word = "\u{20ac}".repeat(300);
    for lead in ["", "a ", "ab ", "abc "] {
        let p = ok(ParserKind::LineList, &format!("{lead}{word}"));
        let key = std::str::from_utf8(&p.items[0].key).unwrap();
        assert!(key.len() <= MAX_CELL_BYTES, "{lead:?} {}", key.len());
        assert_eq!(p.warnings, 1, "{lead:?}");
    }
    // Many short words past the cap: cut at a word edge, no trailing space.
    let many = "ab ".repeat(400);
    let p = ok(ParserKind::LineList, &many);
    let key = std::str::from_utf8(&p.items[0].key).unwrap();
    assert!(key.len() <= MAX_CELL_BYTES && !key.ends_with(' '));
    assert_eq!(p.warnings, 1);
    // Exactly at the cap is not cut.
    let exact = "x".repeat(MAX_CELL_BYTES);
    let p = ok(ParserKind::LineList, &exact);
    assert_eq!((p.items[0].key.len(), p.warnings), (MAX_CELL_BYTES, 0));
    let over = "x".repeat(MAX_CELL_BYTES + 1);
    let p = ok(ParserKind::LineList, &over);
    assert_eq!((p.items[0].key.len(), p.warnings), (MAX_CELL_BYTES, 1));
    // The space between two words counts: 255 + 1 + 256 fits, 255 + 1 + 257 does not.
    let first = "a".repeat(255);
    let fits = format!("{first} {}", "b".repeat(256));
    let p = ok(ParserKind::LineList, &fits);
    assert_eq!((p.items[0].key.len(), p.warnings), (MAX_CELL_BYTES, 0));
    let one_over = format!("{first} {}", "b".repeat(257));
    let p = ok(ParserKind::LineList, &one_over);
    assert_eq!((p.items[0].key.len(), p.warnings), (MAX_CELL_BYTES, 1));
}

#[test]
fn two_values_cut_to_one_key_still_get_two_items() {
    let a = format!("{}1", "x".repeat(MAX_CELL_BYTES));
    let b = format!("{}2", "x".repeat(MAX_CELL_BYTES));
    let p = ok(ParserKind::LineList, &format!("{a}\n{b}"));
    assert_eq!(p.items.len(), 2);
    assert_ne!(p.items[0].key, p.items[1].key);
}

#[test]
fn multibyte_unusual_white_space_and_control_text_never_panic_and_stay_valid_utf8() {
    let hostile = [
        "\u{3000}\u{3000}",
        "\u{200b}\u{200b}x\u{200b}",
        "\u{85}\u{a0}a\u{a0}|\u{a0}b",
        "e\u{301}\u{301}\u{301} | \u{1f600} | \u{10ffff}",
        "\r\n\r\n- a\r\n- b\r",
        "\0\0 | \0",
        "|\n | \n | | | |",
        "- - - - -",
        "1.\t2.\t3. x",
        "ab\u{2028}cd\u{2029}ef",
    ];
    for text in hostile {
        for k in ParserKind::ALL {
            let p = parse(k, text).unwrap();
            for i in &p.items {
                let base = i.key.split(|b| *b == 0).next().unwrap_or(&[]);
                assert!(std::str::from_utf8(base).is_ok(), "{text:?} {k:?}");
                for (_, v) in &i.fields {
                    assert!(std::str::from_utf8(v).is_ok());
                }
            }
        }
    }
}

#[test]
fn deep_list_indent_and_many_bars_are_bounded() {
    let deep: String = (0..2000)
        .map(|i| format!("{}- item {i}\n", " ".repeat(i % 400)))
        .collect();
    // 2000 items is over the cap: refused, never cut.
    assert_eq!(
        parse(ParserKind::ListOfLinks, &deep),
        Err(ParseError::TooManyItems)
    );
    let bars = " | ".repeat(200_000);
    let p = ok(ParserKind::TableRows, &format!("k{bars}"));
    assert_eq!(p.items.len(), 1);
    assert_eq!(p.items[0].fields.len(), MAX_FIELDS);
}

#[test]
fn five_megabyte_hostile_text_is_read_in_bounded_time() {
    let shapes: Vec<(&str, String)> = vec![
        ("blank lines", "\n".repeat(5_000_000)),
        ("spaces", " ".repeat(5_000_000)),
        ("one long line", "word ".repeat(1_000_000)),
        ("bars", "a | ".repeat(1_250_000)),
        ("bullets", "- \n".repeat(1_600_000)),
        ("multibyte", "\u{20ac}\u{3000}".repeat(800_000)),
    ];
    for (name, text) in shapes {
        for k in ParserKind::ALL {
            let t = std::time::Instant::now();
            let r = parse(k, &text);
            // A loose bound: a quadratic loop would take minutes, a debug build seconds.
            assert!(
                t.elapsed().as_secs() < 30,
                "{name} {k:?} took {:?}",
                t.elapsed()
            );
            if let Ok(p) = r {
                assert!(p.items.len() <= MAX_ITEMS);
            }
        }
    }
}

#[test]
fn the_same_text_gives_the_same_items_and_random_text_never_panics() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let atoms = [
        "a", "b", " ", "  ", "\n", " | ", "- ", "1. ", "# ", "\u{20ac}", "\t", "|", "x y", "0",
    ];
    for _ in 0..300 {
        let n = usize::try_from(next() % 200).unwrap_or(0);
        let text: String = (0..n)
            .map(|_| atoms[usize::try_from(next()).unwrap_or(0) % atoms.len()])
            .collect();
        for k in ParserKind::ALL {
            let a = parse(k, &text);
            let b = parse(k, &text);
            assert_eq!(a, b);
            if let Ok(p) = a {
                // The diff refuses an empty key and a repeated one. A parse never gives either.
                assert!(p.items.iter().all(|i| !i.key.is_empty()));
                let mut ks: Vec<&Vec<u8>> = p.items.iter().map(|i| &i.key).collect();
                ks.sort();
                ks.dedup();
                assert_eq!(ks.len(), p.items.len());
                assert!(p.items.iter().all(|i| i.fields.len() <= MAX_FIELDS));
            }
        }
    }
}

#[test]
fn a_parse_feeds_the_diff_and_an_empty_page_is_not_an_error() {
    use crate::audit::Digest;
    use crate::diff::{Change, PageDiff, build_page, diff_page};
    use crate::state::{EngagementKeys, RootKey, Salt};
    let id = Id::new("eng-1").unwrap();
    let keys = EngagementKeys::derive(
        &RootKey::from_bytes([7; 32]),
        &Salt::from_bytes([9; 32]),
        &id,
    )
    .unwrap();
    let scope = [3u8; 16];
    let build = |t: &str| {
        let p = ok(ParserKind::TableRows, t);
        build_page(&keys, &scope, &Digest::sha256(t.as_bytes()), &p.items).unwrap()
    };
    let one = build("a | 1\nb | 2");
    let two = build("a | 1\nb | 3\nc | 4");
    let PageDiff::Items(changes) = diff_page(Some(&one), &two) else {
        panic!("expected items");
    };
    let codes: Vec<&str> = changes.iter().map(Change::code).collect();
    assert_eq!(codes, ["item_changed", "item_new"]);
    assert!(ok(ParserKind::TableRows, "").items.is_empty());
}
