use super::*;

fn jane() -> Scrubber {
    Scrubber::new(["Jane Doe", "jane.doe@mail.example.net"])
}

/// `text` with every hit replaced.
fn scrubbed(s: &Scrubber, text: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    for r in s.find(text) {
        out.push_str(&text[at..r.start]);
        out.push_str(MARKER);
        at = r.end;
    }
    out.push_str(&text[at..]);
    out
}

// The forms of the audit, and a few more. Every one must leave no part of the name.
#[test]
fn the_listed_forms_of_the_name_are_found() {
    let s = jane();
    for text in [
        "Jane Doe",
        "Jane D.",
        "J. Doe",
        "Jane",
        "Doe",
        "jane",
        "JANE DOE",
        "Jane-Doe",
        "JaneDoe",
        "jane_doe",
        "jane.doe",
        "Doe, Jane",
        "J a n e",
        "J.D.",
        "J. D.",
        "jd",
        "\u{ff2a}ane \u{ff24}oe",
        "J\u{e1}ne Do\u{e9}",
        "J\u{430}ne Doe",
        "Jane\u{a0}\u{a0}Doe",
        "jane.doe@mail.example.net",
        "JANE.DOE@MAIL.EXAMPLE.NET",
    ] {
        let shown = scrubbed(&s, &format!("see {text} here"));
        let lower = shown.to_lowercase();
        assert!(shown.contains(MARKER), "{text}: {shown}");
        assert!(
            !lower.contains("jane") && !lower.contains("doe"),
            "{text}: {shown}"
        );
        assert!(
            !lower.contains("j. d") && !lower.contains("j.d"),
            "{text}: {shown}"
        );
        assert!(s.is_clean(&shown), "{text}: {shown}");
        // The text around it stays.
        assert!(
            shown.starts_with("see ") && shown.ends_with(" here"),
            "{text}: {shown}"
        );
    }
}

// Known-false: text with no part of the name is returned as it is.
#[test]
fn text_without_a_part_is_not_touched() {
    let s = jane();
    for text in [
        "Example Corp opened an office in Lisbon.",
        "The list of items, Vitamin D and a J of spades.",
        "A quiet day by the river.",
        "",
    ] {
        assert_eq!(scrubbed(&s, text), text, "{text}");
        assert!(s.is_clean(text), "{text}");
    }
}

// A name part of two characters is a whole word only, so it does not eat other words.
#[test]
fn a_two_character_part_is_found_as_a_word_and_not_inside_another_word() {
    let s = Scrubber::new(["Li Wei"]);
    assert_eq!(
        scrubbed(&s, "the list of Li and more"),
        "the list of [term] and more"
    );
    assert_eq!(scrubbed(&s, "the lily"), "the lily");
    assert_eq!(scrubbed(&s, "Wei"), "[term]");
    assert_eq!(scrubbed(&s, "LW and lw"), "[term] and [term]");
}

#[test]
fn a_single_letter_is_found_only_next_to_a_hit_or_another_initial() {
    let s = jane();
    assert_eq!(scrubbed(&s, "Vitamin D is good"), "Vitamin D is good");
    assert_eq!(scrubbed(&s, "Jane D."), "[term] [term].");
    assert_eq!(scrubbed(&s, "J. Doe"), "[term]. [term]");
    assert_eq!(scrubbed(&s, "x J. D. y"), "x [term]. [term]. y");
    // A letter that is not an initial of the name stays.
    assert_eq!(scrubbed(&s, "Jane Q."), "[term] Q.");
    // Too far apart: a word between the two.
    assert_eq!(scrubbed(&s, "D then J"), "D then J");
}

#[test]
fn a_hit_covers_the_accents_that_trail_it() {
    let s = Scrubber::new(["Zoe Ng"]);
    let text = "Zoe\u{301} Ng";
    let shown = scrubbed(&s, text);
    assert_eq!(shown, "[term] [term]");
    assert!(!shown.contains('\u{301}'));
}

#[test]
fn a_name_of_other_letters_is_found() {
    let s = Scrubber::new([
        "\u{738b}\u{5c0f}\u{660e}",
        "\u{415}\u{43b}\u{435}\u{43d}\u{430} \u{418}\u{432}\u{430}\u{43d}\u{43e}\u{432}\u{430}",
    ]);
    let shown = scrubbed(
        &s,
        "a \u{738b}\u{5c0f}\u{660e} b \u{415}\u{43b}\u{435}\u{43d}\u{430} \u{418}\u{432}\u{430}\u{43d}\u{43e}\u{432}\u{430} c",
    );
    assert_eq!(shown, "a [term] b [term] [term] c");
}

// The excerpt check is the net under the replacement: text that still holds a part is not clean.
#[test]
fn is_clean_is_false_for_a_part_that_is_still_there_and_true_around_a_marker() {
    let s = jane();
    assert!(!s.is_clean("hello Jane"));
    assert!(!s.is_clean("[term] and Doe"));
    assert!(!s.is_clean("J. D."));
    assert!(s.is_clean("hello [term] and [term]"));
    assert!(s.is_clean(""));
    // The marker is not text: pieces are checked on their own, and `term` is not a name part.
    assert!(s.is_clean("[term]"));
}

#[test]
fn an_empty_scrubber_finds_nothing() {
    let s = Scrubber::new(Vec::<&str>::new());
    assert!(s.is_empty());
    assert!(s.find("Jane Doe").is_empty());
    assert!(!jane().is_empty());
}

#[test]
fn ranges_are_sorted_and_do_not_overlap() {
    let s = jane();
    let text = "Doe and Jane and Jane Doe and jane.doe@mail.example.net";
    let r = s.find(text);
    assert!(r.len() >= 4);
    for w in r.windows(2) {
        assert!(w[0].end < w[1].start, "{r:?}");
    }
    for x in &r {
        assert!(text.is_char_boundary(x.start) && text.is_char_boundary(x.end));
    }
}

#[test]
fn a_scrubber_with_any_kind_of_part_is_not_empty() {
    assert!(Scrubber::new([] as [&str; 0]).is_empty());
    // Only a long part.
    assert!(!Scrubber::new(["Jane"]).is_empty());
    // Only a short part.
    assert!(!Scrubber::new(["Ab"]).is_empty());
    // Only a whole term besides the local part: `a@x.example` has a one-letter local part.
    assert!(!Scrubber::new(["a@mail.example.net"]).is_empty());
}

// Each of the four gap characters may stand between initials, or between an initial and a part.
#[test]
fn an_initial_is_found_across_a_space_a_dot_a_hyphen_or_an_underscore() {
    let s = jane();
    for gap in [" ", ".", "-", "_"] {
        let text = format!("x J{gap}D y");
        assert_eq!(
            scrubbed(&s, &text),
            format!("x [term]{gap}[term] y"),
            "{gap:?}"
        );
        let text = format!("x Jane{gap}D y");
        assert_eq!(
            scrubbed(&s, &text),
            format!("x [term]{gap}[term] y"),
            "{gap:?}"
        );
    }
    // Known-false: any other character between them is not a gap.
    for gap in [",", "/", ":"] {
        let text = format!("x J{gap}D y");
        assert_eq!(scrubbed(&s, &text), text, "{gap:?}");
    }
}

// The domain of an email is not a part of the name, so only the whole address hides it.
#[test]
fn the_whole_email_is_replaced_wherever_it_stands() {
    let s = jane();
    assert_eq!(
        scrubbed(&s, "mail me: jane.doe@mail.example.net now"),
        "mail me: [term] now"
    );
    assert_eq!(scrubbed(&s, "x JANE.DOE@MAIL.EXAMPLE.NET"), "x [term]");
    // The domain alone is not a part of the name.
    assert!(s.find("write to office@mail.example.net").is_empty());
}

// Two character parts written together are not a word of the list, so the whole-word rule does
// not see them. A word that is made of parts, with nothing left over, is a name.
#[test]
fn a_name_of_two_character_parts_written_together_is_found() {
    let s = Scrubber::new(["Li Wu"]);
    for text in [
        "LiWu", "Liwu", "liwu", "LIWU", "WuLi", "wuli", "LiLi", "LiWuLi",
    ] {
        let shown = scrubbed(&s, &format!("by {text} today"));
        assert_eq!(shown, "by [term] today", "{text}");
        assert!(s.is_clean(&shown), "{text}");
    }
    // Known-false: a word with a piece left over, or with one part only, is another word.
    for text in ["Liwuz", "Lily", "Wuhan", "likewise", "Lieu"] {
        let shown = scrubbed(&s, &format!("by {text} today"));
        assert_eq!(shown, format!("by {text} today"), "{text}");
    }
    // Together with a longer part, in any order.
    let s = Scrubber::new(["Li Wu Jane"]);
    for text in ["LiJane", "JaneWu", "WuLiJane", "janeliwu"] {
        let shown = scrubbed(&s, &format!("by {text} today"));
        assert_eq!(shown, "by [term] today", "{text}");
    }
}

// Known-false: a name with one two character part has nothing to write together.
#[test]
fn a_single_two_character_part_stays_a_whole_word_rule() {
    let s = Scrubber::new(["Li Wei"]);
    assert_eq!(scrubbed(&s, "lilac"), "lilac");
}
