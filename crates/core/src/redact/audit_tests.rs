//! Tests added after an audit of the redactor. Each one failed before its fix.

use super::*;

const NO_DOMAINS: &[&str] = &[];

fn strict(s: &str) -> String {
    redact(s, Level::Strict, NO_DOMAINS).text
}

fn standard(s: &str) -> String {
    redact(s, Level::Standard, NO_DOMAINS).text
}

/// Strict output equals `want`, and a second pass changes nothing.
fn strict_is(input: &str, want: &str) {
    let out = strict(input);
    assert_eq!(out, want, "input {input:?}");
    assert_eq!(strict(&out), out, "not idempotent for {input:?}");
    let std = standard(input);
    assert_eq!(standard(&std), std, "standard not idempotent for {input:?}");
}

#[test]
fn cards_next_to_other_digit_groups_are_found() {
    let cases = [
        ("4111111111111111 12/26", "[redacted:card] 12/26"),
        ("4111 1111 1111 1111 12/26 123", "[redacted:card] 12/26 123"),
        (
            "4111111111111111 12 2026 123",
            "[redacted:card] 12 2026 123",
        ),
        (
            "4111111111111111 5500000000000004",
            "[redacted:card] [redacted:card]",
        ),
        ("2024-01-15 4111111111111111", "2024-01-15 [redacted:card]"),
        ("ABC123 4111111111111111", "ABC123 [redacted:card]"),
        ("SKU 12345 4111111111111111", "SKU 12345 [redacted:card]"),
        ("1001,4111111111111111,12,26", "1001,[redacted:card],12,26"),
        ("4111111111111111/12/26", "[redacted:card]/12/26"),
        (
            "415-555-0132 4111111111111111",
            "[redacted:phone] [redacted:card]",
        ),
        (
            "4111 1111 1111 1111 123-45-6789",
            "[redacted:card] [redacted:id]",
        ),
        ("4111111111111111;12;26", "[redacted:card];12;26"),
    ];
    for (input, want) in cases {
        strict_is(input, want);
    }
    // Standard keeps the first 6 and the last 4 and the rest of the text.
    assert_eq!(standard("4111111111111111 12/26"), "411111******1111 12/26");
}

#[test]
fn numbers_that_are_not_cards_still_stay() {
    for s in [
        "12/26 123 2026 1234",
        "1,234,567,890,123 units",
        "4111111111111112 12/26",
        "ref 41111111111111111111 12/26",
        "x4111111111111111",
        "4111111111111111x",
        "3.4111111111111111",
        "4111111111111111.5",
    ] {
        assert_eq!(strict(s), s, "{s}");
    }
}

#[test]
fn five_groups_of_four_are_a_tracking_number_and_eight_are_two_cards() {
    // Any 16 of these 20 digits could pass the Luhn check at a shifted start.
    for s in [
        "Tracking 9759 0212 4359 8511 4361",
        "Tracking 2809 3313 8853 6367 3321",
        "Tracking 6680 4378 6386 0313 5289",
        "Tracking 3021 3579 5078 0349 1846",
        "Tracking 5446 3668 1849 9218 3754",
        "Tracking 5184-8019-3194-7480-3890",
    ] {
        assert_eq!(strict(s), s, "{s}");
        assert_eq!(standard(s), s, "{s}");
    }
    strict_is(
        "4111 1111 1111 1111 5500 0000 0000 0004",
        "[redacted:card] [redacted:card]",
    );
    // A CSV id in front joins the number with a different separator, so it is not a group.
    strict_is(
        "1049,4615 4867 9186 2394,12,26",
        "1049,[redacted:card],12,26",
    );
}

#[test]
fn ssn_and_phones_next_to_digits_and_commas() {
    let cases = [
        ("1001,123-45-6789", "1001,[redacted:id]"),
        ("123-45-6789,5551", "[redacted:id],5551"),
        ("1001,415-555-0132,x", "1001,[redacted:phone],x"),
        ("020 7946 0958 123", "[redacted:phone] 123"),
        ("020 7946 0958 12/26", "[redacted:phone] 12/26"),
        (
            "+1 415 555 0132 4111111111111111",
            "[redacted:phone] [redacted:card]",
        ),
        ("415-555-0132/12/26", "[redacted:phone]/12/26"),
    ];
    for (input, want) in cases {
        strict_is(input, want);
    }
}

#[test]
fn day_first_dates_and_small_groups_are_not_phones() {
    for s in [
        "01.02.2024 10:30",
        "05-12-2023 14:05",
        "02 03 2024 09:15",
        "01 02 03 04 05",
        "on 31.12.2026 23:59 and 01-02-2027 08:00",
    ] {
        assert_eq!(strict(s), s, "{s}");
        assert_eq!(standard(s), s, "{s}");
    }
}

#[test]
fn unicode_white_space_and_wide_digits_are_separators_and_digits() {
    let cases = [
        "4111\u{a0}1111\u{a0}1111\u{a0}1111",
        "4111\u{2003}1111\u{2003}1111\u{2003}1111",
        "4111\u{3000}1111\u{3000}1111\u{3000}1111",
        "\u{ff14}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}",
    ];
    for c in cases {
        let input = format!("card {c} ok");
        strict_is(&input, "card [redacted:card] ok");
    }
    strict_is(
        "call 415\u{a0}555\u{a0}0132 now",
        "call [redacted:phone] now",
    );
    strict_is("ssn 123\u{2003}45\u{2003}6789", "ssn [redacted:id]");
    // A wide colon and wide letters make a label.
    let input = "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1a} hunter22";
    let out = strict(input);
    assert!(!out.contains("hunter22"), "{out}");
    // Text around a wide character stays whole.
    assert_eq!(strict("caf\u{e9} 12\u{a0}Elm"), "caf\u{e9} 12\u{a0}Elm");
}

#[test]
fn non_ascii_emails_are_removed_whole() {
    for e in [
        "jos\u{e9}@example.com",
        "\u{438}\u{432}\u{430}\u{43d}@example.com",
        "m\u{fc}ller@example.com",
        "john@ex\u{e4}mple.com",
        "\u{3042}\u{3044}@example.jp",
    ] {
        let input = format!("write {e} now");
        assert_eq!(strict(&input), "write [redacted:email] now", "{e}");
        let std = standard(&input);
        assert!(std.contains("***@"), "{std}");
        // At most the first character of the local part shows.
        let local = e.split('@').next().unwrap();
        let rest: String = local.chars().skip(1).collect();
        assert!(!std.contains(&rest), "{std}");
    }
    // An engagement domain with non-ASCII letters is left alone.
    let r = redact("bob@ex\u{e4}mple.com", Level::Strict, &["ex\u{c4}mple.com"]);
    assert_eq!(r.text, "bob@ex\u{e4}mple.com");
    // Dashes and quotes around an address are not part of it.
    assert_eq!(
        strict("Hello\u{2014}john@example.com\u{2014}bye"),
        "Hello\u{2014}[redacted:email]\u{2014}bye"
    );
}

#[test]
fn more_labels_and_token_formats() {
    let key40 = ["wJalrXUtnFEMI", "/K7MDENG/bPxRfiCYEXAMPLEKEY"].concat();
    let cases = [
        format!("PGPASSWORD={}", "hunter2x"),
        format!("AWS_SECRET_ACCESS_KEY={key40}"),
        format!("rootpw={}", "Abc12345"),
        format!("pw: {}", "Abc12345"),
        format!("credential: {}", "Abc12345x"),
        format!("sessionid={}", "Abc123Def456"),
        format!("PHPSESSID={}", "abcdef0123456789"),
        format!("MYSQL_PWD={}", "hunter2x"),
    ];
    for input in cases {
        let value = input.split(['=', ':']).nth(1).unwrap().trim().to_owned();
        let out = strict(&input);
        assert_eq!(out, "[redacted:secret]", "{input}");
        let std = standard(&input);
        assert!(!std.contains(&value), "{std}");
        assert!(std.contains("[redacted:secret]"), "{std}");
    }
    let glpat = ["glpat-", "abcdefghij0123456789"].concat();
    let npm = ["npm_", "abcdefghijklmnopqrstuvwxyz0123456789"].concat();
    let sg = [
        "SG.",
        "abcdefghijklmnopqrstuv",
        ".",
        "abcdefghijklmnopqrstuvwxyz0123456789abcdefg",
    ]
    .concat();
    for t in [glpat, npm, sg] {
        strict_is(&format!("token {t} here"), "token [redacted:secret] here");
    }
    // Words that only end in a label are not labels.
    for s in ["compass: north", "bypass=ok1", "PASSENGER: Alice"] {
        assert_eq!(strict(s), s, "{s}");
    }
}

#[test]
fn authorization_headers() {
    let basic = ["dXNlcjpw", "YXNzd29yZA=="].concat();
    let token = ["abcdef", "0123456789"].concat();
    let bearer = ["abcdefghijklmnop", "1234567890"].concat();
    for (input, std) in [
        (
            format!("Authorization: Basic {basic}"),
            "Authorization: Basic [redacted:secret]",
        ),
        (
            format!("Authorization: Token {token}"),
            "Authorization: Token [redacted:secret]",
        ),
        (
            format!("authorization=Bearer {bearer}"),
            "authorization=Bearer [redacted:secret]",
        ),
    ] {
        assert_eq!(strict(&input), "[redacted:secret]", "{input}");
        assert_eq!(standard(&input), std, "{input}");
    }
    assert_eq!(strict("Authorization: granted"), "Authorization: granted");
}

/// `scheme://user:password@host`, built at run time so no source line holds a credential.
fn url_with(scheme: &str, user: &str, password: &str, host: &str) -> String {
    [scheme, "://", user, ":", password, "@", host].concat()
}

#[test]
fn url_credentials_are_removed_with_any_password_characters() {
    let pw = ["p@ss", "/w0rd!"].concat();
    let url = url_with("postgres", "admin", &pw, "db.internal:5432/app");
    assert_eq!(
        strict(&url),
        "postgres://[redacted:secret]@db.internal:5432/app"
    );
    assert_eq!(
        standard(&url),
        "postgres://admin:[redacted:secret]@db.internal:5432/app"
    );
    let defanged = url_with("hxxp", "bob", "secret99", "example[.]com/path");
    assert_eq!(
        strict(&defanged),
        "hxxp://[redacted:secret]@example[.]com/path"
    );
    let colon_pw = ["Pa55", ":", "w0rd"].concat();
    let std = standard(&url_with("ftp", "u", &colon_pw, "files.example.org/"));
    assert_eq!(std, "ftp://u:[redacted:secret]@files.example.org/");
    // No password characters or first letters show at Standard.
    assert!(!standard(&url_with("https", "u", "zq9", "host.example/")).contains("z"));
    // A port is not a password, and a plain URL is not changed.
    for s in [
        "http://host:8080/path",
        "http://host:8080/a@b",
        "https://example.org/a?b=c",
        "see ://x and :// and ://@",
    ] {
        assert_eq!(strict(s), s, "{s}");
    }
    strict_is(&url, "postgres://[redacted:secret]@db.internal:5432/app");
}

#[test]
fn strict_takes_the_rest_of_a_passphrase_line() {
    assert_eq!(
        strict("password: correct horse battery staple. Then log in"),
        "[redacted:secret]. Then log in"
    );
    assert_eq!(
        standard("password: correct horse battery staple. Then log in"),
        "password: [redacted:secret] horse battery staple. Then log in"
    );
    assert_eq!(
        strict("passphrase = my long secret words\nnext line"),
        "[redacted:secret]\nnext line"
    );
    // At most 100 characters.
    let long = format!("password: {}", "word ".repeat(40));
    let out = strict(&long);
    assert!(out.starts_with("[redacted:secret]"), "{out}");
    assert!(out.len() > 50, "the cap leaves the tail: {out}");
    // A one-word value is as before.
    assert_eq!(strict("password: hunter22"), "[redacted:secret]");
    // A quoted value ends at its quote.
    assert_eq!(
        strict("password: \"two words\" and more"),
        "[redacted:secret] and more"
    );
}

#[test]
fn special_scan_crosses_one_newline_and_splits_at_dot_without_space() {
    for s in [
        "Maria Gonzalez\nwas diagnosed with cancer.",
        "Anna Petrov\nhas cancer",
        "Anna Petrov,\nwho has cancer",
    ] {
        assert_eq!(strict(s), "[withheld:special]", "{s}");
        assert_eq!(standard(s), "[withheld:special]", "{s}");
    }
    // A blank line still ends the sentence.
    for s in [
        "Maria Gonzalez\n\nwas diagnosed with cancer.",
        "Anna Petrov visited Oslo.She has cancer research notes.",
        "Anna Petrov visited Oslo\u{2026} She has cancer research notes.",
        "Anna Petrov visited Oslo.\u{2026}She has cancer research notes.",
    ] {
        assert_eq!(standard(s), s, "{s}");
    }
    assert_eq!(
        standard("Anna Petrov has cancer.She lives in Oslo."),
        "[withheld:special]She lives in Oslo."
    );
    assert_eq!(
        standard("Anna Petrov has cancer\u{2026}She lives in Oslo."),
        "[withheld:special]She lives in Oslo."
    );
}

#[test]
fn more_cues() {
    for cue in [
        "is Jewish",
        "is a Jew",
        "follows Hinduism",
        "is a Hindu",
        "is Orthodox",
        "is a Methodist",
        "is an Evangelical",
        "votes Labour",
        "is a Jehovah's witness",
        "is HIV-positive",
        "is hiv-positive",
        "is a Zionist",
    ] {
        let s = format!("Dana Levi {cue}.");
        assert_eq!(standard(&s), "[withheld:special]", "{s}");
    }
}

#[test]
fn special_window_edges() {
    // Distance in words from the name to the cue.
    let filler = |n: usize| vec!["x"; n].join(" ");
    // Standard: two capitalized words, the cue within 6 words of the last one.
    let near = format!("Maria Gonzalez {} cancer.", filler(5));
    let far = format!("Maria Gonzalez {} cancer.", filler(6));
    assert_eq!(standard(&near), "[withheld:special]");
    assert_eq!(standard(&far), far);
    // Strict: one capitalized word, the cue within 12 words.
    let near = format!("Maria {} cancer.", filler(11));
    let far = format!("Maria {} cancer.", filler(12));
    assert_eq!(strict(&near), "[withheld:special]");
    assert_eq!(strict(&far), far);
    // The Strict window is wider than the Standard window for a full name too.
    let mid = format!("Maria Gonzalez {} cancer.", filler(9));
    assert_eq!(strict(&mid), "[withheld:special]");
    assert_eq!(standard(&mid), mid);
}

#[test]
fn joined_findings_leave_nothing_and_are_counted() {
    let r = redact("12 Main Street+john@example.com", Level::Strict, NO_DOMAINS);
    assert_eq!(r.text, "[redacted:address]");
    assert!(!r.text.contains("john"));
    assert_eq!(r.report.count(Class::Address), 1);
    assert_eq!(r.report.count(Class::Email), 1);
    assert_eq!(r.report.total(), 2);
    let r = redact(
        "12 Main Street+john@example.com",
        Level::Standard,
        NO_DOMAINS,
    );
    assert!(!r.text.contains("john"), "{}", r.text);
    assert!(!r.text.contains("+john@example.com"), "{}", r.text);
}

#[test]
fn trailing_quote_after_street_suffix() {
    assert_eq!(strict("12 Main Street'"), "[redacted:address]'");
    assert_eq!(strict("'12 Main Street'"), "'[redacted:address]'");
    assert_eq!(standard("12 Main Street'"), "*** Main Street'");
}

#[test]
fn bare_dashed_ssn_is_redacted_even_without_context() {
    // Accepted false positive: a part number shaped like an SSN.
    assert_eq!(strict("build 123-45-6789"), "build [redacted:id]");
}

#[test]
fn a_name_of_one_word_does_not_reach_over_a_line_break() {
    for s in [
        "Dmitri\nwas diagnosed with cancer",
        "was diagnosed with cancer\nDmitri",
    ] {
        assert_eq!(strict(s), s, "{s}");
    }
    // The same on one line is found at `Strict`.
    assert_eq!(
        strict("Dmitri was diagnosed with cancer"),
        "[withheld:special]"
    );
}

#[test]
fn a_data_line_before_a_name_does_not_join_the_name() {
    for (input, want) in [
        (
            "Address: 5606 Willow Ave\nDmitri Haddad was diagnosed with diabetes",
            "Address: [redacted:address]\n[withheld:special]",
        ),
        (
            "he lives at 8333 Harbor Street now\nThe festival said that is of Hispanic ethnicity was discussed.",
            "he lives at [redacted:address] now\nThe festival said that is of Hispanic ethnicity was discussed.",
        ),
    ] {
        assert_eq!(strict(input), want, "{input}");
    }
}

#[test]
fn a_masked_address_line_does_not_change_the_special_scan_on_a_second_pass() {
    let input = "he lives at 12 Mill Lane now\nMaria is receiving chemotherapy.";
    let once = standard(input);
    assert_eq!(standard(&once), once);
}

#[test]
fn redacted_url_credentials_are_not_found_again() {
    let input = format!(
        "see {}",
        url_with("http", "alice", "pa55word", "host.example/x")
    );
    for level in [Level::Strict, Level::Standard] {
        let once = redact(&input, level, NO_DOMAINS);
        assert_eq!(once.report.count(Class::Secret), 1);
        let twice = redact(&once.text, level, NO_DOMAINS);
        assert_eq!(twice.report.total(), 0, "{}", once.text);
        assert_eq!(twice.text, once.text);
    }
}
