//! Unit tests for `catalog`. Every address here is generated: a key derived from a counter, a
//! real checksum, version 3. The Tor Project address is the only real one.

use sha3::{Digest as _, Sha3_256};

use super::*;

/// A Tor Project address, valid independent of this crate's own code.
const TOR_PROJECT: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

fn encode_label(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    out
}

fn checksum(key: &[u8; 32], version: u8) -> [u8; 2] {
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(key);
    h.update([version]);
    let d = h.finalize();
    [d[0], d[1]]
}

fn key(n: u32) -> [u8; 32] {
    *Digest::sha256(format!("onion-researcher synthetic fixture {n}").as_bytes()).as_bytes()
}

fn host_from_parts(key: &[u8; 32], sum: [u8; 2], version: u8) -> String {
    let mut bytes = key.to_vec();
    bytes.extend_from_slice(&sum);
    bytes.push(version);
    format!("{}.onion", encode_label(&bytes))
}

/// A valid generated v3 host. Same derivation as `tests/fixtures/catalog/`.
fn host(n: u32) -> String {
    let k = key(n);
    host_from_parts(&k, checksum(&k, 3), 3)
}

fn request(format: Format) -> ImportRequest<'static> {
    ImportRequest {
        format,
        source_label: "synthetic test list",
        license_note: "synthetic test data, no license",
        category: None,
        imported_at: 1_700_000_000,
    }
}

fn run(format: Format, text: &str) -> Catalog {
    import(text.as_bytes(), &request(format)).unwrap()
}

fn hosts(c: &Catalog) -> Vec<String> {
    c.entries
        .iter()
        .map(|e| e.address.host().to_owned())
        .collect()
}

/// Every string an import holds: addresses, names, tags and provenance. `Debug` hides them, so
/// leak checks read the fields.
fn text_of(c: &Catalog) -> String {
    let mut out = format!(
        "{} {} {}",
        c.provenance.source_label,
        c.provenance.license_note,
        c.provenance.format.code()
    );
    for e in &c.entries {
        out.push(' ');
        out.push_str(e.address.host());
        out.push(' ');
        out.push_str(e.name.as_deref().unwrap_or(""));
        out.push(' ');
        out.push_str(&e.tags.join(" "));
    }
    out
}

fn entry(c: &Catalog, n: u32) -> &CatalogEntry {
    let h = host(n);
    c.entries
        .iter()
        .find(|e| e.address.host() == h)
        .unwrap_or_else(|| panic!("no entry for seed {n}"))
}

// ---- host_from_target

#[test]
fn generator_makes_valid_addresses_and_the_tor_address_parses() {
    for n in 0..50 {
        assert!(OnionAddress::parse(&host(n)).is_ok(), "seed {n}");
    }
    assert!(OnionAddress::parse(TOR_PROJECT).is_ok());
}

#[test]
fn target_stores_the_host_only() {
    let a = host(1);
    let upper = a.to_ascii_uppercase();
    // (input, dropped a path, query, fragment or default port, dropped a non-default port)
    let rows: Vec<(String, bool, bool)> = vec![
        (a.clone(), false, false),
        (format!("http://{a}"), false, false),
        (format!("http://{a}/"), false, false),
        (format!("https://{a}/"), false, false),
        (format!("HTTPS://{upper}/"), false, false),
        (format!("<http://{a}/>"), false, false),
        (format!("  {a}  "), false, false),
        (format!("{a}."), false, false),
        (format!("{a}:80"), true, false),
        (format!("http://{a}:80/"), true, false),
        (format!("https://{a}:443/"), true, false),
        (format!("{a}:8080"), false, true),
        (format!("https://{a}:80/"), false, true),
        (format!("http://{a}:443/"), false, true),
        (format!("http://{a}:8080/x/y?q=1#f"), true, true),
        (format!("http://{a}/path"), true, false),
        (format!("http://{a}?q=1"), true, false),
        (format!("http://{a}/#frag"), true, false),
    ];
    for (input, parts, port) in rows {
        let (addr, got) = host_from_target(&input).unwrap_or_else(|r| panic!("{input}: {r:?}"));
        assert_eq!(addr.host(), a, "{input}");
        assert_eq!(got, Dropped { parts, port }, "{input}");
    }
}

#[test]
fn target_refusals_each_have_their_reason() {
    let a = host(2);
    let k = key(2);
    let good_sum = checksum(&k, 3);
    let bad_sum = host_from_parts(&k, [good_sum[0] ^ 1, good_sum[1]], 3);
    let bad_version = host_from_parts(&k, checksum(&k, 2), 2);
    let label = a.strip_suffix(".onion").unwrap();
    let v2 = "abcdefghijklmnop.onion";
    let long = format!("{label}a.onion");
    let not_base32 = format!("1{}.onion", &label[1..]);

    let rows: Vec<(String, Reason)> = vec![
        // no address
        (String::new(), Reason::NoAddress),
        ("   ".into(), Reason::NoAddress),
        ("http://".into(), Reason::NoAddress),
        ("http:///path".into(), Reason::NoAddress),
        // clearnet
        ("https://example.com/".into(), Reason::NotOnion),
        (format!("http://example.com/{a}"), Reason::NotOnion),
        (format!("http://{a}.example.com/"), Reason::NotOnion),
        (format!("http://evil.example#@{a}"), Reason::NotOnion),
        ("http://127.0.0.1/".into(), Reason::NotOnion),
        ("http://[::1]:80/".into(), Reason::BadCharacters),
        ("javascript:alert(1)".into(), Reason::NotOnion),
        ("mailto:someone@example.com".into(), Reason::Userinfo),
        // other schemes
        (format!("ftp://{a}/"), Reason::BadScheme),
        (format!("gopher://{a}/"), Reason::BadScheme),
        ("file:///etc/passwd".into(), Reason::BadScheme),
        // userinfo tricks
        (format!("http://user@{a}/"), Reason::Userinfo),
        (format!("http://user{}pw@{a}/", ':'), Reason::Userinfo),
        (format!("http://{a}@evil.example/"), Reason::Userinfo),
        (format!("http://evil.example\\@{a}/"), Reason::Userinfo),
        // ports
        (format!("{a}:"), Reason::BadPort),
        (format!("{a}:abc"), Reason::BadPort),
        (format!("{a}:0"), Reason::BadPort),
        (format!("{a}:65536"), Reason::BadPort),
        (format!("{a}:123456"), Reason::BadPort),
        (format!("{a}:-1"), Reason::BadPort),
        (format!("{a}:80:80"), Reason::BadPort),
        // subdomains
        (format!("www.{a}"), Reason::Subdomain),
        (format!("http://sub.{a}/"), Reason::Subdomain),
        // v2, short and long labels
        (v2.into(), Reason::V2),
        (format!("http://{v2}/"), Reason::V2),
        ("abc.onion".into(), Reason::BadLength),
        (long, Reason::BadLength),
        // characters
        (not_base32, Reason::BadCharacters),
        (format!("{a}%2f.evil.example"), Reason::BadCharacters),
        ("xn--e1afmkfd.onion".into(), Reason::BadCharacters),
        ("http://ex\u{e4}mple.onion/".into(), Reason::BadCharacters),
        (format!("http://{a}\\.evil.example/"), Reason::BadCharacters),
        (format!("{a} evil"), Reason::BadCharacters),
        (format!("{a}\u{7}"), Reason::BadCharacters),
        // checksum and version
        (bad_sum, Reason::BadChecksum),
        (bad_version, Reason::BadChecksum),
    ];
    for (input, reason) in rows {
        assert_eq!(
            host_from_target(&input).map(|(a, _)| a.host().to_owned()),
            Err(reason),
            "{input:?}"
        );
    }
}

// ---- formats

#[test]
fn markdown_tables() {
    let (a, b, c, d, e, f) = (host(1), host(2), host(3), host(4), host(5), host(6));
    let text = format!(
        "# Leak sites\n\
         \n\
         | Name | Status | Notes |\n\
         | --- | :-: | --- |\n\
         | [Alpha]( http://{a}/ ) | ONLINE | admin:CRED-LEAK-MARKER |\n\
         | http://{b}/ | offline | |\n\
         | [Gamma](http://{c}/path) | VALID\n\
         | Delta mirror http://{d} |\n\
         | [Epsilon](https://example.com) | ONLINE | |\n\
         | no link here | ONLINE |\n\
         | [A \\| B](http://{f}/) | ** EXPIRED ** |\n\
         \n\
         text between the tables\n\
         \n\
         | Group | Link | Status |\n\
         |---|---|---|\n\
         | Beta | [click](http://{e}/) | EXPIRED |\n"
    );
    let c = run(Format::MarkdownTable, &text);
    assert_eq!(hosts(&c), [a, b, host(3), d, f, e]);
    assert_eq!(entry(&c, 1).name.as_deref(), Some("Alpha"));
    assert_eq!(entry(&c, 1).status, StatusHint::Online);
    assert_eq!(entry(&c, 2).name, None);
    assert_eq!(entry(&c, 2).status, StatusHint::Offline);
    assert_eq!(entry(&c, 3).name.as_deref(), Some("Gamma"));
    assert_eq!(entry(&c, 3).status, StatusHint::Online);
    assert_eq!(entry(&c, 4).name, None);
    assert_eq!(entry(&c, 4).status, StatusHint::Unknown);
    assert_eq!(entry(&c, 6).name.as_deref(), Some("A | B"));
    assert_eq!(entry(&c, 6).status, StatusHint::Offline);
    assert_eq!(entry(&c, 5).name.as_deref(), Some("Beta"));
    assert_eq!(entry(&c, 5).status, StatusHint::Offline);
    assert_eq!(c.report.rows_seen, 8);
    assert_eq!(c.report.accepted, 6);
    assert_eq!(c.report.rejected.get(Reason::NotOnion), 1);
    assert_eq!(c.report.rejected.get(Reason::NoAddress), 1);
    assert_eq!(c.report.rejected.total(), 2);
    assert_eq!(c.report.url_parts_dropped, 1);
    assert!(!text_of(&c).contains("CRED-LEAK-MARKER"));
}

#[test]
fn markdown_reads_only_name_link_and_status_columns() {
    let a = host(1);
    let b = host(2);
    let text = format!(
        "| Name | Username | Password | Link | Status | Cookie |\n\
         |---|---|---|---|---|---|\n\
         | Alpha | CRED-USER-MARKER | CRED-PASS-MARKER | [x](http://{a}/) | ONLINE | CRED-COOKIE-MARKER |\n\
         | Bravo | CRED-USER-MARKER | CRED-PASS-MARKER | | ONLINE | http://{b}/ |\n\
         | Charlie | http://{b}/ | CRED-PASS-MARKER |\n"
    );
    let c = run(Format::MarkdownTable, &text);
    assert_eq!(hosts(&c), vec![a]);
    assert_eq!(c.entries[0].name.as_deref(), Some("Alpha"));
    // The other two rows had an address only in a column that is not read.
    assert_eq!(c.report.rejected.get(Reason::NoAddress), 2);
    let dump = text_of(&c);
    assert!(!dump.contains("CRED-"), "{dump}");
}

#[test]
fn markdown_header_words_are_matched_whole() {
    let (a, b) = (host(1), host(2));
    // `Username` is not a name column and `Hostname` is not a link column.
    let text = format!(
        "| Id | Username | Hostname | Link | Status |\n|---|---|---|---|---|\n\
         | row-1 | CRED-USER-MARKER | http://{b}/ | [x](http://{a}/) | ONLINE |\n"
    );
    let c = run(Format::MarkdownTable, &text);
    assert_eq!(hosts(&c), vec![a]);
    // `Id` is not a name word either, and `Username` must not take its place.
    assert_eq!(c.entries[0].name, None);
    assert_eq!(c.entries[0].status, StatusHint::Online);
    assert!(!text_of(&c).contains("CRED-"));
}

#[test]
fn markdown_link_falls_back_to_the_name_cell() {
    let a = host(1);
    let text = format!("| Name | Link |\n|---|---|\n| [Alpha](http://{a}/) | N/A |\n");
    let c = run(Format::MarkdownTable, &text);
    assert_eq!(hosts(&c), vec![a]);
    assert_eq!(c.entries[0].name.as_deref(), Some("Alpha"));
}

#[test]
fn markdown_cells_over_the_cap_refuse_their_row() {
    let a = host(1);
    let long = "n".repeat(MAX_FIELD_BYTES + 1);
    let ok = "n".repeat(MAX_FIELD_BYTES - 120);
    let text = format!(
        "| Name | Status |\n|---|---|\n\
         | [{long}](http://{a}/) | ONLINE |\n\
         | [{ok}](http://{a}/) | ONLINE |\n\
         | http://{a}/ | {long} |\n"
    );
    let c = run(Format::MarkdownTable, &text);
    assert_eq!(c.report.rejected.get(Reason::FieldTooLong), 2);
    assert_eq!(c.report.accepted, 1);
}

#[test]
fn markdown_without_a_name_header_gives_no_names() {
    let (a, b) = (host(1), host(2));
    // None of these headers is a name word, so no cell is a name. The report counts the tables.
    let text = format!(
        "| Email | Password | Onion |\n|---|---|---|\n\
         | bob@x.com | CRED-PASS-MARKER | [site](http://{a}/) |\n\
         \n\
         | Credentials | Link |\n|---|---|\n\
         | bob:hunter2 | http://{b}/ |\n\
         \n\
         | Foo | Bar |\n|---|---|\n\
         | [Alpha](http://{a}/) | ONLINE |\n"
    );
    let c = run(Format::MarkdownTable, &text);
    assert_eq!(hosts(&c), vec![a, b]);
    assert!(c.entries.iter().all(|e| e.name.is_none()));
    assert_eq!(c.report.no_recognised_header, 3);
    assert_eq!(c.report.accepted, 3);
    let dump = text_of(&c);
    for marker in ["bob", "hunter2", "CRED-", "site", "Alpha"] {
        assert!(!dump.contains(marker), "{marker}");
    }
    // A table with a name header is not counted.
    let ok = run(
        Format::MarkdownTable,
        &format!(
            "| Name | Link |\n|---|---|\n| Alpha | http://{}/ |\n",
            host(3)
        ),
    );
    assert_eq!(ok.report.no_recognised_header, 0);
    assert_eq!(ok.entries[0].name.as_deref(), Some("Alpha"));
}

#[test]
fn markdown_lines_outside_tables_are_ignored() {
    let a = host(1);
    let text = format!("http://{a}/\n[x](http://{a}/)\n- [y](http://{a}/)\n");
    let c = run(Format::MarkdownTable, &text);
    assert!(c.entries.is_empty());
    assert_eq!(c.report.rows_seen, 0);
}

#[test]
fn csv_rows() {
    let (a, b, c) = (host(1), host(2), host(3));
    let text = format!(
        "category,flaky,site_name,onion_url,onion_name,proof_url,comment\r\n\
         Search Engines,,\"Alpha, Inc\",http://{a}/,alpha,https://example.com/p,\"note, with \"\"quotes\"\"\r\nand a newline CRED-LEAK-MARKER\"\r\n\
         Forums,1,,http://{b}/,Bravo Onion,,\r\n\
         \r\n\
         Markets,,Charlie,https://example.com/,,,\r\n\
         Markets,,Delta,http://{c}/,,,,extra,columns,CRED-LEAK-MARKER\r\n"
    );
    let cat = run(Format::MasterCsv, &text);
    assert_eq!(hosts(&cat), [a, b, c]);
    assert_eq!(entry(&cat, 1).name.as_deref(), Some("Alpha, Inc"));
    assert_eq!(entry(&cat, 1).tags, ["search-engines"]);
    assert_eq!(entry(&cat, 2).name.as_deref(), Some("Bravo Onion"));
    assert_eq!(entry(&cat, 2).tags, ["forums"]);
    assert_eq!(entry(&cat, 3).name.as_deref(), Some("Delta"));
    assert_eq!(entry(&cat, 3).tags, ["markets"]);
    assert!(
        cat.entries
            .iter()
            .all(|e| e.status == StatusHint::Unknown && e.source_kind == Format::MasterCsv)
    );
    assert_eq!(cat.report.rows_seen, 4);
    assert_eq!(cat.report.rejected.get(Reason::NotOnion), 1);
    assert!(!text_of(&cat).contains("CRED-LEAK-MARKER"));
}

#[test]
fn csv_finds_columns_by_name_in_any_order() {
    let a = host(1);
    let text = format!("\u{feff}id, Onion_URL ,extra,SITE_NAME\n7,{a},x,Alpha\n8,,x,No address\n");
    let c = run(Format::MasterCsv, &text);
    assert_eq!(c.entries[0].name.as_deref(), Some("Alpha"));
    assert_eq!(c.report.rejected.get(Reason::NoAddress), 1);
}

#[test]
fn csv_header_errors() {
    for text in ["", "\n\n", "category,site_name\nx,y\n", "a,b,c"] {
        assert_eq!(
            import(text.as_bytes(), &request(Format::MasterCsv)).unwrap_err(),
            ImportError::BadHeader,
            "{text:?}"
        );
    }
}

#[test]
fn csv_known_false_rows() {
    let a = host(1);
    let long = "x".repeat(MAX_FIELD_BYTES + 1);
    let text = format!(
        "onion_url,site_name\n\
         http://{a}/,\"bad\u{7}name\"\n\
         http://{a}/,{long}\n\
         {long},ok\n\
         http://{a}/,\"esc\u{1b}[0m\"\n"
    );
    let c = run(Format::MasterCsv, &text);
    assert!(c.entries.is_empty());
    assert_eq!(c.report.rejected.get(Reason::NameControlChars), 2);
    assert_eq!(c.report.rejected.get(Reason::FieldTooLong), 2);
    assert_eq!(c.report.rejected.total(), 4);
    assert_eq!(c.report.rows_seen, 4);
}

#[test]
fn csv_unterminated_quote_refuses_the_whole_file() {
    let a = host(1);
    let b = host(2);
    for text in [
        // Valid rows, then a quote that never closes.
        format!("onion_url,site_name\nhttp://{a}/,ok\nhttp://{b}/,\"never closed\n"),
        // A quote in the middle swallows every row after it.
        format!("onion_url,site_name\nhttp://{a}/,\"oops\nhttp://{b}/,ok\nhttp://{a}/,ok\n"),
        format!("onion_url,site_name\n\"unterminated,quote\nhttp://{a}/,still inside\n"),
        // The header itself.
        format!("onion_url,\"site_name\nhttp://{a}/,x\n"),
        "\"onion_url\n".to_owned(),
    ] {
        assert_eq!(
            import(text.as_bytes(), &request(Format::MasterCsv)).unwrap_err(),
            ImportError::MalformedCsv,
            "{text:?}"
        );
    }
    // A closed quote with a line break inside is fine.
    let ok = format!("onion_url,site_name\nhttp://{a}/,\"two\nlines\"\nhttp://{b}/,ok\n");
    assert_eq!(run(Format::MasterCsv, &ok).entries.len(), 2);
}

#[test]
fn tabs_and_line_breaks_in_names_become_spaces() {
    let (a, b) = (host(1), host(2));
    let text = format!(
        "onion_url,site_name\nhttp://{a}/,\"two\nlines\r\nand\ttab\"\nhttp://{b}/,\"  tab\tname \"\n"
    );
    let c = run(Format::MasterCsv, &text);
    assert_eq!(entry(&c, 1).name.as_deref(), Some("two lines and tab"));
    assert_eq!(entry(&c, 2).name.as_deref(), Some("tab name"));
    assert_eq!(c.report.rejected.total(), 0);
}

#[test]
fn csv_reader_quoting_rules() {
    let a = host(1);
    // After a closing quote, the rest up to the comma is kept. A quote in an unquoted field is text.
    let text = format!("onion_url,site_name\nhttp://{a}/,\"ab\"cd\nhttp://{a}/,a\"b\n");
    let c = run(Format::MasterCsv, &text);
    assert_eq!(c.entries.len(), 1);
    assert_eq!(c.entries[0].name.as_deref(), Some("abcd"));
}

#[test]
fn address_list() {
    let (a, b) = (host(1), host(2));
    let text = format!(
        "# comment\r\n\
         \r\n\
         {a}\r\n\
         http://{b}/some/path\n\
         \t{a}\t\n\
         https://example.com/\n\
         {a} trailing words\n\
         http://user@{b}/\n"
    );
    let c = run(Format::AddressList, &text);
    assert_eq!(hosts(&c), [a, b]);
    assert!(c.entries.iter().all(|e| e.name.is_none()));
    assert_eq!(c.report.rows_seen, 6);
    assert_eq!(c.report.duplicates_merged, 1);
    assert_eq!(c.report.url_parts_dropped, 1);
    assert_eq!(c.report.rejected.get(Reason::NotOnion), 1);
    assert_eq!(c.report.rejected.get(Reason::BadCharacters), 1);
    assert_eq!(c.report.rejected.get(Reason::Userinfo), 1);
}

#[test]
fn torproject_html() {
    let (b, c2, d) = (host(2), host(3), host(4));
    let text = format!(
        "<html><body><ul>\n\
         <li id=\"Tor Project\"><a href=\"http://{TOR_PROJECT}/\">Tor</a> <a href=\"http://{TOR_PROJECT}/\">m</a></li>\n\
         <li id=blog>Blog: <a href='http://{b}/'>b</a> and <a href=\"https://example.com/x\">x</a></li>\n\
         <li id='none'>no urls here</li>\n\
         <link rel=\"stylesheet\" href=\"http://{d}/\">\n\
         <LI ID=\"Upper\"><A HREF='http://{c2}/'>c</A>\n\
         <li><a class=x href=http://{d}/>unnamed</a>\n\
         </ul><p><a href=\"http://{b}/\">outside the list</a></p></body></html>\n"
    );
    let c = run(Format::TorProjectHtml, &text);
    assert_eq!(
        hosts(&c),
        [TOR_PROJECT.to_owned(), b.clone(), c2.clone(), d.clone()]
    );
    assert_eq!(c.entries[0].name.as_deref(), Some("Tor Project"));
    assert_eq!(entry(&c, 2).name.as_deref(), Some("blog"));
    assert_eq!(entry(&c, 3).name.as_deref(), Some("Upper"));
    assert_eq!(entry(&c, 4).name, None);
    assert_eq!(c.report.duplicates_merged, 1);
    assert_eq!(c.report.rejected.get(Reason::NotOnion), 1);
}

#[test]
fn html_tags_that_start_with_li_are_not_items() {
    let (a, b) = (host(1), host(2));
    let text = format!(
        "<link rel=\"x\" href=\"http://{a}/\">\n<meta content=\"http://{a}/\"> <line><a href=\"http://{a}/\">x</a>\n\
         <li id=\"real\"><a href=\"http://{b}/\">x</a></li>"
    );
    let c = run(Format::TorProjectHtml, &text);
    assert_eq!(hosts(&c), vec![b]);
    assert_eq!(c.entries[0].name.as_deref(), Some("real"));
}

#[test]
fn html_reads_only_the_li_id_and_anchor_href() {
    let (a, b) = (host(1), host(2));
    let good = format!("<li id=\"ok\"><a href=\"http://{b}/\">b</a></li>");
    // Each snippet holds an address `a` that must not be read, then the good item.
    let leaks: Vec<String> = vec![
        format!("<ul><li id=x><!-- <a href=\"http://{a}/\">x</a> --></li></ul>"),
        format!("<!-- <ul><li id=x><a href=\"http://{a}/\">x</a></li></ul> -->"),
        format!("<ul><li id=x><!----><!-- a --><!-- <a href=\"http://{a}/\"> --></li></ul>"),
        format!("<ul><li id=x><script>var s = \"<a href='http://{a}/'>x</a>\";</script></li></ul>"),
        format!(
            "<ul><li id=x><SCRIPT type=text/javascript>document.write('<a href=\"http://{a}/\">')</Script></li></ul>"
        ),
        format!(
            "<ul><li id=x><style>a {{ background: url(http://{a}/) }} <a href=\"http://{a}/\"></style></li></ul>"
        ),
        format!("<script><li id=y><a href=\"http://{a}/\"></script>"),
        format!("<ul><li id=x>text http://{a}/ and https://{a}/x</li></ul>"),
        format!("<ul><li id=x data-url=\"http://{a}/\" title='http://{a}/'>x</li></ul>"),
        format!(
            "<ul><li id=x><img src=\"http://{a}/p.png\"><link href=\"http://{a}/\"><form action=\"http://{a}/\"></form></li></ul>"
        ),
        format!(
            "<ul><li id=x><a data-href=\"http://{a}/\" title=\"http://{a}/\" name=http://{a}/>x</a></li></ul>"
        ),
        format!("<ul><li id=x><area href=\"http://{a}/\"><abbr href=\"http://{a}/\"></li></ul>"),
        format!("<p><a href=\"http://{a}/\">before any list</a></p><ul></ul>"),
        format!("<ul><li id=x></li><a href=\"http://{a}/\">after the item</a></ul>"),
        format!("<ul><li id=x></ul><a href=\"http://{a}/\">after the list</a>"),
    ];
    for leak in leaks {
        let c = run(Format::TorProjectHtml, &format!("{leak}\n<ul>{good}</ul>"));
        assert_eq!(hosts(&c), vec![b.clone()], "{leak}");
        assert_eq!(c.entries[0].name.as_deref(), Some("ok"), "{leak}");
        assert!(!text_of(&c).contains(&a), "{leak}");
    }
    // An unterminated comment or script hides the rest of the input.
    for hide in ["<!-- ", "<script>"] {
        let c = run(Format::TorProjectHtml, &format!("{hide}\n<ul>{good}</ul>"));
        assert!(c.entries.is_empty(), "{hide}");
    }
    // A `>` inside a quoted value does not end the tag.
    let tricky =
        format!("<ul><li id=\"p>q\"><a title=\"x>y\" href=\"http://{b}/\">b</a></li></ul>");
    let c = run(Format::TorProjectHtml, &tricky);
    assert_eq!(hosts(&c), vec![b]);
    assert_eq!(c.entries[0].name.as_deref(), Some("p>q"));
}

// ---- merging, tags, names

#[test]
fn duplicates_merge_names_tags_and_status() {
    let a = host(1);
    let text = format!(
        "category,site_name,onion_url\n\
         Forums,,http://{a}/\n\
         \"Markets & Vendors\",Second,http://{a}/x\n\
         Forums,Third,{a}\n"
    );
    let req = ImportRequest {
        category: Some("Leak Sites"),
        ..request(Format::MasterCsv)
    };
    let c = import(text.as_bytes(), &req).unwrap();
    assert_eq!(c.entries.len(), 1);
    let e = &c.entries[0];
    assert_eq!(e.name.as_deref(), Some("Second"));
    assert_eq!(e.tags, ["forums", "leak-sites", "markets-vendors"]);
    assert_eq!(c.report.accepted, 3);
    assert_eq!(c.report.duplicates_merged, 2);
    assert_eq!(c.report.entries, 1);
    assert_eq!(c.provenance.entry_count, 1);
}

#[test]
fn duplicates_keep_the_strongest_status() {
    let a = host(1);
    for (order, want) in [
        (["OFFLINE", "ONLINE", "?"], StatusHint::Online),
        (["?", "OFFLINE", "?"], StatusHint::Offline),
        (["ONLINE", "OFFLINE", "OFFLINE"], StatusHint::Online),
        (["?", "?", "?"], StatusHint::Unknown),
    ] {
        let mut text = String::from("| Name | Status |\n|---|---|\n");
        for s in order {
            text.push_str(&format!("| http://{a}/ | {s} |\n"));
        }
        let c = run(Format::MarkdownTable, &text);
        assert_eq!(c.entries[0].status, want, "{order:?}");
    }
}

#[test]
fn status_words() {
    for (cell, want) in [
        ("ONLINE", StatusHint::Online),
        ("online", StatusHint::Online),
        (" Valid ", StatusHint::Online),
        ("**ONLINE**", StatusHint::Online),
        ("\u{1f7e2} ONLINE", StatusHint::Online),
        ("OFFLINE", StatusHint::Offline),
        ("expired", StatusHint::Offline),
        ("", StatusHint::Unknown),
        ("NOT ONLINE", StatusHint::Unknown),
        ("onlinex", StatusHint::Unknown),
        ("maybe", StatusHint::Unknown),
    ] {
        assert_eq!(StatusHint::from_cell(cell), want, "{cell:?}");
    }
    assert!(StatusHint::Online > StatusHint::Offline && StatusHint::Offline > StatusHint::Unknown);
}

#[test]
fn tags_are_normalized_and_bounded() {
    for (raw, want) in [
        ("Leak Sites", Some("leak-sites")),
        ("  Markets & Vendors ", Some("markets-vendors")),
        ("ransomware_gang", Some("ransomware-gang")),
        ("--x--", Some("x")),
        ("a/b.c", Some("a-b-c")),
        ("", None),
        ("   ", None),
        ("---", None),
        ("caf\u{e9}", None),
        ("a\u{7}b", None),
        ("a<b", None),
        // Markers, links, bidi marks and quotes are refused. A tag is `a-z0-9-` or nothing, so
        // the search result may show it outside a block.
        ("<<<UNTRUSTED_CONTENT nonce=00>>>", None),
        ("[x](http://e.example)", None),
        ("\u{202e}evil", None),
        ("say \"hi\"", None),
        ("a\nb", Some("a-b")),
    ] {
        let got = normalize_tag(raw);
        assert_eq!(got.as_deref(), want, "{raw:?}");
        if let Some(t) = got {
            assert!(
                t.len() <= MAX_TAG_CHARS
                    && t.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{t:?}"
            );
        }
    }
    assert_eq!(
        normalize_tag(&"a".repeat(100)).unwrap().len(),
        MAX_TAG_CHARS
    );
    assert_eq!(normalize_tag(&"a".repeat(MAX_TAG_INPUT_BYTES + 1)), None);

    let a = host(1);
    let mut text = String::from("category,onion_url\n");
    for i in 0..10 {
        text.push_str(&format!("cat{i},{a}\n"));
    }
    text.push_str(&format!("bad<tag,{a}\n"));
    let c = run(Format::MasterCsv, &text);
    assert_eq!(c.entries[0].tags.len(), MAX_TAGS);
    assert_eq!(c.entries[0].tags[0], "cat0");
    assert_eq!(c.report.tags_dropped, 10 - MAX_TAGS + 1);
}

#[test]
fn names_are_sanitized() {
    let a = host(1);
    let b = host(2);
    let long = "w".repeat(MAX_NAME_CHARS + 50);
    let text = format!(
        "onion_url,site_name\n\
         http://{a}/,\"<b>Bold</b>\u{202e} name\u{200b}  here\"\n\
         http://{b}/,{long}\n"
    );
    let c = run(Format::MasterCsv, &text);
    assert_eq!(entry(&c, 1).name.as_deref(), Some("Bold name here"));
    assert_eq!(entry(&c, 2).name.as_ref().unwrap().len(), MAX_NAME_CHARS);
    assert_eq!(c.report.names_sanitized, 1);
    assert_eq!(c.report.names_truncated, 1);
}

#[test]
fn names_that_are_only_a_link_or_markup_are_dropped() {
    let a = host(1);
    let b = host(2);
    let text = format!("onion_url,site_name\nhttp://{a}/,http://{b}/\nhttp://{b}/,<br>\n");
    let c = run(Format::MasterCsv, &text);
    assert!(c.entries.iter().all(|e| e.name.is_none()));
    assert!(!text_of(&c).contains("[onion link removed]"));
    // A dropped name is counted, not lost silently.
    assert_eq!(c.report.names_dropped, 2);
    assert_eq!(c.report.names_sanitized, 2);
}

#[test]
fn onion_tokens_are_stripped_from_names() {
    let a = host(1);
    let label = a.strip_suffix(".onion").unwrap();
    let bracket = format!("{label}[.]onion");
    let upper = a.to_ascii_uppercase();
    let p = ONION_TOKEN_PLACEHOLDER;
    let rows: Vec<(String, String, usize)> = vec![
        (a.clone(), p.into(), 1),
        (format!("Mirror of {a}"), format!("Mirror of {p}"), 1),
        (format!("{a} and {a}"), format!("{p} and {p}"), 2),
        (format!("({a})"), format!("({p})"), 1),
        (format!("{a}."), format!("{p}."), 1),
        (upper, p.into(), 1),
        (bracket, p.into(), 1),
        (format!("{label}[.]ONION/x"), format!("{p}/x"), 1),
        ("short.onion".into(), p.into(), 1),
        ("www.sub.example.onion".into(), p.into(), 1),
        ("www[.]sub[.]example[.]onion".into(), p.into(), 1),
        ("a-b.onion x".into(), format!("{p} x"), 1),
        ("x.onion.example.com".into(), format!("{p}.example.com"), 1),
        // Zero-width characters inside the label are removed by the sanitizer first.
        (
            format!("{}\u{200b}{}", &label[..20], &label[20..]) + ".onion",
            p.into(),
            1,
        ),
        // Not tokens.
        ("the .onion domain".into(), "the .onion domain".into(), 0),
        ("onion soup".into(), "onion soup".into(), 0),
        ("my.onions".into(), "my.onions".into(), 0),
        ("x.onion_y".into(), "x.onion_y".into(), 0),
        ("x.onion-y".into(), "x.onion-y".into(), 0),
        ("Onion Market".into(), "Onion Market".into(), 0),
        ("[.]onion".into(), "[.]onion".into(), 0),
    ];
    for (raw, want, tokens) in rows {
        let n = clean_name(&raw).unwrap().unwrap();
        let text = n.text.unwrap_or_else(|| ONION_TOKEN_PLACEHOLDER.to_owned());
        // A name that is only the placeholder is dropped, shown here as the placeholder.
        assert_eq!(text, want, "{raw:?}");
        assert_eq!(n.onion_tokens, tokens, "{raw:?}");
    }
    // URLs with a scheme are handled by the sanitizer.
    let n = clean_name(&format!("see http://{a}/path now"))
        .unwrap()
        .unwrap();
    assert!(!n.text.unwrap().contains(".onion"));
}

#[test]
fn a_name_stays_sanitized_after_the_placeholder_is_put_in() {
    // Defense in depth: the placeholder starts with `[`, and text before a token may end with a
    // character that, next to it, the sanitizer removes or rewrites. The stored name must be a
    // fixed point of the sanitizer.
    let a = host(1);
    for raw in [
        format!("look!{a}"),
        format!("look!{a} here"),
        format!("x!{a}(see this)"),
        format!("[label]{a}"),
        format!("[label]{a}(more)"),
        format!("a![b]{a}"),
    ] {
        let n = clean_name(&raw).unwrap().unwrap();
        let text = n.text.unwrap();
        assert!(!text.contains("!["), "{raw:?} gave {text:?}");
        assert!(!text.contains("]("), "{raw:?} gave {text:?}");
        assert_eq!(sanitize::sanitize(&text, sha256).text, text, "{raw:?}");
        assert_eq!(n.onion_tokens, 1, "{raw:?}");
    }
}

#[test]
fn onion_tokens_in_names_are_counted_and_never_stored() {
    let (a, b) = (host(1), host(2));
    let other = host(3);
    let text = format!(
        "onion_url,site_name\n\
         http://{a}/,Mirror of {other}\n\
         http://{b}/,{other}\n"
    );
    let c = run(Format::MasterCsv, &text);
    assert_eq!(
        entry(&c, 1).name.as_deref(),
        Some("Mirror of [onion removed]")
    );
    // A name that is only an address is dropped.
    assert_eq!(entry(&c, 2).name, None);
    assert_eq!(c.report.onion_tokens_removed, 2);
    assert_eq!(c.report.names_dropped, 1);
    assert_eq!(c.report.names_sanitized, 2);
    let dump = text_of(&c);
    assert!(!dump.contains(&other) && !dump.contains(&other[..16]));
}

#[test]
fn onion_text_cannot_become_a_tag() {
    let a = host(1);
    let other = host(3);
    let text = format!("category,onion_url\n{other},{a}\nOnion Sites,{a}\nx[.]onion,{a}\n");
    let c = run(Format::MasterCsv, &text);
    assert_eq!(c.entries[0].tags, ["onion-sites"]);
    assert_eq!(c.report.tags_dropped, 2);
}

#[test]
fn dropped_and_changed_names_are_counted() {
    let (a, b, c3) = (host(1), host(2), host(3));
    let text = format!(
        "onion_url,site_name\n\
         http://{a}/,<script></script>\n\
         http://{b}/,\u{200b}\u{200b}\n\
         http://{c3}/,Plain\n"
    );
    let c = run(Format::MasterCsv, &text);
    assert_eq!(c.report.accepted, 3);
    assert_eq!(c.report.names_dropped, 2);
    assert_eq!(c.report.names_sanitized, 2);
    assert!(c.entries.iter().filter(|e| e.name.is_some()).count() == 1);
}

#[test]
fn ports_are_counted_apart_from_other_url_parts() {
    let (a, b, c3, d) = (host(1), host(2), host(3), host(4));
    let text =
        format!("{a}\nhttp://{b}:8080/\nhttps://{c3}:443/x\nhttp://{d}:8080/p?q=1\n{a}:80\n");
    let c = run(Format::AddressList, &text);
    // url_parts_dropped: the https:443 row (default port and a path), the d row (path), a:80.
    assert_eq!(c.report.url_parts_dropped, 3);
    // port_dropped: the b and d rows.
    assert_eq!(c.report.port_dropped, 2);
}

#[test]
fn control_characters_in_names_refuse_the_row() {
    let a = host(1);
    for name in [
        "a\u{0}b", "a\u{7}b", "a\u{1b}b", "a\u{85}b", "a\u{7f}b", "a\u{b}b", "a\u{c}b",
    ] {
        let list = format!("| Name |\n|---|\n| [{name}](http://{a}/) |\n");
        let c = run(Format::MarkdownTable, &list);
        assert!(c.entries.is_empty(), "{name:?}");
        assert_eq!(
            c.report.rejected.get(Reason::NameControlChars),
            1,
            "{name:?}"
        );
    }
}

// ---- provenance, errors, limits

#[test]
fn provenance_is_recorded() {
    let a = host(1);
    let text = format!("{a}\nhttp://{}/\n", host(2));
    let req = ImportRequest {
        format: Format::AddressList,
        source_label: "my list",
        license_note: "GPL-3.0: user-side import only, never bundled",
        category: Some("Leak"),
        imported_at: 1_234_567,
    };
    let c = import(text.as_bytes(), &req).unwrap();
    let p = &c.provenance;
    assert_eq!(p.source_label, "my list");
    assert_eq!(p.format, Format::AddressList);
    assert_eq!(p.fingerprint, Digest::sha256(text.as_bytes()));
    assert_eq!(p.entry_count, 2);
    assert_eq!(p.imported_at, 1_234_567);
    assert_eq!(
        p.license_note,
        "GPL-3.0: user-side import only, never bundled"
    );
    for e in &c.entries {
        assert!(Arc::ptr_eq(&e.provenance, &c.provenance));
        assert_eq!(e.source_kind, Format::AddressList);
        assert_eq!(e.tags, ["leak"]);
    }
    // A BOM is not part of the text, but the fingerprint covers the exact bytes.
    let mut bom = b"\xEF\xBB\xBF".to_vec();
    bom.extend_from_slice(text.as_bytes());
    let c2 = import(&bom, &req).unwrap();
    assert_eq!(c2.entries.len(), 2);
    assert_ne!(c2.provenance.fingerprint, p.fingerprint);
    assert_eq!(c2.provenance.fingerprint, Digest::sha256(&bom));
}

#[test]
fn import_is_deterministic() {
    let text = format!("{}\n{}\n", host(1), host(2));
    let req = request(Format::AddressList);
    assert_eq!(
        import(text.as_bytes(), &req).unwrap(),
        import(text.as_bytes(), &req).unwrap()
    );
}

#[test]
fn caller_strings_are_checked() {
    let ok = request(Format::AddressList);
    let long_label = "l".repeat(MAX_LABEL_CHARS + 1);
    let long_note = "n".repeat(MAX_NOTE_CHARS + 1);
    let cases: Vec<(ImportRequest<'_>, ImportError)> = vec![
        (
            ImportRequest {
                source_label: "",
                ..ok
            },
            ImportError::BadSourceLabel,
        ),
        (
            ImportRequest {
                source_label: "  ",
                ..ok
            },
            ImportError::BadSourceLabel,
        ),
        (
            ImportRequest {
                source_label: "a\nb",
                ..ok
            },
            ImportError::BadSourceLabel,
        ),
        (
            ImportRequest {
                source_label: &long_label,
                ..ok
            },
            ImportError::BadSourceLabel,
        ),
        (
            ImportRequest {
                license_note: "",
                ..ok
            },
            ImportError::BadLicenseNote,
        ),
        (
            ImportRequest {
                license_note: "x\u{1b}[0m",
                ..ok
            },
            ImportError::BadLicenseNote,
        ),
        (
            ImportRequest {
                license_note: &long_note,
                ..ok
            },
            ImportError::BadLicenseNote,
        ),
        (
            ImportRequest {
                category: Some(""),
                ..ok
            },
            ImportError::BadCategory,
        ),
        (
            ImportRequest {
                category: Some("a<b"),
                ..ok
            },
            ImportError::BadCategory,
        ),
    ];
    for (req, want) in cases {
        assert_eq!(import(b"", &req).unwrap_err(), want);
    }
    // Invisible, bidi and markup characters, line separators and URLs are refused too.
    for bad in [
        "a\u{202e}b",
        "a\u{200b}b",
        "a\u{2028}b",
        "a\u{feff}b",
        "a\u{2066}b",
        "a\u{e0041}b",
        "a\u{ad}b",
        "<b>x</b>",
        "x [link](y)",
        "a > b",
        "see http://example.com/x",
    ] {
        for (label, note) in [(bad, "note"), ("label", bad)] {
            let req = ImportRequest {
                source_label: label,
                license_note: note,
                ..ok
            };
            let want = if label == bad {
                ImportError::BadSourceLabel
            } else {
                ImportError::BadLicenseNote
            };
            assert_eq!(import(b"", &req).unwrap_err(), want, "{bad:?}");
        }
    }
    let plain = ImportRequest {
        source_label: "deepdarkCTI, ransomware list (2026-12-08)",
        license_note: "GPL-3.0: user-side import only, never bundled",
        ..ok
    };
    assert!(import(b"", &plain).is_ok());
    assert!(import(b"", &ok).is_ok());
}

#[test]
fn input_must_be_utf8_and_under_the_cap() {
    let req = request(Format::AddressList);
    assert_eq!(import(b"\xff\xfe", &req).unwrap_err(), ImportError::NotUtf8);
    let at_cap = vec![b'\n'; MAX_INPUT_BYTES];
    assert!(import(&at_cap, &req).is_ok());
    let over = vec![b'\n'; MAX_INPUT_BYTES + 1];
    for format in [
        Format::MarkdownTable,
        Format::MasterCsv,
        Format::AddressList,
        Format::TorProjectHtml,
    ] {
        assert_eq!(
            import(&over, &request(format)).unwrap_err(),
            ImportError::TooLarge
        );
    }
}

#[test]
fn entry_cap_counts_accepted_rows_including_duplicates() {
    let a = host(1);
    let line = format!("{a}\n");
    let req = request(Format::AddressList);
    let at_cap = line.repeat(MAX_ENTRIES);
    let c = import(at_cap.as_bytes(), &req).unwrap();
    assert_eq!(c.entries.len(), 1);
    assert_eq!(c.report.accepted, MAX_ENTRIES);
    let over = line.repeat(MAX_ENTRIES + 1);
    assert_eq!(
        import(over.as_bytes(), &req).unwrap_err(),
        ImportError::TooManyEntries
    );
    // Refused rows do not count toward the cap.
    let mut mixed = "https://example.com/\n".repeat(MAX_ENTRIES + 10);
    mixed.push_str(&line);
    let c = import(mixed.as_bytes(), &req).unwrap();
    assert_eq!(c.report.rejected.get(Reason::NotOnion), MAX_ENTRIES + 10);
}

// ---- the report holds no text

#[test]
fn report_and_errors_hold_no_rejected_text() {
    let a = host(1);
    let text = format!(
        "{a}\n\
         http://clearnet-marker.example/\n\
         ftp://{a}/\n\
         http://hunter2-marker@{a}/\n\
         {a}:badport-marker\n"
    );
    let c = run(Format::AddressList, &text);
    let report = format!("{:?}", c.report);
    for marker in ["marker", "example", &a, &a[..10], "ftp"] {
        assert!(!report.contains(marker), "{marker}: {report}");
    }
    assert_eq!(c.report.rejected.total(), 4);
    for (reason, _) in c.report.rejected.iter() {
        assert!(
            reason
                .code()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
    }
    for e in [
        ImportError::TooLarge,
        ImportError::NotUtf8,
        ImportError::TooManyEntries,
        ImportError::BadSourceLabel,
        ImportError::BadLicenseNote,
        ImportError::BadCategory,
        ImportError::BadHeader,
        ImportError::MalformedCsv,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn every_reason_has_a_unique_code_and_slot() {
    let mut codes: Vec<&str> = Reason::ALL.iter().map(|r| r.code()).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), Reason::ALL.len());
    for (i, r) in Reason::ALL.iter().enumerate() {
        assert_eq!(*r as usize, i);
    }
}

// ---- no permission flag (plan 8.1)

#[test]
fn catalog_entry_has_no_allow_flag() {
    let src = include_str!("../catalog.rs");
    let fields = struct_fields(src, "pub struct CatalogEntry {");
    assert_eq!(
        fields,
        [
            "address",
            "name",
            "tags",
            "source_kind",
            "status",
            "provenance"
        ],
        "a new field on CatalogEntry needs a review of the rule: catalogs never grant permission"
    );
    let forbidden = ["allow", "permit", "trust", "approv", "grant", "bypass"];
    // The types that hang off an entry are pinned the same way.
    let provenance = struct_fields(src, "pub struct Provenance {");
    assert_eq!(
        provenance,
        [
            "source_label",
            "format",
            "fingerprint",
            "entry_count",
            "imported_at",
            "license_note"
        ]
    );
    let status = enum_variants(src, "pub enum StatusHint {");
    assert_eq!(status, ["Unknown", "Offline", "Online"]);
    for text in [&fields, &provenance, &status] {
        for item in text {
            for word in forbidden {
                assert!(!item.to_ascii_lowercase().contains(word), "{item}: {word}");
            }
        }
    }
}

fn code_lines(src: &str, header: &str) -> Vec<String> {
    let start = src.find(header).unwrap();
    let rest = &src[start..];
    rest[..rest.find("\n}").unwrap()]
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#["))
        .map(str::to_owned)
        .collect()
}

fn struct_fields(src: &str, header: &str) -> Vec<String> {
    code_lines(src, header)
        .iter()
        .map(|l| {
            l.trim_start_matches("pub ")
                .split(':')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect()
}

fn enum_variants(src: &str, header: &str) -> Vec<String> {
    code_lines(src, header)
        .iter()
        .map(|l| l.trim_end_matches(',').to_owned())
        .collect()
}

#[test]
fn debug_output_shows_counts_and_no_catalog_text() {
    let a = host(1);
    let text = format!("category,site_name,onion_url\nSecret Tag,Secret Name,http://{a}/\n");
    let c = run(Format::MasterCsv, &text);
    for dump in [
        format!("{c:?}"),
        format!("{:?}", c.entries[0]),
        format!("{c:#?}"),
    ] {
        assert!(!dump.contains(&a) && !dump.contains(&a[..12]), "{dump}");
        assert!(!dump.to_ascii_lowercase().contains("secret"), "{dump}");
    }
    let dump = format!("{:?}", c.entries[0]);
    assert!(
        dump.contains("tag_count: 1") && dump.contains("has_name: true"),
        "{dump}"
    );
    assert!(format!("{c:?}").contains("entry_count: 1"));
}

// ---- local match for `onion_search` (plan 10.5, step 1)

fn one(name: &str, tags: &[&str]) -> CatalogEntry {
    let c = run(Format::AddressList, &format!("http://{}/\n", host(900)));
    CatalogEntry {
        name: Some(name.to_owned()),
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        ..c.entries[0].clone()
    }
}

#[test]
fn query_terms_are_lower_case_words_of_two_characters_or_more() {
    let cases: [(&str, &[&str]); 8] = [
        ("Ransomware Leak", &["ransomware", "leak"]),
        ("a b cd", &["cd"]),
        (
            "-excluded \"phrase here\" site:x",
            &["excluded", "phrase", "here", "site"],
        ),
        ("", &[]),
        ("   ", &[]),
        ("a", &[]),
        ("caf\u{e9} M\u{fc}nchen", &["caf\u{e9}", "m\u{fc}nchen"]),
        (
            "one two three four five six seven eight nine ten",
            &[
                "one", "two", "three", "four", "five", "six", "seven", "eight",
            ],
        ),
    ];
    for (q, want) in cases {
        assert_eq!(query_terms(q), want, "{q:?}");
    }
}

#[test]
fn an_entry_matches_when_every_term_is_in_its_name_or_a_tag() {
    let e = one("Example Leak Portal", &["forum", "leak-site"]);
    let cases = [
        ("leak", true),
        ("LEAK portal", true),
        ("forum", true),
        ("leak forum", true),
        ("example forum", true),
        ("leak-site", true),
        ("leak market", false),
        ("missing", false),
        ("", false),
        ("a", false),
    ];
    for (q, want) in cases {
        assert_eq!(e.matches(&query_terms(q)), want, "{q:?}");
    }
}

#[test]
fn the_address_is_never_matched() {
    let e = one("Example", &[]);
    let label = &e.address.host()[..10];
    assert!(!e.matches(&query_terms(label)), "{label}");
    assert!(!e.matches(&query_terms("onion")));
}

#[test]
fn an_entry_without_a_name_matches_only_on_tags() {
    let mut e = one("x", &["market"]);
    e.name = None;
    assert!(e.matches(&query_terms("market")));
    assert!(!e.matches(&query_terms("example")));
}

#[test]
fn every_import_error_has_a_fixed_code() {
    let all = [
        ImportError::TooLarge,
        ImportError::NotUtf8,
        ImportError::TooManyEntries,
        ImportError::BadSourceLabel,
        ImportError::BadLicenseNote,
        ImportError::BadCategory,
        ImportError::BadHeader,
        ImportError::MalformedCsv,
    ];
    let mut seen = std::collections::HashSet::new();
    for e in all {
        let c = e.code();
        assert!(
            c.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{c}"
        );
        assert!(seen.insert(c), "duplicate {c}");
        // Exhaustive: a new variant breaks the build until the list above changes.
        match e {
            ImportError::TooLarge
            | ImportError::NotUtf8
            | ImportError::TooManyEntries
            | ImportError::BadSourceLabel
            | ImportError::BadLicenseNote
            | ImportError::BadCategory
            | ImportError::BadHeader
            | ImportError::MalformedCsv => {}
        }
    }
}
