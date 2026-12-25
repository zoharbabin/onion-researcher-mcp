//! Catalog import: a Markdown table, a CSV, an address list or a Tor Project style HTML page
//! (`core::catalog`, plan 10.3). A catalog is a list of candidates and never permission.
//! Promises: the entry cap holds, every entry address is a valid v3 host, every name is short and
//! has no control, bidi or invisible character and no Markdown opener, and the same bytes give the same catalog.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::catalog::{self, Format, ImportRequest};
use onion_researcher_fuzz::oracle::sanitized_problem;

fuzz_target!(|data: &[u8]| {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    let format = match pick % 4 {
        0 => Format::MarkdownTable,
        1 => Format::MasterCsv,
        2 => Format::AddressList,
        _ => Format::TorProjectHtml,
    };
    let req = ImportRequest {
        format,
        source_label: "fuzz",
        license_note: "test",
        category: (pick & 0x10 != 0).then_some("exchange"),
        imported_at: 1_800_000_000,
    };
    let Ok(c) = catalog::import(rest, &req) else {
        return;
    };
    assert!(c.entries.len() <= catalog::MAX_ENTRIES);
    for e in &c.entries {
        assert!(OnionAddress::parse(e.address.host()).is_ok());
        if let Some(n) = &e.name {
            assert!(n.chars().count() <= catalog::MAX_NAME_CHARS);
            if let Some(why) = sanitized_problem(n) {
                panic!("catalog name has a {why}: {n:?}");
            }
        }
        assert!(e.tags.len() <= catalog::MAX_TAGS);
    }
    let again = catalog::import(rest, &req).expect("a second import of the same bytes");
    assert_eq!(again.entries.len(), c.entries.len(), "import is not deterministic");
});
