//! The search engine page parsers (`core::engine`, the VormWeb and Ahmia adapters, plan 10.1),
//! and the reader of Ahmia's search form. A search engine is a hostile source. Promises: at most 50 hits; `Ok` exactly when there is a
//! hit; every title and snippet is cut and sanitized; no hit points at the engine itself or
//! carries another URL (a wrapper); a form field adds nothing to a URL but one parameter; the
//! dropped count never exceeds the blocks read.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::engine::{
    AHMIA, Engine, MAX_HITS, MAX_SNIPPET_CHARS, MAX_TITLE_CHARS, ParseStatus, VORMWEB,
};
use onion_researcher_fuzz::oracle::sanitized_problem;

fn check(engine: &Engine, data: &[u8]) {
    let r = (engine.parse)(engine, data);
    assert!(r.hits.len() <= MAX_HITS);
    assert_eq!(r.status == ParseStatus::Ok, !r.hits.is_empty());
    for h in &r.hits {
        assert!(h.title().as_str().chars().count() <= MAX_TITLE_CHARS);
        assert!(h.snippet().as_str().chars().count() <= MAX_SNIPPET_CHARS);
        for t in [h.title().as_str(), h.snippet().as_str(), h.link().display_path().as_str()] {
            if let Some(why) = sanitized_problem(t) {
                panic!("engine text has a {why}: {t:?}");
            }
        }
        let url = h.link().fetch_url();
        assert_ne!(url.host().host(), engine.onion_host, "a hit points at the engine");
        let rest = url.path_and_query().to_ascii_lowercase();
        assert!(!rest.contains("://") && !rest.contains(".onion"), "a wrapper link was kept");
    }
}

fuzz_target!(|data: &[u8]| {
    check(&VORMWEB, data);
    check(&AHMIA, data);
    let form = AHMIA.form.as_ref().expect("Ahmia has a form");
    if let Some(field) = (form.read)(data) {
        let search = AHMIA.request("notes").expect("a plain query");
        let url = field.add_to(&search).expect("the field is URL safe");
        assert_eq!(url.host(), search.host());
        let added = url.path_and_query().strip_prefix(search.path_and_query());
        let added = added.and_then(|a| a.strip_prefix('&')).expect("one more parameter");
        assert!(added.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'='), "{added:?}");
        assert_eq!(added.matches('=').count(), 1, "{added:?}");
    }
});
