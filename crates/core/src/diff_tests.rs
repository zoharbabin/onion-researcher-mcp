use super::*;
use crate::state::{EngagementKeys, RootKey, Salt};
use std::collections::{BTreeMap, BTreeSet};

fn keys() -> EngagementKeys {
    let seq = |seed: u8| {
        let mut b = [0u8; 32];
        for (i, x) in b.iter_mut().enumerate() {
            *x = u8::try_from(i).unwrap().wrapping_mul(11).wrapping_add(seed);
        }
        b
    };
    EngagementKeys::derive(
        &RootKey::from_bytes(seq(3)),
        &Salt::from_bytes(seq(4)),
        &Id::new("eng-a").unwrap(),
    )
    .unwrap()
}

const SCOPE: Hash = [5; 16];

fn name(s: &str) -> Id {
    Id::new(s).unwrap()
}

fn raw(key: &str, fields: &[(&str, &str)]) -> RawItem {
    RawItem {
        key: key.as_bytes().to_vec(),
        fields: fields
            .iter()
            .map(|(n, v)| (name(n), v.as_bytes().to_vec()))
            .collect(),
    }
}

fn page(content: &str, raws: &[RawItem]) -> Page {
    build_page(&keys(), &SCOPE, &Digest::sha256(content.as_bytes()), raws).unwrap()
}

fn keys_of(changes: &[Change], code: &str) -> BTreeSet<Hash> {
    changes
        .iter()
        .filter(|c| c.code() == code)
        .map(Change::key)
        .collect()
}

/// A small seeded generator, so a failing case can be replayed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = usize::try_from(self.below(u64::try_from(i + 1).unwrap())).unwrap();
            v.swap(i, j);
        }
    }
}

type Model = BTreeMap<String, BTreeMap<String, String>>;

fn random_model(r: &mut Rng) -> Model {
    let mut m = Model::new();
    for _ in 0..r.below(25) {
        let key = format!("k{}", r.below(40));
        let mut fields = BTreeMap::new();
        for _ in 0..r.below(5) {
            fields.insert(format!("f{}", r.below(6)), format!("v{}", r.below(4)));
        }
        m.insert(key, fields);
    }
    m
}

/// A neighbour of `m`: some items dropped, changed or added.
fn mutate(r: &mut Rng, m: &Model) -> Model {
    let mut out = m.clone();
    for k in m.keys() {
        match r.below(6) {
            0 => {
                out.remove(k);
            }
            1 => {
                let f = out.get_mut(k).unwrap();
                f.insert(format!("f{}", r.below(6)), format!("v{}", r.below(4)));
            }
            2 => {
                let f = out.get_mut(k).unwrap();
                if let Some(first) = f.keys().next().cloned() {
                    f.remove(&first);
                }
            }
            _ => {}
        }
    }
    for _ in 0..r.below(4) {
        out.insert(format!("k{}", r.below(40)), BTreeMap::new());
    }
    out
}

fn raws(r: &mut Rng, m: &Model) -> Vec<RawItem> {
    let mut items: Vec<RawItem> = m
        .iter()
        .map(|(k, fields)| {
            let mut f: Vec<(&str, &str)> = fields
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect();
            r.shuffle(&mut f);
            raw(k, &f)
        })
        .collect();
    r.shuffle(&mut items);
    items
}

fn build(r: &mut Rng, m: &Model) -> Vec<Item> {
    page("c", &raws(r, m)).items
}

#[test]
fn a_new_item_a_removed_item_and_a_changed_item_are_each_reported() {
    let old = page(
        "1",
        &[
            raw("a", &[("title", "x")]),
            raw("b", &[("title", "y")]),
            raw("c", &[]),
        ],
    );
    let new = page(
        "2",
        &[
            raw("a", &[("title", "x2"), ("price", "5")]),
            raw("c", &[]),
            raw("d", &[("title", "z")]),
        ],
    );
    let PageDiff::Items(ch) = diff_page(Some(&old), &new) else {
        panic!("page was skipped");
    };
    let k = |s: &str| {
        build_page(&keys(), &SCOPE, &Digest::sha256(b"x"), &[raw(s, &[])])
            .unwrap()
            .items[0]
            .key
    };
    assert_eq!(ch.len(), 3);
    assert_eq!(keys_of(&ch, "item_new"), BTreeSet::from([k("d")]));
    assert_eq!(keys_of(&ch, "item_removed"), BTreeSet::from([k("b")]));
    assert_eq!(keys_of(&ch, "item_changed"), BTreeSet::from([k("a")]));
    let Some(Change::Changed { fields, .. }) = ch.iter().find(|c| c.code() == "item_changed")
    else {
        panic!("no changed item");
    };
    assert_eq!(fields, &[name("price"), name("title")]);
}

#[test]
fn an_unchanged_content_hash_skips_the_page_and_a_first_page_is_all_new() {
    let items = [raw("a", &[("t", "1")]), raw("b", &[])];
    let p = page("same", &items);
    assert_eq!(diff_page(Some(&p), &p), PageDiff::Skipped);
    // Same hash, other items: not skipped, and no item is compared. A silent skip would let the
    // caller replace the stored page and hide the difference.
    let other = page("same", &[raw("z", &[])]);
    assert_eq!(diff_page(Some(&p), &other), PageDiff::Mismatch);
    let same_keys_other_fields = page("same", &[raw("a", &[("t", "2")]), raw("b", &[])]);
    assert_eq!(
        diff_page(Some(&p), &same_keys_other_fields),
        PageDiff::Mismatch
    );
    let PageDiff::Items(first) = diff_page(None, &p) else {
        panic!("first page skipped");
    };
    assert_eq!(first.len(), 2);
    assert!(first.iter().all(|c| c.code() == "item_new"));
    // Another content hash with the same items is a page change with no item change.
    let moved = page("other", &items);
    assert_eq!(diff_page(Some(&p), &moved), PageDiff::Items(vec![]));
}

#[test]
fn an_empty_list_reports_everything_as_removed_which_is_why_failed_pages_are_never_diffed() {
    let p = page("1", &[raw("a", &[]), raw("b", &[])]);
    let PageDiff::Items(ch) = diff_page(Some(&p), &page("2", &[])) else {
        panic!("skipped");
    };
    assert_eq!(keys_of(&ch, "item_removed").len(), 2);
}

#[test]
fn property_apply_of_the_diff_gives_the_new_list_and_equal_lists_give_no_change() {
    let mut r = Rng(1);
    for case in 0..1500 {
        let a = random_model(&mut r);
        let b = if r.below(5) == 0 {
            random_model(&mut r)
        } else {
            mutate(&mut r, &a)
        };
        let (old, new) = (build(&mut r, &a), build(&mut r, &b));
        let ch = diff_items(&old, &new);
        assert_eq!(apply(&old, &ch), new, "case {case}");
        assert!(diff_items(&old, &old).is_empty(), "case {case}");
        assert!(diff_items(&new, &new).is_empty(), "case {case}");
        let keys: Vec<Hash> = ch.iter().map(Change::key).collect();
        assert!(
            keys.windows(2).all(|w| w[0] < w[1]),
            "sorted and unique, case {case}"
        );
    }
}

#[test]
fn property_removed_new_and_changed_match_the_model() {
    let mut r = Rng(2);
    let k = keys();
    let hash = |s: &str| {
        build_page(&k, &SCOPE, &Digest::sha256(b"x"), &[raw(s, &[])])
            .unwrap()
            .items[0]
            .key
    };
    for case in 0..1500 {
        let a = random_model(&mut r);
        let b = mutate(&mut r, &a);
        let ch = diff_items(&build(&mut r, &a), &build(&mut r, &b));
        let want = |f: &dyn Fn(&String) -> bool, from: &Model| -> BTreeSet<Hash> {
            from.keys().filter(|x| f(x)).map(|x| hash(x)).collect()
        };
        assert_eq!(
            keys_of(&ch, "item_removed"),
            want(&|x| !b.contains_key(x), &a),
            "case {case}"
        );
        assert_eq!(
            keys_of(&ch, "item_new"),
            want(&|x| !a.contains_key(x), &b),
            "case {case}"
        );
        assert_eq!(
            keys_of(&ch, "item_changed"),
            want(
                &|x| a
                    .get(x)
                    .is_some_and(|fa| b.get(x).is_some_and(|fb| fa != fb)),
                &a
            ),
            "case {case}"
        );
        // A changed item names exactly the fields that differ.
        for c in &ch {
            if let Change::Changed { item, fields } = c {
                let key = a.keys().find(|x| hash(x) == item.key).unwrap();
                let (fa, fb) = (&a[key], &b[key]);
                let names: BTreeSet<&String> = fa.keys().chain(fb.keys()).collect();
                let want: Vec<Id> = names
                    .into_iter()
                    .filter(|n| fa.get(*n) != fb.get(*n))
                    .map(|n| name(n))
                    .collect();
                assert_eq!(fields, &want, "case {case}");
            }
        }
    }
}

#[test]
fn property_order_of_items_and_fields_is_not_a_change() {
    let mut r = Rng(3);
    for case in 0..1500 {
        let m = random_model(&mut r);
        let (one, two) = (page("c", &raws(&mut r, &m)), page("c", &raws(&mut r, &m)));
        assert_eq!(one, two, "case {case}");
        assert_eq!(diff_page(Some(&one), &two), PageDiff::Skipped);
        assert!(diff_items(&one.items, &two.items).is_empty());
    }
}

#[test]
fn property_reversing_a_diff_swaps_new_and_removed() {
    let mut r = Rng(4);
    for case in 0..1000 {
        let a = random_model(&mut r);
        let b = mutate(&mut r, &a);
        let (x, y) = (build(&mut r, &a), build(&mut r, &b));
        let (fwd, back) = (diff_items(&x, &y), diff_items(&y, &x));
        assert_eq!(
            keys_of(&fwd, "item_new"),
            keys_of(&back, "item_removed"),
            "case {case}"
        );
        assert_eq!(
            keys_of(&fwd, "item_removed"),
            keys_of(&back, "item_new"),
            "case {case}"
        );
        assert_eq!(
            keys_of(&fwd, "item_changed"),
            keys_of(&back, "item_changed"),
            "case {case}"
        );
    }
}

#[test]
fn property_diffs_compose() {
    let mut r = Rng(5);
    for case in 0..1000 {
        let a = random_model(&mut r);
        let b = mutate(&mut r, &a);
        let c = mutate(&mut r, &b);
        let (x, y, z) = (build(&mut r, &a), build(&mut r, &b), build(&mut r, &c));
        let step = apply(&apply(&x, &diff_items(&x, &y)), &diff_items(&y, &z));
        assert_eq!(step, z, "case {case}");
    }
}

#[test]
fn an_empty_key_or_two_items_with_one_key_are_refused_in_any_order() {
    let k = keys();
    let build = |items: &[RawItem]| build_page(&k, &SCOPE, &Digest::sha256(b"c"), items);
    let a = raw("k", &[("t", "1")]);
    let b = raw("k", &[("t", "2")]);
    // Two raw items with one key hide each other, so the page is refused either way round.
    assert_eq!(
        build(&[a.clone(), b.clone()]).unwrap_err(),
        BuildError::DuplicateKey
    );
    assert_eq!(
        build(&[b, a.clone()]).unwrap_err(),
        BuildError::DuplicateKey
    );
    // The same item twice is a duplicate too.
    assert_eq!(
        build(&[a.clone(), a.clone()]).unwrap_err(),
        BuildError::DuplicateKey
    );
    // A duplicate far from its twin, among other items.
    let mut many: Vec<RawItem> = (0..20).map(|i| raw(&format!("k{i}"), &[])).collect();
    assert!(build(&many).is_ok());
    many.push(raw("k7", &[("t", "x")]));
    assert_eq!(build(&many).unwrap_err(), BuildError::DuplicateKey);
    // An empty key, alone or with others. The error code names it.
    let empty = RawItem {
        key: Vec::new(),
        fields: vec![],
    };
    assert_eq!(
        build(std::slice::from_ref(&empty)).unwrap_err(),
        BuildError::EmptyKey
    );
    assert_eq!(build(&[a, empty]).unwrap_err(), BuildError::EmptyKey);
    assert_eq!(BuildError::EmptyKey.code(), "empty_key");
    assert_eq!(BuildError::DuplicateKey.code(), "duplicate_key");
    // Keys that differ only by a trailing byte are different keys.
    assert!(build(&[raw("k", &[]), raw("k\0", &[])]).is_ok());
}

#[test]
fn hashes_depend_on_the_source_and_the_field_name() {
    let k = keys();
    let build = |scope: Hash, fields: &[(&str, &str)]| {
        build_page(&k, &scope, &Digest::sha256(b"c"), &[raw("k", fields)]).unwrap()
    };
    let (a, b) = (build([1; 16], &[("t", "v")]), build([2; 16], &[("t", "v")]));
    assert_ne!(a.items[0].key, b.items[0].key);
    assert_ne!(a.items[0].digest, b.items[0].digest);
    assert_ne!(a.content, b.content);
    // The same value under another name is another field.
    let c = build([1; 16], &[("u", "v")]);
    assert_eq!(a.items[0].key, c.items[0].key);
    assert_ne!(a.items[0].digest, c.items[0].digest);
    assert_ne!(a.items[0].fields[0].1, c.items[0].fields[0].1);
}

#[test]
fn a_page_over_the_caps_or_with_a_repeated_field_is_refused() {
    let k = keys();
    let build = |items: &[RawItem]| build_page(&k, &SCOPE, &Digest::sha256(b"c"), items);
    let many: Vec<RawItem> = (0..=MAX_ITEMS)
        .map(|i| raw(&format!("k{i}"), &[]))
        .collect();
    assert_eq!(build(&many).unwrap_err(), BuildError::TooManyItems);
    assert!(build(&many[..MAX_ITEMS]).is_ok());
    let names: Vec<String> = (0..=MAX_FIELDS).map(|i| format!("f{i}")).collect();
    let fields: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "v")).collect();
    assert_eq!(
        build(&[raw("k", &fields)]).unwrap_err(),
        BuildError::TooManyFields
    );
    assert!(build(&[raw("k", &fields[..MAX_FIELDS])]).is_ok());
    assert_eq!(
        build(&[raw("k", &[("t", "1"), ("t", "2")])]).unwrap_err(),
        BuildError::DuplicateField
    );
}

#[test]
fn a_stored_page_holds_no_item_text() {
    let p = page(
        "page text",
        &[raw("secret-key", &[("title", "secret-title")])],
    );
    let shown = format!("{p:?}");
    assert!(!shown.contains("secret"), "{shown}");
}

#[test]
fn item_key_is_the_key_that_build_page_stores() {
    let raws = [raw("one", &[("c1", "a")]), raw("two", &[("c1", "b")])];
    let p = page("x", &raws);
    for r in &raws {
        let k = item_key(&keys(), &SCOPE, &r.key);
        assert!(p.items.iter().any(|i| i.key == k));
    }
    // Another scope or another raw key gives another hash.
    assert_ne!(
        item_key(&keys(), &SCOPE, b"one"),
        item_key(&keys(), &[6; 16], b"one")
    );
    assert_ne!(
        item_key(&keys(), &SCOPE, b"one"),
        item_key(&keys(), &SCOPE, b"two")
    );
}
