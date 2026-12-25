//! Spelling variants of a person name.
//!
//! A name needs at least two parts, a given part and a family part, each with 2 or more letters.
//! A single first name is refused, and so is a name that is only initials. Every variant is a
//! plain string. The caller folds nothing here: this module folds the variants itself, so they
//! are ready for the automaton.

use super::fold::fold;

/// How a variant differs from the name as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Variant {
    /// The name as written, with white space folded.
    Plain,
    /// Same words, other order: `Smith John`, `Smith, John`.
    Swapped,
    /// First given name and family name, middle names left out.
    NoMiddle,
    /// A middle name shortened to an initial.
    MiddleInitial,
    /// The first given name shortened to an initial.
    Initials,
}

/// At most this many variants per name.
const MAX_VARIANTS: usize = 24;

fn letters(s: &str) -> usize {
    s.chars().filter(|c| c.is_alphabetic()).count()
}

fn initial(folded_word: &str) -> Option<char> {
    folded_word.chars().find(|c| c.is_alphabetic())
}

/// Returns the variants, `Plain` first, or `None` if the text is not a usable name.
pub(super) fn variants(text: &str) -> Option<Vec<(String, Variant)>> {
    let (given, family): (Vec<&str>, Vec<&str>) = match text.split_once(',') {
        Some((fam, giv)) => {
            if giv.contains(',') {
                return None;
            }
            (
                giv.split_whitespace().collect(),
                fam.split_whitespace().collect(),
            )
        }
        None => {
            let mut w: Vec<&str> = text.split_whitespace().collect();
            let fam = w.pop()?;
            (w, vec![fam])
        }
    };
    let first = *given.first()?;
    if family.is_empty() || letters(first) < 2 || letters(&family.join(" ")) < 2 {
        return None;
    }
    let fw = |ws: &[&str]| -> Vec<String> { ws.iter().map(|w| fold(w).text).collect() };
    let given_f = fw(&given);
    let family_f = fw(&family).join(" ");
    let g_all = given_f.join(" ");
    let g0 = given_f[0].clone();
    let i0 = initial(&g0)?;
    let mids: Vec<char> = given_f[1..].iter().filter_map(|w| initial(w)).collect();

    let mut out: Vec<(String, Variant)> = Vec::new();
    let mut add = |s: String, v: Variant| {
        if out.len() < MAX_VARIANTS && !out.iter().any(|(x, _)| *x == s) {
            out.push((s, v));
        }
    };
    add(fold(text).text.trim().to_owned(), Variant::Plain);
    let mut forms = vec![(g_all.clone(), Variant::Swapped)];
    if g_all != g0 {
        forms.push((g0.clone(), Variant::NoMiddle));
    }
    for (g, v) in &forms {
        let v = *v;
        add(format!("{g} {family_f}"), v);
        add(format!("{family_f} {g}"), v);
        add(format!("{family_f}, {g}"), v);
        add(format!("{family_f},{g}"), v);
    }
    if !mids.is_empty() {
        let dots: Vec<String> = mids.iter().map(|c| format!("{c}.")).collect();
        let plain: Vec<String> = mids.iter().map(char::to_string).collect();
        for m in [dots.join(" "), plain.join(" ")] {
            add(format!("{g0} {m} {family_f}"), Variant::MiddleInitial);
            add(format!("{family_f}, {g0} {m}"), Variant::MiddleInitial);
        }
    }
    add(format!("{i0} {family_f}"), Variant::Initials);
    add(format!("{i0}. {family_f}"), Variant::Initials);
    add(format!("{family_f}, {i0}"), Variant::Initials);
    add(format!("{family_f}, {i0}."), Variant::Initials);
    add(format!("{family_f} {i0}"), Variant::Initials);
    add(format!("{family_f} {i0}."), Variant::Initials);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(text: &str) -> Vec<(String, Variant)> {
        variants(text).unwrap()
    }

    fn has(v: &[(String, Variant)], s: &str, want: Variant) -> bool {
        v.iter().any(|(x, k)| x == s && *k == want)
    }

    #[test]
    fn two_part_name() {
        let v = set("Jane Doe");
        assert_eq!(v[0], ("jane doe".to_owned(), Variant::Plain));
        assert!(has(&v, "doe jane", Variant::Swapped));
        assert!(has(&v, "doe, jane", Variant::Swapped));
        assert!(has(&v, "doe,jane", Variant::Swapped));
        assert!(has(&v, "j. doe", Variant::Initials));
        assert!(has(&v, "j doe", Variant::Initials));
        assert!(has(&v, "doe, j.", Variant::Initials));
        assert!(has(&v, "doe j", Variant::Initials));
        // No middle names, so no middle variants.
        assert!(
            v.iter()
                .all(|(_, k)| !matches!(k, Variant::NoMiddle | Variant::MiddleInitial))
        );
    }

    #[test]
    fn name_written_family_first() {
        let v = set("Doe, Jane");
        assert_eq!(v[0], ("doe, jane".to_owned(), Variant::Plain));
        assert!(has(&v, "jane doe", Variant::Swapped));
        assert!(has(&v, "j. doe", Variant::Initials));
    }

    #[test]
    fn middle_names() {
        let v = set("Jane Quinn Doe");
        assert!(has(&v, "jane doe", Variant::NoMiddle));
        assert!(has(&v, "jane q. doe", Variant::MiddleInitial));
        assert!(has(&v, "jane q doe", Variant::MiddleInitial));
        assert!(has(&v, "doe, jane quinn", Variant::Swapped));
        assert!(has(&v, "doe, jane", Variant::NoMiddle));
    }

    #[test]
    fn folds_case_marks_and_space() {
        let v = set("  José   Núñez ");
        assert_eq!(v[0].0, "jose nunez");
        assert!(variants("Zoë O'Brien").is_some());
    }

    #[test]
    fn known_false_single_names_and_initials_only_are_refused() {
        for bad in [
            "", "Jane", "  Jane  ", "J. Doe", "Jane D.", "J D", "Doe,", ", Jane", "a, b, c", "1 2",
        ] {
            assert!(variants(bad).is_none(), "{bad:?}");
        }
    }
}
