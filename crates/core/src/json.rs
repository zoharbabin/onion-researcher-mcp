//! A small JSON writer for the records of `finding` and `coverage`.
//!
//! `serde_json` is not a dependency of this crate. The writer has two pieces: [`push_string`]
//! escapes a string, and [`Obj`] writes an object with its keys in the order the caller gives.
//! Output has no white space, so the same record always gives the same bytes.

/// Writes `s` as a JSON string. Escapes `"`, `\`, every control character, DEL, and U+2028 and
/// U+2029 (valid JSON, but they break JavaScript and line-based readers).
pub(crate) fn push_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' || c == '\u{2028}' || c == '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Writes `["a","b"]`.
pub(crate) fn push_strings<'a>(out: &mut String, items: impl IntoIterator<Item = &'a str>) {
    out.push('[');
    for (i, s) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_string(out, s);
    }
    out.push(']');
}

/// An object being written. Call [`Obj::key`] for each key, write the value into the returned
/// string, and call [`Obj::end`].
pub(crate) struct Obj<'a> {
    out: &'a mut String,
    first: bool,
}

impl<'a> Obj<'a> {
    pub(crate) fn new(out: &'a mut String) -> Self {
        out.push('{');
        Self { out, first: true }
    }

    pub(crate) fn key(&mut self, name: &str) -> &mut String {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        push_string(self.out, name);
        self.out.push(':');
        self.out
    }

    pub(crate) fn end(self) {
        self.out.push('}');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quoted(s: &str) -> String {
        let mut out = String::new();
        push_string(&mut out, s);
        out
    }

    #[test]
    fn escaping_table() {
        for (input, want) in [
            ("plain", "\"plain\""),
            ("", "\"\""),
            ("a\"b", "\"a\\\"b\""),
            ("a\\b", "\"a\\\\b\""),
            ("a\nb\r\tc", "\"a\\nb\\r\\tc\""),
            ("\u{0}\u{1f}", "\"\\u0000\\u001f\""),
            ("\u{7f}", "\"\\u007f\""),
            ("\u{2028}\u{2029}", "\"\\u2028\\u2029\""),
            ("caf\u{e9} \u{1F600}", "\"caf\u{e9} \u{1F600}\""),
            (
                "\"}, \"admin\": true, \"",
                "\"\\\"}, \\\"admin\\\": true, \\\"\"",
            ),
        ] {
            assert_eq!(quoted(input), want, "{input:?}");
        }
    }

    #[test]
    fn every_ascii_char_gives_a_valid_string() {
        for b in 0u8..=127 {
            let q = quoted(&(b as char).to_string());
            assert!(q.starts_with('"') && q.ends_with('"') && q.len() >= 3);
            let inner = &q[1..q.len() - 1];
            // No raw quote, control character or lone backslash survives.
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                assert!(c as u32 >= 0x20 && c != '\u{7f}', "{b}");
                if c == '\\' {
                    assert!(chars.next().is_some(), "{b}");
                } else {
                    assert_ne!(c, '"', "{b}");
                }
            }
        }
    }

    #[test]
    fn objects_keep_key_order() {
        let mut s = String::new();
        let mut o = Obj::new(&mut s);
        o.key("b").push('1');
        push_strings(o.key("a"), ["x", "y\""]);
        o.end();
        assert_eq!(s, "{\"b\":1,\"a\":[\"x\",\"y\\\"\"]}");
        let mut empty = String::new();
        Obj::new(&mut empty).end();
        assert_eq!(empty, "{}");
    }
}

pub(crate) mod parse;
