//! A strict JSON reader. Tests use it to check what a real reader would see. `core::report` uses it
//! to read audit lines, which may come from a file the operator supplied. Nesting is capped, so a
//! hostile line cannot exhaust the stack.

/// `Neg` is read only by tests.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Num(u64),
    /// A negative integer, as its size.
    Neg(u64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub(crate) fn str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn int(&self) -> Option<i64> {
        match self {
            Value::Num(n) => i64::try_from(*n).ok(),
            Value::Neg(n) => i64::try_from(*n).ok().map(|v| -v),
            _ => None,
        }
    }

    pub(crate) fn bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn num(&self) -> Option<u64> {
        match self {
            Value::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) fn arr(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn keys(&self) -> Vec<&str> {
        match self {
            Value::Obj(o) => o.iter().map(|(k, _)| k.as_str()).collect(),
            _ => Vec::new(),
        }
    }
}

/// Deepest nesting the reader accepts. An audit line nests three levels at most and a report nine.
const MAX_DEPTH: usize = 16;

/// `None` for anything that is not exactly one JSON value: trailing text, a raw control
/// character in a string, an unknown escape, nesting deeper than [`MAX_DEPTH`], or a number that
/// is not a plain integer.
pub(crate) fn parse(s: &str) -> Option<Value> {
    let c: Vec<char> = s.chars().collect();
    let mut i = 0;
    let v = value(&c, &mut i, 0)?;
    (i == c.len()).then_some(v)
}

fn lit(c: &[char], i: &mut usize, word: &str, v: Value) -> Option<Value> {
    let w: Vec<char> = word.chars().collect();
    (c.get(*i..*i + w.len())? == w.as_slice()).then(|| {
        *i += w.len();
        v
    })
}

fn string(c: &[char], i: &mut usize) -> Option<String> {
    if c.get(*i)? != &'"' {
        return None;
    }
    *i += 1;
    let mut out = String::new();
    loop {
        let ch = *c.get(*i)?;
        *i += 1;
        match ch {
            '"' => return Some(out),
            '\\' => {
                let e = *c.get(*i)?;
                *i += 1;
                match e {
                    '"' | '\\' | '/' => out.push(e),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'u' => {
                        let digits = c.get(*i..*i + 4)?;
                        // `from_str_radix` alone would take a leading `+`.
                        if !digits.iter().all(char::is_ascii_hexdigit) {
                            return None;
                        }
                        let hex: String = digits.iter().collect();
                        *i += 4;
                        out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                    }
                    _ => return None,
                }
            }
            ch if (ch as u32) < 0x20 => return None,
            ch => out.push(ch),
        }
    }
}

fn value(c: &[char], i: &mut usize, depth: usize) -> Option<Value> {
    if depth > MAX_DEPTH {
        return None;
    }
    match *c.get(*i)? {
        'n' => lit(c, i, "null", Value::Null),
        't' => lit(c, i, "true", Value::Bool(true)),
        'f' => lit(c, i, "false", Value::Bool(false)),
        '"' => string(c, i).map(Value::Str),
        '[' => {
            *i += 1;
            let mut items = Vec::new();
            if c.get(*i) == Some(&']') {
                *i += 1;
                return Some(Value::Arr(items));
            }
            loop {
                items.push(value(c, i, depth + 1)?);
                match *c.get(*i)? {
                    ',' => *i += 1,
                    ']' => {
                        *i += 1;
                        return Some(Value::Arr(items));
                    }
                    _ => return None,
                }
            }
        }
        '{' => {
            *i += 1;
            let mut items = Vec::new();
            if c.get(*i) == Some(&'}') {
                *i += 1;
                return Some(Value::Obj(items));
            }
            loop {
                let k = string(c, i)?;
                if c.get(*i)? != &':' {
                    return None;
                }
                *i += 1;
                items.push((k, value(c, i, depth + 1)?));
                match *c.get(*i)? {
                    ',' => *i += 1,
                    '}' => {
                        *i += 1;
                        return Some(Value::Obj(items));
                    }
                    _ => return None,
                }
            }
        }
        '-' => {
            *i += 1;
            let start = *i;
            while c.get(*i).is_some_and(char::is_ascii_digit) {
                *i += 1;
            }
            let digits: String = c.get(start..*i)?.iter().collect();
            if digits.len() > 1 && digits.starts_with('0') {
                return None;
            }
            digits.parse().ok().map(Value::Neg)
        }
        '0'..='9' => {
            let start = *i;
            while c.get(*i).is_some_and(char::is_ascii_digit) {
                *i += 1;
            }
            let digits: String = c.get(start..*i)?.iter().collect();
            // RFC 8259: no leading zero. `serde_json` refuses it too.
            if digits.len() > 1 && digits.starts_with('0') {
                return None;
            }
            digits.parse().ok().map(Value::Num)
        }
        _ => None,
    }
}

#[test]
fn nesting_is_capped() {
    let deep_ok = format!("{}1{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
    assert!(parse(&deep_ok).is_some());
    let too_deep = format!(
        "{}1{}",
        "[".repeat(MAX_DEPTH + 1),
        "]".repeat(MAX_DEPTH + 1)
    );
    assert!(parse(&too_deep).is_none());
    let huge = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(parse(&huge).is_none());
}

#[test]
fn the_test_reader_rejects_bad_json() {
    for bad in [
        "",
        "{",
        "{\"a\":1,}",
        "\"a\nb\"",
        "{\"a\":01x}",
        "[1 2]",
        "\"\\x\"",
        "{} {}",
        "tru",
        "-",
        "--1",
        "[-x]",
        "{\"a\":-}",
        "{\"a\":00}",
        "[01]",
        "[-01]",
        "[-00]",
        "\"\\u+041\"",
        "\"\\u-041\"",
        "\"\\u 041\"",
    ] {
        assert!(parse(bad).is_none(), "{bad:?}");
    }
    let v = parse("{\"a\":[1,\"b\\n\",null,true]}").unwrap();
    assert_eq!(v.get("a").and_then(Value::arr).map(<[Value]>::len), Some(4));
    assert_eq!(v.keys(), vec!["a"]);
    assert_eq!(v.get("a").unwrap().arr().unwrap()[0].num(), Some(1));
    assert_eq!(parse("\"\\u0041\"").unwrap().str(), Some("A"));
    let zeros = parse("[0,-0,10]").unwrap();
    assert_eq!(zeros.arr().map(<[Value]>::len), Some(3));
    let n = parse("[-5,7]").unwrap();
    assert_eq!(n.arr().unwrap()[0].int(), Some(-5));
    assert_eq!(n.arr().unwrap()[1].int(), Some(7));
    assert_eq!(n.arr().unwrap()[0].num(), None);
}

/// The reader agrees with `serde_json` on strings and escapes: both take the same text and read the
/// same value. Cases where this reader is stricter on purpose (a surrogate pair, a fraction) are
/// not in the table.
#[test]
fn strings_and_escapes_read_as_serde_json_reads_them() {
    let cases = [
        r#""plain""#,
        r#""\b""#,
        r#""\f""#,
        r#""a\bb\fc""#,
        r#""\n\r\t\"\\\/""#,
        r#""\u0008\u000c\u0041""#,
        r#""\x""#,
        r#""\a""#,
        r#""\v""#,
        r#""\u+041""#,
        r#""\u00""#,
        "\"a\u{8}b\"",
        "\"a\u{c}b\"",
        "\"a\nb\"",
    ];
    for text in cases {
        let ours = parse(text);
        let theirs = serde_json::from_str::<String>(text).ok();
        assert_eq!(
            ours.as_ref().and_then(Value::str).map(str::to_owned),
            theirs,
            "{text:?}"
        );
    }
}
