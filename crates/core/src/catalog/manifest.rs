//! The catalog manifest `catalogs.toml` (plan 10.3, task P3-13).
//!
//! The server reads it from `<config>/catalogs/catalogs.toml`. Each `[[catalog]]` names one file
//! next to it and says how to read the file. This module parses the text only. It reads no file.
//!
//! ```toml
//! [[catalog]]
//! file = "tor-project.html"       # a plain file name in the same folder
//! format = "html"                 # markdown | csv | list | html
//! source = "Tor Project onion list"
//! license = "Public page, imported by the operator"
//! category = "official"           # optional, becomes a tag on every entry
//! ```
//!
//! Errors carry fixed codes and no file text. A bad table makes the manifest unusable
//! ([`ManifestError`]). A bad `[[catalog]]` entry skips that entry only ([`EntryError`]), so the
//! server can count it and still load the others.

use toml::{Table, Value};

use super::Format;

/// Most `[[catalog]]` entries in one manifest.
pub const MAX_CATALOGS: usize = 32;
/// Largest manifest text, in bytes.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Longest catalog file name, in bytes.
pub const MAX_FILE_NAME_BYTES: usize = 128;

/// One catalog the manifest asks for. The strings are not checked here beyond their type: the
/// importer checks `source`, `license` and `category` and refuses a bad one with its own code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// A plain file name: letters, digits, `.`, `_` and `-`, not starting with `.`.
    pub file: String,
    pub format: Format,
    pub source: String,
    pub license: String,
    pub category: Option<String>,
}

/// Why the whole manifest cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    /// Larger than [`MAX_MANIFEST_BYTES`].
    TooLarge,
    /// Not valid TOML.
    Syntax,
    /// A top level key other than `catalog`.
    UnknownKey,
    /// `catalog` is not an array of tables.
    WrongType,
    /// More than [`MAX_CATALOGS`] entries.
    TooMany,
}

impl ManifestError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "manifest_too_large",
            Self::Syntax => "manifest_syntax",
            Self::UnknownKey => "manifest_unknown_key",
            Self::WrongType => "manifest_wrong_type",
            Self::TooMany => "manifest_too_many",
        }
    }
}

/// Why one `[[catalog]]` entry is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    MissingKey,
    WrongType,
    UnknownKey,
    /// `file` is not a plain file name.
    BadFile,
    /// `format` is not one of the four names.
    BadFormat,
}

impl EntryError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingKey => "entry_missing_key",
            Self::WrongType => "entry_wrong_type",
            Self::UnknownKey => "entry_unknown_key",
            Self::BadFile => "entry_bad_file",
            Self::BadFormat => "entry_bad_format",
        }
    }
}

/// The format named by a manifest.
pub fn format_from_name(name: &str) -> Option<Format> {
    match name {
        "markdown" => Some(Format::MarkdownTable),
        "csv" => Some(Format::MasterCsv),
        "list" => Some(Format::AddressList),
        "html" => Some(Format::TorProjectHtml),
        _ => None,
    }
}

/// A plain file name: 1 to [`MAX_FILE_NAME_BYTES`] bytes of letters, digits, `.`, `_` and `-`,
/// with no leading `.`. No separator, no `..`, no hidden file.
pub fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_FILE_NAME_BYTES
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parses the manifest text. One result per `[[catalog]]` entry, in file order.
pub fn parse(text: &str) -> Result<Vec<Result<ManifestEntry, EntryError>>, ManifestError> {
    if text.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge);
    }
    let mut root: Table = text.parse().map_err(|_| ManifestError::Syntax)?;
    let list = match root.remove("catalog") {
        None => Vec::new(),
        Some(Value::Array(a)) => a,
        Some(_) => return Err(ManifestError::WrongType),
    };
    if !root.is_empty() {
        return Err(ManifestError::UnknownKey);
    }
    if list.len() > MAX_CATALOGS {
        return Err(ManifestError::TooMany);
    }
    Ok(list.into_iter().map(entry).collect())
}

fn entry(v: Value) -> Result<ManifestEntry, EntryError> {
    let Value::Table(mut t) = v else {
        return Err(EntryError::WrongType);
    };
    let file = take_str(&mut t, "file")?.ok_or(EntryError::MissingKey)?;
    let format = take_str(&mut t, "format")?.ok_or(EntryError::MissingKey)?;
    let source = take_str(&mut t, "source")?.ok_or(EntryError::MissingKey)?;
    let license = take_str(&mut t, "license")?.ok_or(EntryError::MissingKey)?;
    let category = take_str(&mut t, "category")?;
    if !t.is_empty() {
        return Err(EntryError::UnknownKey);
    }
    if !is_plain_file_name(&file) {
        return Err(EntryError::BadFile);
    }
    let format = format_from_name(&format).ok_or(EntryError::BadFormat)?;
    Ok(ManifestEntry {
        file,
        format,
        source,
        license,
        category,
    })
}

fn take_str(t: &mut Table, key: &str) -> Result<Option<String>, EntryError> {
    match t.remove(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(EntryError::WrongType),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str =
        "[[catalog]]\nfile = \"a.txt\"\nformat = \"list\"\nsource = \"S\"\nlicense = \"L\"\n";

    fn only(text: &str) -> Result<ManifestEntry, EntryError> {
        parse(text).unwrap().remove(0)
    }

    #[test]
    fn a_full_entry_is_read() {
        let e = only(&format!("{OK}category = \"official\"\n")).unwrap();
        assert_eq!(e.file, "a.txt");
        assert_eq!(e.format, Format::AddressList);
        assert_eq!(e.source, "S");
        assert_eq!(e.license, "L");
        assert_eq!(e.category.as_deref(), Some("official"));
    }

    #[test]
    fn every_format_name_maps_and_other_names_do_not() {
        for (name, want) in [
            ("markdown", Format::MarkdownTable),
            ("csv", Format::MasterCsv),
            ("list", Format::AddressList),
            ("html", Format::TorProjectHtml),
        ] {
            assert_eq!(format_from_name(name), Some(want));
        }
        for bad in ["", "Markdown", "markdown_table", "json", "md", "html "] {
            assert_eq!(format_from_name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn no_file_and_no_catalog_is_an_empty_list() {
        assert!(parse("").unwrap().is_empty());
        assert!(parse("# nothing\n").unwrap().is_empty());
    }

    #[test]
    #[rustfmt::skip]
    fn bad_entries_are_skipped_with_a_code_and_the_rest_load() {
        let cases: [(&str, String, EntryError); 12] = [
            ("no file", OK.replace("file = \"a.txt\"\n", ""), EntryError::MissingKey),
            ("no format", OK.replace("format = \"list\"\n", ""), EntryError::MissingKey),
            ("no source", OK.replace("source = \"S\"\n", ""), EntryError::MissingKey),
            ("no license", OK.replace("license = \"L\"\n", ""), EntryError::MissingKey),
            ("file not text", OK.replace("\"a.txt\"", "1"), EntryError::WrongType),
            ("category not text", format!("{OK}category = 1\n"), EntryError::WrongType),
            ("unknown key", format!("{OK}extra = 1\n"), EntryError::UnknownKey),
            ("path in file", OK.replace("a.txt", "sub/a.txt"), EntryError::BadFile),
            ("parent in file", OK.replace("a.txt", "../a.txt"), EntryError::BadFile),
            ("hidden file", OK.replace("a.txt", ".a.txt"), EntryError::BadFile),
            ("empty file name", OK.replace("a.txt", ""), EntryError::BadFile),
            ("unknown format", OK.replace("\"list\"", "\"json\""), EntryError::BadFormat),
        ];
        for (name, text, want) in cases {
            let both = format!("{text}\n{OK}");
            let got = parse(&both).unwrap();
            assert_eq!(got.len(), 2, "{name}");
            assert_eq!(got[0], Err(want), "{name}");
            assert!(got[1].is_ok(), "{name}: the next entry must still load");
        }
    }

    #[test]
    fn plain_file_names() {
        for good in ["a", "a.txt", "tor-project_2026.html", "A1.csv"] {
            assert!(is_plain_file_name(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "a\\b",
            "a b",
            "a\u{0}b",
            "caf\u{e9}.txt",
            &"a".repeat(MAX_FILE_NAME_BYTES + 1),
        ] {
            assert!(!is_plain_file_name(bad), "{bad:?}");
        }
        assert!(is_plain_file_name(&"a".repeat(MAX_FILE_NAME_BYTES)));
    }

    #[test]
    fn a_broken_manifest_is_refused_as_a_whole() {
        let many = OK.repeat(MAX_CATALOGS + 1);
        let cases: [(&str, String, ManifestError); 5] = [
            ("syntax", "[[catalog".into(), ManifestError::Syntax),
            (
                "not an array",
                "catalog = 1".into(),
                ManifestError::WrongType,
            ),
            (
                "unknown top key",
                format!("other = 1\n{OK}"),
                ManifestError::UnknownKey,
            ),
            ("too many", many, ManifestError::TooMany),
            (
                "too large",
                " ".repeat(MAX_MANIFEST_BYTES + 1),
                ManifestError::TooLarge,
            ),
        ];
        for (name, text, want) in cases {
            assert_eq!(parse(&text).unwrap_err(), want, "{name}");
        }
        assert!(parse(&OK.repeat(MAX_CATALOGS)).is_ok());
    }

    #[test]
    fn codes_are_fixed_snake_case() {
        for c in [
            ManifestError::TooLarge.code(),
            ManifestError::Syntax.code(),
            ManifestError::UnknownKey.code(),
            ManifestError::WrongType.code(),
            ManifestError::TooMany.code(),
            EntryError::MissingKey.code(),
            EntryError::WrongType.code(),
            EntryError::UnknownKey.code(),
            EntryError::BadFile.code(),
            EntryError::BadFormat.code(),
        ] {
            assert!(
                c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{c}"
            );
        }
    }
}
