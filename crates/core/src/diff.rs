//! Two-level diff of a monitored page (plan 12, task P5-3).
//!
//! Pure code. The caller hands over what a parser read, and the engagement keys turn it into
//! keyed hashes. A [`Page`] holds hashes only, so it can sit in the state store: no page text, no
//! item text.
//!
//! | Level | Rule |
//! |---|---|
//! | Page | The same content hash as last time skips the page, when the stored items are the same too. Same hash with other items is [`PageDiff::Mismatch`]. |
//! | Item | Items match by key. A key only in the new page is [`Change::New`]. A key only in the old page is [`Change::Removed`]. The same key with another field hash is [`Change::Changed`], and it names the fields that differ. |
//!
//! Order never matters. Items and fields are sorted by hash and name, so two parses of the same
//! page in another order give the same [`Page`] and the same diff. An empty item key and two items
//! with one key are refused ([`BuildError`]): folding them into one item could hide a change.
//!
//! `apply(old, diff_items(old, new)) == new` for every pair of sorted item lists.
//!
//! Callers must not diff a page that could not be read. A failed fetch or a degraded parse has
//! no item list, and an empty list would report every item as removed. [`crate::monitor`] never
//! diffs such a page.

use crate::audit::Digest;
use crate::grading::Id;
use crate::state::EngagementKeys;

/// Most items one page may hold. A bigger page is refused, not cut: a cut would report the
/// items past it as removed.
pub const MAX_ITEMS: usize = 500;
/// Most fields one item may hold.
pub const MAX_FIELDS: usize = 8;

/// A keyed hash of 16 bytes (see [`EngagementKeys::keyed_hash`]).
pub type Hash = [u8; 16];

/// One item as a parser read it. It lives in memory during a run and is never stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawItem {
    /// What makes the item the same item next time: a post id, a listing slug. Not the text
    /// that changes.
    pub key: Vec<u8>,
    /// Named parts of the item. Names are fixed by the parser, never taken from the page.
    pub fields: Vec<(Id, Vec<u8>)>,
}

/// Why a page could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildError {
    TooManyItems,
    TooManyFields,
    /// One item names a field twice.
    DuplicateField,
    /// An item has an empty key. All such items would be one item.
    EmptyKey,
    /// Two items of one page have the same key. One would hide the other.
    DuplicateKey,
}

impl BuildError {
    pub const fn code(self) -> &'static str {
        match self {
            BuildError::TooManyItems => "too_many_items",
            BuildError::TooManyFields => "too_many_fields",
            BuildError::DuplicateField => "duplicate_field",
            BuildError::EmptyKey => "empty_key",
            BuildError::DuplicateKey => "duplicate_key",
        }
    }
}

/// The stored form of one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub key: Hash,
    /// Hash over all field hashes. Equal digests mean equal items.
    pub digest: Hash,
    /// Sorted by name, names unique.
    pub fields: Vec<(Id, Hash)>,
}

/// The stored form of one page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub content: Hash,
    /// Sorted by key, keys unique.
    pub items: Vec<Item>,
}

/// One difference between two item lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    New(Item),
    /// `item` is the new version. `fields` are the names that were added, removed or changed.
    Changed {
        item: Item,
        fields: Vec<Id>,
    },
    Removed(Hash),
}

impl Change {
    pub fn key(&self) -> Hash {
        match self {
            Change::New(i) | Change::Changed { item: i, .. } => i.key,
            Change::Removed(k) => *k,
        }
    }

    pub const fn code(&self) -> &'static str {
        match self {
            Change::New(_) => "item_new",
            Change::Changed { .. } => "item_changed",
            Change::Removed(_) => "item_removed",
        }
    }
}

/// The result of comparing a page with the one before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageDiff {
    /// The content hash is unchanged and so are the items. Nothing differs.
    Skipped,
    /// The content hash is unchanged but the items differ. The same text gave other items, for
    /// example after a parser change. No item is compared and the caller must not replace the
    /// stored page: a silent replace would hide what changed.
    Mismatch,
    /// Sorted by item key.
    Items(Vec<Change>),
}

/// Builds the stored page. `scope` is the keyed hash of the source, so one item on two sources
/// has two hashes. `content` is the SHA-256 of the sanitized page text.
pub fn build_page(
    keys: &EngagementKeys,
    scope: &Hash,
    content: &Digest,
    raw: &[RawItem],
) -> Result<Page, BuildError> {
    if raw.len() > MAX_ITEMS {
        return Err(BuildError::TooManyItems);
    }
    let mut items = raw
        .iter()
        .map(|r| build_item(keys, scope, r))
        .collect::<Result<Vec<Item>, _>>()?;
    items.sort_by_key(|i| i.key);
    if items.windows(2).any(|w| w[0].key == w[1].key) {
        return Err(BuildError::DuplicateKey);
    }
    Ok(Page {
        content: keys.keyed_hash(&domain("page", scope), content.as_bytes()),
        items,
    })
}

fn domain(label: &str, scope: &Hash) -> String {
    let mut d = String::from(label);
    d.push('/');
    d.extend(scope.iter().map(|b| format!("{b:02x}")));
    d
}

/// The stored key of an item: the keyed hash of the parser's key inside one source. A caller
/// that holds the raw items uses it to find the text of an item that an event names.
pub fn item_key(keys: &EngagementKeys, scope: &Hash, raw_key: &[u8]) -> Hash {
    keys.keyed_hash(&domain("item", scope), raw_key)
}

fn build_item(keys: &EngagementKeys, scope: &Hash, raw: &RawItem) -> Result<Item, BuildError> {
    if raw.key.is_empty() {
        return Err(BuildError::EmptyKey);
    }
    if raw.fields.len() > MAX_FIELDS {
        return Err(BuildError::TooManyFields);
    }
    let mut fields: Vec<(Id, Hash)> = raw
        .fields
        .iter()
        .map(|(name, value)| {
            let d = domain(&format!("field/{}", name.as_str()), scope);
            (name.clone(), keys.keyed_hash(&d, value))
        })
        .collect();
    fields.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    if fields.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(BuildError::DuplicateField);
    }
    // Name and hash of every field, in name order. A zero byte ends each name.
    let mut joined = Vec::new();
    for (name, hash) in &fields {
        joined.extend_from_slice(name.as_str().as_bytes());
        joined.push(0);
        joined.extend_from_slice(hash);
    }
    Ok(Item {
        key: item_key(keys, scope, &raw.key),
        digest: keys.keyed_hash(&domain("digest", scope), &joined),
        fields,
    })
}

/// Compares a page with the stored one. With no stored page every item is new.
pub fn diff_page(old: Option<&Page>, new: &Page) -> PageDiff {
    match old {
        Some(o) if o.content == new.content && o.items == new.items => PageDiff::Skipped,
        Some(o) if o.content == new.content => PageDiff::Mismatch,
        Some(o) => PageDiff::Items(diff_items(&o.items, &new.items)),
        None => PageDiff::Items(diff_items(&[], &new.items)),
    }
}

/// Both lists must be sorted by key with unique keys, as [`build_page`] makes them.
pub fn diff_items(old: &[Item], new: &[Item]) -> Vec<Change> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < old.len() || j < new.len() {
        match (old.get(i), new.get(j)) {
            (Some(o), Some(n)) if o.key == n.key => {
                if o.digest != n.digest {
                    out.push(Change::Changed {
                        item: n.clone(),
                        fields: changed_fields(&o.fields, &n.fields),
                    });
                }
                i += 1;
                j += 1;
            }
            (Some(o), Some(n)) if o.key < n.key => {
                out.push(Change::Removed(o.key));
                i += 1;
            }
            (Some(o), None) => {
                out.push(Change::Removed(o.key));
                i += 1;
            }
            (_, Some(n)) => {
                out.push(Change::New(n.clone()));
                j += 1;
            }
            (None, None) => break,
        }
    }
    out
}

/// Names that exist on one side only, or on both with other hashes. Both lists are sorted.
fn changed_fields(old: &[(Id, Hash)], new: &[(Id, Hash)]) -> Vec<Id> {
    let mut names: Vec<&Id> = Vec::new();
    for (name, hash) in old {
        if new.iter().find(|(n, _)| n == name).map(|(_, h)| h) != Some(hash) {
            names.push(name);
        }
    }
    for (name, _) in new {
        if !old.iter().any(|(n, _)| n == name) {
            names.push(name);
        }
    }
    names.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    names.into_iter().cloned().collect()
}

/// The item list after `changes`, sorted by key. A change that does not fit `old` (a `New`
/// for a key that exists, or a `Removed` for one that does not) still applies as written, so
/// the result is always a sorted list with unique keys.
pub fn apply(old: &[Item], changes: &[Change]) -> Vec<Item> {
    let mut items: Vec<Item> = old.to_vec();
    for c in changes {
        items.retain(|i| i.key != c.key());
        if let Change::New(i) | Change::Changed { item: i, .. } = c {
            items.push(i.clone());
        }
    }
    items.sort_by_key(|i| i.key);
    items
}

#[cfg(test)]
#[path = "diff_tests.rs"]
mod tests;
