//! Canonical string interning for repeated names across runs and exploration.
//!
//! Node names, probe names, property IDs, guidance IDs, signal names, event
//! kinds, and observation keys come from small bounded sets that are often
//! known up-front. Storing a 4-byte [`SymbolId`] instead of cloning `String`
//! keys keeps hot maps, fork snapshots, and worker IPC compact and
//! allocation-free after first sight.

use std::collections::HashMap;
use std::fmt;
use std::ops::Index;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Compact canonical identifier indexing a [`SymbolTable`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SymbolId(u32);

impl SymbolId {
    /// Creates a [`SymbolId`] from its raw index.
    #[inline]
    pub const fn from_u32(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw `u32` index.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Returns the index as `usize`.
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Display for SymbolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sym#{}", self.0)
    }
}

/// Errors produced when validating or remapping [`SymbolTable`] entries.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SymbolError {
    #[error("symbol table contains duplicate entry {name:?}")]
    Duplicate { name: String },
    #[error("symbol id {id} out of range for table of length {len}")]
    OutOfRange { id: SymbolId, len: usize },
    #[error("symbol table exceeds u32::MAX entries")]
    Overflow,
}

/// Append-only canonical table mapping strings to dense [`SymbolId`] values.
///
/// Up-front symbols (such as node names, configured fault triggers, and known
/// probe names) can be pre-seeded with [`SymbolTable::from_known`] so every
/// participant starts with identical IDs. Later additions append in order and
/// can be synchronized incrementally with [`SymbolTable::delta_since`] and
/// [`SymbolTable::absorb_delta`].
#[derive(Clone, Debug, Default)]
pub struct SymbolTable {
    strings: Vec<String>,
    index: HashMap<String, SymbolId>,
}

impl PartialEq for SymbolTable {
    fn eq(&self, other: &Self) -> bool {
        self.strings == other.strings
    }
}

impl Eq for SymbolTable {}

impl Serialize for SymbolTable {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.strings.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SymbolTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let strings = Vec::<String>::deserialize(deserializer)?;
        Self::try_from_unique(strings).map_err(serde::de::Error::custom)
    }
}

impl SymbolTable {
    /// Creates an empty symbol table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty symbol table with preallocated capacity.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            strings: Vec::with_capacity(cap),
            index: HashMap::with_capacity(cap),
        }
    }

    /// Builds a table pre-seeded with known strings in iteration order,
    /// deduplicating repeated inputs while preserving first-seen IDs.
    pub fn from_known<I, S>(iter: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let iter = iter.into_iter();
        let (lower, _) = iter.size_hint();
        let mut table = Self::with_capacity(lower);
        for item in iter {
            table.intern(item.as_ref());
        }
        table
    }

    /// Builds a table from a serialized unique string list, failing closed on
    /// duplicates or index overflow.
    pub fn try_from_unique(strings: Vec<String>) -> Result<Self, SymbolError> {
        if strings.len() > u32::MAX as usize {
            return Err(SymbolError::Overflow);
        }
        let mut index = HashMap::with_capacity(strings.len());
        for (i, s) in strings.iter().enumerate() {
            let id = SymbolId(i as u32);
            if index.insert(s.clone(), id).is_some() {
                return Err(SymbolError::Duplicate { name: s.clone() });
            }
        }
        Ok(Self { strings, index })
    }

    /// Interns `name`, returning its existing [`SymbolId`] without allocation
    /// if already present, or appending it and assigning the next ID.
    pub fn intern(&mut self, name: &str) -> SymbolId {
        if let Some(&id) = self.index.get(name) {
            return id;
        }
        let raw = u32::try_from(self.strings.len()).expect("symbol table exceeds u32::MAX entries");
        let id = SymbolId(raw);
        let owned = name.to_owned();
        self.strings.push(owned.clone());
        self.index.insert(owned, id);
        id
    }

    /// Interns an owned `String`, reusing its allocation when newly added.
    pub fn intern_owned(&mut self, name: String) -> SymbolId {
        if let Some(&id) = self.index.get(&name) {
            return id;
        }
        let raw = u32::try_from(self.strings.len()).expect("symbol table exceeds u32::MAX entries");
        let id = SymbolId(raw);
        self.index.insert(name.clone(), id);
        self.strings.push(name);
        id
    }

    /// Looks up `name` without allocating or mutating the table.
    #[inline]
    pub fn get(&self, name: &str) -> Option<SymbolId> {
        self.index.get(name).copied()
    }

    /// Resolves `id` to its interned string slice in O(1).
    #[inline]
    pub fn resolve(&self, id: SymbolId) -> Option<&str> {
        self.strings.get(id.index()).map(String::as_str)
    }

    /// Resolves `id` to its interned string slice, returning [`SymbolError::OutOfRange`]
    /// if `id` is not present.
    #[inline]
    pub fn resolve_checked(&self, id: SymbolId) -> Result<&str, SymbolError> {
        self.resolve(id).ok_or(SymbolError::OutOfRange {
            id,
            len: self.strings.len(),
        })
    }

    /// Returns `true` if `id` indexes an entry in this table.
    #[inline]
    pub fn contains_id(&self, id: SymbolId) -> bool {
        id.index() < self.strings.len()
    }

    /// Number of interned symbols.
    #[inline]
    pub fn len(&self) -> usize {
        self.strings.len()
    }

    /// Returns `true` when no symbols are interned.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.strings.is_empty()
    }

    /// Returns all interned strings in [`SymbolId`] order.
    #[inline]
    pub fn as_slice(&self) -> &[String] {
        &self.strings
    }

    /// Iterates `(SymbolId, &str)` pairs in ID order.
    pub fn iter(&self) -> impl Iterator<Item = (SymbolId, &str)> {
        self.strings
            .iter()
            .enumerate()
            .map(|(i, s)| (SymbolId(i as u32), s.as_str()))
    }

    /// Returns the slice of symbols appended since `watermark` for incremental
    /// worker-to-coordinator sync.
    #[inline]
    pub fn delta_since(&self, watermark: usize) -> &[String] {
        self.strings.get(watermark..).unwrap_or(&[])
    }

    /// Builds an identity remap vector for the current contents of this table
    /// (used when a remote participant was initialized with a clone of this table).
    pub fn identity_remap(&self) -> Vec<SymbolId> {
        (0..self.strings.len())
            .map(|i| SymbolId(i as u32))
            .collect()
    }

    /// Interns a remote participant's newly appended symbols into `self` and
    /// extends `remap` with the canonical [`SymbolId`] for each remote ID.
    pub fn absorb_delta(&mut self, delta: &[String], remap: &mut Vec<SymbolId>) {
        remap.reserve(delta.len());
        for s in delta {
            let canonical = self.intern(s);
            remap.push(canonical);
        }
    }

    /// Translates a remote `local` [`SymbolId`] through `remap`, failing closed
    /// when `local` is out of range.
    #[inline]
    pub fn remap_id(remap: &[SymbolId], local: SymbolId) -> Result<SymbolId, SymbolError> {
        remap.get(local.index()).copied().ok_or(SymbolError::OutOfRange {
            id: local,
            len: remap.len(),
        })
    }
}

impl Index<SymbolId> for SymbolTable {
    type Output = str;

    #[inline]
    fn index(&self, id: SymbolId) -> &Self::Output {
        &self.strings[id.index()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_known_preserves_order_and_deduplicates() {
        let mut table = SymbolTable::from_known(["node0", "node1", "node0", "probe.a"]);
        assert_eq!(table.len(), 3);
        assert_eq!(table.get("node0"), Some(SymbolId::from_u32(0)));
        assert_eq!(table.get("node1"), Some(SymbolId::from_u32(1)));
        assert_eq!(table.get("probe.a"), Some(SymbolId::from_u32(2)));
        assert_eq!(table.get("missing"), None);

        assert_eq!(table.intern("node1"), SymbolId::from_u32(1));
        assert_eq!(table.intern_owned("probe.b".to_string()), SymbolId::from_u32(3));
        assert_eq!(&table[SymbolId::from_u32(3)], "probe.b");
        assert_eq!(table.resolve_checked(SymbolId::from_u32(99)), Err(SymbolError::OutOfRange {
            id: SymbolId::from_u32(99),
            len: 4,
        }));
    }

    #[test]
    fn serde_roundtrip_and_duplicate_rejection() {
        let table = SymbolTable::from_known(["alpha", "beta", "gamma"]);
        let json = serde_json::to_string(&table).unwrap();
        let decoded: SymbolTable = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, table);
        assert_eq!(decoded.get("beta"), Some(SymbolId::from_u32(1)));

        let dup_err = serde_json::from_str::<SymbolTable>(r#"["alpha","beta","alpha"]"#);
        assert!(dup_err.is_err());
    }

    #[test]
    fn delta_sync_remaps_divergent_workers_to_canonical_ids() {
        let mut coord = SymbolTable::from_known(["node0", "node1"]);
        let mut worker_a = coord.clone();
        let mut worker_b = coord.clone();
        let mut map_a = coord.identity_remap();
        let mut map_b = coord.identity_remap();

        let a_wm = worker_a.len();
        let a_foo = worker_a.intern("foo");
        let a_bar = worker_a.intern("bar");
        let b_wm = worker_b.len();
        let b_bar = worker_b.intern("bar");
        let b_baz = worker_b.intern("baz");

        coord.absorb_delta(worker_a.delta_since(a_wm), &mut map_a);
        coord.absorb_delta(worker_b.delta_since(b_wm), &mut map_b);

        let c_foo = SymbolTable::remap_id(&map_a, a_foo).unwrap();
        let c_bar_a = SymbolTable::remap_id(&map_a, a_bar).unwrap();
        let c_bar_b = SymbolTable::remap_id(&map_b, b_bar).unwrap();
        let c_baz = SymbolTable::remap_id(&map_b, b_baz).unwrap();

        assert_eq!(c_bar_a, c_bar_b);
        assert_eq!(&coord[c_foo], "foo");
        assert_eq!(&coord[c_bar_a], "bar");
        assert_eq!(&coord[c_baz], "baz");
        assert!(SymbolTable::remap_id(&map_b, SymbolId::from_u32(99)).is_err());
    }
}
