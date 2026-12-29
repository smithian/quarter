//! The Merkle Search Tree of the ATproto repository.
//!
//! An `Mst` is an immutable handle on a root CID. Every operation reads nodes from a
//! [`BlockStore`], writes the nodes it creates, and returns a new handle. The tree is
//! canonical: the same key/value set always yields the same root, whatever the order of
//! operations.
//!
//! A node at layer `L` holds the keys of height `L` in its range, with subtrees at layer
//! `L − 1` in the gaps. A subtree may hold only a pointer (no keys of its own) when the
//! keys below it are lower still. The root sits at the height of its highest key.

mod util;

use std::collections::{BTreeMap, BTreeSet};

use ipld_core::cid::Cid;
use serde::{Deserialize, Serialize};

use crate::blockstore::{BlockStore, StoreError};
use crate::dagcbor::{from_dag_cbor, to_dag_cbor, EncodeError};
use crate::syntax::is_valid_mst_key;
pub use util::{common_prefix_len, key_height};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MstError {
    #[error("key already present: {0}")]
    KeyExists(String),
    #[error("key not present: {0}")]
    KeyMissing(String),
    #[error("invalid key: {0:?}")]
    InvalidKey(String),
    #[error("block not found: {0}")]
    MissingBlock(Cid),
    #[error("invalid MST node: {0}")]
    InvalidNode(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Encode(#[from] EncodeError),
}

/// One change between two trees. `old`/`new` are `None` where the key is absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyChange {
    pub key: String,
    pub old: Option<Cid>,
    pub new: Option<Cid>,
}

/// The wire form of a node: `{l, e: [{p, k, v, t}]}`, keys prefix-compressed.
#[derive(Serialize, Deserialize)]
struct NodeData {
    l: Option<Cid>,
    e: Vec<EntryData>,
}

#[derive(Serialize, Deserialize)]
struct EntryData {
    p: usize,
    #[serde(with = "serde_bytes")]
    k: Vec<u8>,
    v: Cid,
    t: Option<Cid>,
}

/// A decoded node entry: a key/value leaf, or a pointer to a subtree one layer down.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    Leaf(String, Cid),
    Tree(Cid),
}

type Entries = Vec<Entry>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Mst {
    root: Cid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Put {
    Add,
    Update,
}

impl Mst {
    /// An empty tree; writes the empty root node.
    pub fn create(store: &mut dyn BlockStore) -> Result<Mst, MstError> {
        Ok(Mst {
            root: write_node(store, &[])?,
        })
    }

    pub fn load(root: Cid) -> Mst {
        Mst { root }
    }

    pub fn root(&self) -> Cid {
        self.root
    }

    pub fn get(&self, store: &dyn BlockStore, key: &str) -> Result<Option<Cid>, MstError> {
        let mut cid = self.root;
        let mut layer = root_layer(store, &cid)?;
        loop {
            let entries = read_node(store, &cid, Some(layer))?;
            let pos = leaf_pos(&entries, key);
            match entries.get(pos) {
                Some(Entry::Leaf(k, v)) if k == key => return Ok(Some(*v)),
                _ => {}
            }
            match pos.checked_sub(1).map(|i| &entries[i]) {
                Some(Entry::Tree(sub)) => {
                    cid = *sub;
                    layer -= 1;
                }
                _ => return Ok(None),
            }
        }
    }

    pub fn add(&self, store: &mut dyn BlockStore, key: &str, value: Cid) -> Result<Mst, MstError> {
        self.put(store, key, value, Put::Add)
    }

    pub fn update(
        &self,
        store: &mut dyn BlockStore,
        key: &str,
        value: Cid,
    ) -> Result<Mst, MstError> {
        self.put(store, key, value, Put::Update)
    }

    pub fn delete(&self, store: &mut dyn BlockStore, key: &str) -> Result<Mst, MstError> {
        let layer = root_layer(store, &self.root)?;
        let height = key_height(key);
        if height > layer {
            return Err(MstError::KeyMissing(key.to_string()));
        }
        let mut root = delete(store, self.root, layer, key, height)?;
        // Trim: a root holding only a pointer gives way to its child.
        while let Some(cid) = root {
            let entries = read_node(store, &cid, None)?;
            match entries.as_slice() {
                [Entry::Tree(child)] => root = Some(*child),
                _ => break,
            }
        }
        Ok(Mst {
            root: match root {
                Some(cid) => cid,
                None => write_node(store, &[])?,
            },
        })
    }

    /// The CIDs of every node in the tree, root first.
    pub fn node_cids(&self, store: &dyn BlockStore) -> Result<Vec<Cid>, MstError> {
        let mut out = Vec::new();
        let mut stack = vec![(self.root, root_layer(store, &self.root)?)];
        while let Some((cid, layer)) = stack.pop() {
            out.push(cid);
            for e in read_node(store, &cid, Some(layer))? {
                if let Entry::Tree(sub) = e {
                    stack.push((sub, layer - 1));
                }
            }
        }
        Ok(out)
    }

    /// Every key/value in key order.
    pub fn entries(&self, store: &dyn BlockStore) -> Result<Vec<(String, Cid)>, MstError> {
        let mut out = Vec::new();
        let layer = root_layer(store, &self.root)?;
        walk(store, &self.root, layer, &mut out)?;
        Ok(out)
    }

    /// The changes from `self` to `newer`, sorted by key. Subtrees with equal CIDs are
    /// skipped: a node's layer follows from its content, so equal subtrees sit at the
    /// same layer, and the walk compares the two trees one layer at a time.
    pub fn diff(&self, store: &dyn BlockStore, newer: &Mst) -> Result<Vec<KeyChange>, MstError> {
        let la = root_layer(store, &self.root)?;
        let lb = root_layer(store, &newer.root)?;
        let mut frontier: BTreeMap<u8, [BTreeSet<Cid>; 2]> = BTreeMap::new();
        frontier.entry(la).or_default()[0].insert(self.root);
        frontier.entry(lb).or_default()[1].insert(newer.root);
        let mut leaves: [BTreeMap<String, Cid>; 2] = Default::default();
        while let Some((layer, [a, b])) = frontier.pop_last() {
            for (side, nodes) in [(0, a.difference(&b)), (1, b.difference(&a))] {
                for cid in nodes {
                    for e in read_node(store, cid, Some(layer))? {
                        match e {
                            Entry::Leaf(k, v) => {
                                leaves[side].insert(k, v);
                            }
                            Entry::Tree(sub) => {
                                frontier.entry(layer - 1).or_default()[side].insert(sub);
                            }
                        }
                    }
                }
            }
        }
        let [old, new] = leaves;
        let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
        Ok(keys
            .into_iter()
            .filter_map(|k| {
                let (o, n) = (old.get(k).copied(), new.get(k).copied());
                (o != n).then(|| KeyChange {
                    key: k.clone(),
                    old: o,
                    new: n,
                })
            })
            .collect())
    }

    /// The node CIDs that prove `key` present or absent, including the neighbouring
    /// nodes needed to invert an add or delete of it. Mirrors `@atproto/repo`
    /// `getCoveringProof`, which the interop fixtures were generated from.
    pub fn covering_proof(
        &self,
        store: &dyn BlockStore,
        key: &str,
    ) -> Result<BTreeSet<Cid>, MstError> {
        let layer = root_layer(store, &self.root)?;
        let mut out = BTreeSet::new();
        proof_for_key(store, self.root, layer, key, &mut out)?;
        proof_for_left_sib(store, self.root, layer, key, &mut out)?;
        proof_for_right_sib(store, self.root, layer, key, &mut out)?;
        Ok(out)
    }

    fn put(
        &self,
        store: &mut dyn BlockStore,
        key: &str,
        value: Cid,
        mode: Put,
    ) -> Result<Mst, MstError> {
        if !is_valid_mst_key(key) {
            return Err(MstError::InvalidKey(key.to_string()));
        }
        let layer = root_layer(store, &self.root)?;
        let height = key_height(key);
        if height <= layer {
            let root = insert(store, Some(self.root), layer, key, value, height, mode)?;
            return Ok(Mst { root });
        }
        // The key belongs above the current root: split the tree around it and lift
        // both halves to just below the new root.
        if mode == Put::Update {
            return Err(MstError::KeyMissing(key.to_string()));
        }
        let (left, right) = split(store, Some(self.root), layer, key)?;
        let left = lift(store, left, layer, height - 1)?;
        let right = lift(store, right, layer, height - 1)?;
        let mut entries = Vec::new();
        entries.extend(left.map(Entry::Tree));
        entries.push(Entry::Leaf(key.to_string(), value));
        entries.extend(right.map(Entry::Tree));
        Ok(Mst {
            root: write_node(store, &entries)?,
        })
    }
}

fn entry_at(entries: &[Entry], i: Option<usize>) -> Option<&Entry> {
    i.and_then(|i| entries.get(i))
}

fn proof_for_key(
    store: &dyn BlockStore,
    cid: Cid,
    layer: u8,
    key: &str,
    out: &mut BTreeSet<Cid>,
) -> Result<(), MstError> {
    let entries = read_node(store, &cid, Some(layer))?;
    let i = leaf_pos(&entries, key);
    match entries.get(i) {
        Some(Entry::Leaf(k, _)) if k == key => {}
        _ => match entry_at(&entries, i.checked_sub(1)) {
            Some(Entry::Tree(sub)) => proof_for_key(store, *sub, layer - 1, key, out)?,
            _ => return Ok(()),
        },
    }
    out.insert(cid);
    Ok(())
}

fn proof_for_left_sib(
    store: &dyn BlockStore,
    cid: Cid,
    layer: u8,
    key: &str,
    out: &mut BTreeSet<Cid>,
) -> Result<(), MstError> {
    let entries = read_node(store, &cid, Some(layer))?;
    let i = leaf_pos(&entries, key);
    if let Some(Entry::Tree(sub)) = entry_at(&entries, i.checked_sub(1)) {
        proof_for_left_sib(store, *sub, layer - 1, key, out)?;
    }
    out.insert(cid);
    Ok(())
}

fn proof_for_right_sib(
    store: &dyn BlockStore,
    cid: Cid,
    layer: u8,
    key: &str,
    out: &mut BTreeSet<Cid>,
) -> Result<(), MstError> {
    let entries = read_node(store, &cid, Some(layer))?;
    let i = leaf_pos(&entries, key);
    let found = entries.get(i).or(entry_at(&entries, i.checked_sub(1)));
    let next = match found {
        Some(Entry::Tree(sub)) => Some(sub),
        Some(Entry::Leaf(k, _)) => {
            let j = if k == key {
                Some(i + 1)
            } else {
                i.checked_sub(1)
            };
            match entry_at(&entries, j) {
                Some(Entry::Tree(sub)) => Some(sub),
                _ => None,
            }
        }
        None => None,
    };
    if let Some(sub) = next {
        proof_for_right_sib(store, *sub, layer - 1, key, out)?;
    }
    out.insert(cid);
    Ok(())
}

/// Index of the first leaf whose key is `>= key`, or `entries.len()`.
fn leaf_pos(entries: &[Entry], key: &str) -> usize {
    entries
        .iter()
        .position(|e| matches!(e, Entry::Leaf(k, _) if k.as_str() >= key))
        .unwrap_or(entries.len())
}

fn insert(
    store: &mut dyn BlockStore,
    node: Option<Cid>,
    layer: u8,
    key: &str,
    value: Cid,
    height: u8,
    mode: Put,
) -> Result<Cid, MstError> {
    let mut entries = match node {
        Some(cid) => read_node(store, &cid, Some(layer))?,
        None => Vec::new(),
    };
    let pos = leaf_pos(&entries, key);
    if height == layer {
        if let Some(Entry::Leaf(k, v)) = entries.get_mut(pos) {
            if k == key {
                if mode == Put::Add {
                    return Err(MstError::KeyExists(key.to_string()));
                }
                *v = value;
                return write_node(store, &entries);
            }
        }
        if mode == Put::Update {
            return Err(MstError::KeyMissing(key.to_string()));
        }
        let leaf = Entry::Leaf(key.to_string(), value);
        match pos.checked_sub(1).map(|i| entries[i].clone()) {
            Some(Entry::Tree(sub)) => {
                let (l, r) = split(store, Some(sub), layer - 1, key)?;
                let parts: Vec<Entry> = l
                    .map(Entry::Tree)
                    .into_iter()
                    .chain([leaf])
                    .chain(r.map(Entry::Tree))
                    .collect();
                entries.splice(pos - 1..pos, parts);
            }
            _ => entries.insert(pos, leaf),
        }
    } else {
        match pos.checked_sub(1).map(|i| entries[i].clone()) {
            Some(Entry::Tree(sub)) => {
                entries[pos - 1] = Entry::Tree(insert(
                    store,
                    Some(sub),
                    layer - 1,
                    key,
                    value,
                    height,
                    mode,
                )?);
            }
            _ => {
                if mode == Put::Update {
                    return Err(MstError::KeyMissing(key.to_string()));
                }
                let sub = insert(store, None, layer - 1, key, value, height, mode)?;
                entries.insert(pos, Entry::Tree(sub));
            }
        }
    }
    write_node(store, &entries)
}

/// Returns the new node, or `None` when it would be empty.
fn delete(
    store: &mut dyn BlockStore,
    node: Cid,
    layer: u8,
    key: &str,
    height: u8,
) -> Result<Option<Cid>, MstError> {
    let mut entries = read_node(store, &node, Some(layer))?;
    let pos = leaf_pos(&entries, key);
    if height == layer {
        match entries.get(pos) {
            Some(Entry::Leaf(k, _)) if k == key => {}
            _ => return Err(MstError::KeyMissing(key.to_string())),
        }
        entries.remove(pos);
        // The subtrees either side of the removed key now touch: merge them.
        if let (Some(Entry::Tree(a)), Some(Entry::Tree(b))) =
            (pos.checked_sub(1).map(|i| &entries[i]), entries.get(pos))
        {
            let merged = merge(store, Some(*a), Some(*b), layer - 1)?;
            let parts: Vec<Entry> = merged.map(Entry::Tree).into_iter().collect();
            entries.splice(pos - 1..pos + 1, parts);
        }
    } else {
        match pos.checked_sub(1).map(|i| entries[i].clone()) {
            Some(Entry::Tree(sub)) => match delete(store, sub, layer - 1, key, height)? {
                Some(new) => entries[pos - 1] = Entry::Tree(new),
                None => {
                    entries.remove(pos - 1);
                }
            },
            _ => return Err(MstError::KeyMissing(key.to_string())),
        }
    }
    write_nonempty(store, &entries)
}

/// Split a node at layer `layer` into the keys below `key` and the keys above it. Both
/// halves stay at `layer`; empty halves are `None`. `key` must not be in the node.
fn split(
    store: &mut dyn BlockStore,
    node: Option<Cid>,
    layer: u8,
    key: &str,
) -> Result<(Option<Cid>, Option<Cid>), MstError> {
    let Some(cid) = node else {
        return Ok((None, None));
    };
    let mut left = read_node(store, &cid, Some(layer))?;
    let pos = leaf_pos(&left, key);
    let mut right = left.split_off(pos);
    if let Some(Entry::Tree(sub)) = left.last().cloned() {
        left.pop();
        let (l, r) = split(store, Some(sub), layer - 1, key)?;
        left.extend(l.map(Entry::Tree));
        if let Some(r) = r {
            right.insert(0, Entry::Tree(r));
        }
    }
    Ok((
        write_nonempty(store, &left)?,
        write_nonempty(store, &right)?,
    ))
}

/// Join two adjacent nodes at `layer`, every key of `a` below every key of `b`.
fn merge(
    store: &mut dyn BlockStore,
    a: Option<Cid>,
    b: Option<Cid>,
    layer: u8,
) -> Result<Option<Cid>, MstError> {
    let (a, b) = match (a, b) {
        (None, other) | (other, None) => return Ok(other),
        (Some(a), Some(b)) => (a, b),
    };
    let mut left = read_node(store, &a, Some(layer))?;
    let mut right = read_node(store, &b, Some(layer))?;
    if let (Some(Entry::Tree(x)), Some(Entry::Tree(y))) = (left.last(), right.first()) {
        let joined = merge(store, Some(*x), Some(*y), layer - 1)?;
        left.pop();
        right.remove(0);
        left.extend(joined.map(Entry::Tree));
    }
    left.extend(right);
    write_nonempty(store, &left)
}

/// Wrap a node at layer `from` in pointer-only nodes until it sits at layer `to`.
fn lift(
    store: &mut dyn BlockStore,
    node: Option<Cid>,
    from: u8,
    to: u8,
) -> Result<Option<Cid>, MstError> {
    let Some(mut cid) = node else {
        return Ok(None);
    };
    for _ in from..to {
        cid = write_node(store, &[Entry::Tree(cid)])?;
    }
    Ok(Some(cid))
}

fn walk(
    store: &dyn BlockStore,
    cid: &Cid,
    layer: u8,
    out: &mut Vec<(String, Cid)>,
) -> Result<(), MstError> {
    for e in read_node(store, cid, Some(layer))? {
        match e {
            Entry::Leaf(k, v) => out.push((k, v)),
            Entry::Tree(sub) => walk(store, &sub, layer - 1, out)?,
        }
    }
    Ok(())
}

/// The highest layer a node can sit at: a key's height counts leading zero 2-bit chunks
/// of a 256-bit SHA-256 hash, so it is at most 128.
const MAX_LAYER: u32 = 128;

/// The layer of a root node: the height of its keys, or one above its only child.
///
/// Iterative and bounded, because the tree may come from an untrusted CAR: a chain of
/// pointer-only nodes deeper than [`MAX_LAYER`] is rejected after reading at most
/// `MAX_LAYER + 1` nodes. Every other walk steps down one layer per node and
/// `read_node` refuses a subtree at layer 0, so this bound bounds them all.
fn root_layer(store: &dyn BlockStore, root: &Cid) -> Result<u8, MstError> {
    let mut cid = *root;
    let mut pointers: u32 = 0;
    loop {
        let entries = read_node(store, &cid, None)?;
        let leaf = entries.iter().find_map(|e| match e {
            Entry::Leaf(k, _) => Some(k),
            Entry::Tree(_) => None,
        });
        // Without keys, a node holds at most its left pointer.
        let pointer = match entries.first() {
            Some(Entry::Tree(child)) => Some(child),
            _ => None,
        };
        let base = match (leaf, pointer) {
            (Some(k), _) => u32::from(key_height(k)),
            (None, None) if pointers == 0 => 0,
            (None, None) => {
                return Err(MstError::InvalidNode(format!(
                    "{cid}: an empty node below the root"
                )))
            }
            (None, Some(child)) => {
                pointers += 1;
                if pointers > MAX_LAYER {
                    return Err(MstError::InvalidNode(format!(
                        "{root}: pointer chain deeper than {MAX_LAYER}"
                    )));
                }
                cid = *child;
                continue;
            }
        };
        let layer = base + pointers;
        if layer > MAX_LAYER {
            return Err(MstError::InvalidNode(format!(
                "{root}: layer {layer} above {MAX_LAYER}"
            )));
        }
        return Ok(layer as u8);
    }
}

fn read_node(store: &dyn BlockStore, cid: &Cid, layer: Option<u8>) -> Result<Entries, MstError> {
    let bytes = store.get(cid)?.ok_or(MstError::MissingBlock(*cid))?;
    let data: NodeData = from_dag_cbor(&bytes)?;
    let invalid = |why: &str| MstError::InvalidNode(format!("{cid}: {why}"));
    if layer == Some(0) && (data.l.is_some() || data.e.iter().any(|e| e.t.is_some())) {
        return Err(invalid("subtree below layer 0"));
    }
    let mut entries: Entries = data.l.map(Entry::Tree).into_iter().collect();
    let mut prev: Vec<u8> = Vec::new();
    let mut first = true;
    for e in data.e {
        if e.p > prev.len() {
            return Err(invalid("prefix longer than the previous key"));
        }
        let mut key = prev[..e.p].to_vec();
        key.extend_from_slice(&e.k);
        if !first && key <= prev {
            return Err(invalid("keys out of order"));
        }
        let s = String::from_utf8(key.clone()).map_err(|_| invalid("key is not UTF-8"))?;
        if !is_valid_mst_key(&s) {
            return Err(invalid("invalid key"));
        }
        if let Some(l) = layer {
            if key_height(&s) != l {
                return Err(invalid("key at the wrong layer"));
            }
        }
        entries.push(Entry::Leaf(s, e.v));
        entries.extend(e.t.map(Entry::Tree));
        prev = key;
        first = false;
    }
    if layer.is_none() {
        let mut heights = entries.iter().filter_map(|e| match e {
            Entry::Leaf(k, _) => Some(key_height(k)),
            Entry::Tree(_) => None,
        });
        if let Some(h) = heights.next() {
            if heights.any(|x| x != h) {
                return Err(invalid("keys at mixed layers"));
            }
        }
    }
    Ok(entries)
}

fn write_node(store: &mut dyn BlockStore, entries: &[Entry]) -> Result<Cid, MstError> {
    let mut data = NodeData {
        l: None,
        e: Vec::new(),
    };
    let mut prev: &str = "";
    for e in entries {
        match e {
            Entry::Tree(cid) => match data.e.last_mut() {
                Some(last) => last.t = Some(*cid),
                None => data.l = Some(*cid),
            },
            Entry::Leaf(k, v) => {
                let p = common_prefix_len(prev, k);
                data.e.push(EntryData {
                    p,
                    k: k.as_bytes()[p..].to_vec(),
                    v: *v,
                    t: None,
                });
                prev = k;
            }
        }
    }
    Ok(store.put(to_dag_cbor(&data)?)?)
}

fn write_nonempty(store: &mut dyn BlockStore, entries: &[Entry]) -> Result<Option<Cid>, MstError> {
    if entries.is_empty() {
        Ok(None)
    } else {
        write_node(store, entries).map(Some)
    }
}
