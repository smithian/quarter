//! Content-addressed block storage, behind a trait.

use std::collections::BTreeMap;

use ipld_core::cid::Cid;

use crate::dagcbor::{cid_for_cbor, cid_matches};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("block bytes do not hash to {0}")]
    HashMismatch(Cid),
    #[error("storage backend: {0}")]
    Backend(String),
}

pub trait BlockStore {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StoreError>;

    /// Store a DAG-CBOR block under its computed CID.
    fn put(&mut self, bytes: Vec<u8>) -> Result<Cid, StoreError> {
        let cid = cid_for_cbor(&bytes);
        self.put_raw(cid, bytes)?;
        Ok(cid)
    }

    /// Store a block under a given CID, after checking the hash.
    fn put_raw(&mut self, cid: Cid, bytes: Vec<u8>) -> Result<(), StoreError>;

    /// Store many blocks: every hash is checked first, then all are written, or none.
    fn put_many(&mut self, blocks: Vec<(Cid, Vec<u8>)>) -> Result<(), StoreError>;

    fn has(&self, cid: &Cid) -> Result<bool, StoreError> {
        Ok(self.get(cid)?.is_some())
    }

    fn delete(&mut self, cid: &Cid) -> Result<(), StoreError>;
}

/// An in-memory block store.
#[derive(Clone, Debug, Default)]
pub struct MemoryBlockStore {
    blocks: BTreeMap<Cid, Vec<u8>>,
}

impl MemoryBlockStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn into_blocks(self) -> Vec<(Cid, Vec<u8>)> {
        self.blocks.into_iter().collect()
    }
}

impl BlockStore for MemoryBlockStore {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.blocks.get(cid).cloned())
    }

    fn put_raw(&mut self, cid: Cid, bytes: Vec<u8>) -> Result<(), StoreError> {
        if !cid_matches(&cid, &bytes) {
            return Err(StoreError::HashMismatch(cid));
        }
        self.blocks.insert(cid, bytes);
        Ok(())
    }

    fn put_many(&mut self, blocks: Vec<(Cid, Vec<u8>)>) -> Result<(), StoreError> {
        if let Some((cid, _)) = blocks.iter().find(|(c, b)| !cid_matches(c, b)) {
            return Err(StoreError::HashMismatch(*cid));
        }
        self.blocks.extend(blocks);
        Ok(())
    }

    fn has(&self, cid: &Cid) -> Result<bool, StoreError> {
        Ok(self.blocks.contains_key(cid))
    }

    fn delete(&mut self, cid: &Cid) -> Result<(), StoreError> {
        self.blocks.remove(cid);
        Ok(())
    }
}
