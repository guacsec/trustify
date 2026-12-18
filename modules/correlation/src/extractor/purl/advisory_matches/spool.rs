use crate::error::Error;
use serde::{Serialize, de::DeserializeOwned};
use std::{fs::File, io::Write, marker::PhantomData};
use uuid::Uuid;

const RECORD_BYTES: usize = 32;

#[derive(Clone, Copy)]
struct Record {
    key: Uuid,
    offset: u64,
    length: u64,
}

/// A transaction's repeatable input, transferred from PostgreSQL once and retained on disk.
/// The index is cached up to a fixed size. Larger inputs use binary search on the disk index.
pub(super) struct Spool<T> {
    index: File,
    data: File,
    index_cache: Option<Vec<Record>>,
    index_limit: usize,
    count: usize,
    offset: u64,
    buffer: Vec<u8>,
    value: PhantomData<T>,
}

impl<T: Serialize + DeserializeOwned> Spool<T> {
    pub(super) fn new(index_bytes: usize) -> Result<Self, Error> {
        Ok(Self {
            index: tempfile::tempfile()?,
            data: tempfile::tempfile()?,
            index_cache: Some(Vec::new()),
            index_limit: index_bytes / size_of::<Record>(),
            count: 0,
            offset: 0,
            buffer: Vec::new(),
            value: PhantomData,
        })
    }

    /// Appends input in key order. All appends finish before the first lookup.
    pub(super) fn append(&mut self, key: Uuid, value: &T) -> Result<(), Error> {
        self.buffer.clear();
        serde_json::to_writer(&mut self.buffer, value).map_err(Error::MatchedValue)?;
        let length = self.buffer.len() as u64;
        self.data.write_all(&self.buffer)?;
        let record = Record {
            key,
            offset: self.offset,
            length,
        };
        let mut bytes = [0; RECORD_BYTES];
        bytes[..16].copy_from_slice(key.as_bytes());
        bytes[16..24].copy_from_slice(&self.offset.to_le_bytes());
        bytes[24..].copy_from_slice(&length.to_le_bytes());
        self.index.write_all(&bytes)?;
        if let Some(mut cache) = self.index_cache.take()
            && cache.len() < self.index_limit
        {
            let target = cache
                .capacity()
                .saturating_mul(2)
                .max(64)
                .min(self.index_limit);
            if cache.len() < cache.capacity()
                || cache.try_reserve_exact(target - cache.len()).is_ok()
            {
                cache.push(record);
                self.index_cache = Some(cache);
            }
        }
        self.offset += length;
        self.count += 1;
        Ok(())
    }

    fn record(&mut self, index: usize) -> Result<Record, Error> {
        if let Some(cache) = &self.index_cache {
            return Ok(cache[index]);
        }
        let mut bytes = [0; RECORD_BYTES];
        read_at(&mut self.index, &mut bytes, (index * RECORD_BYTES) as u64)?;
        let mut key = [0; 16];
        let mut offset = [0; 8];
        let mut length = [0; 8];
        key.copy_from_slice(&bytes[..16]);
        offset.copy_from_slice(&bytes[16..24]);
        length.copy_from_slice(&bytes[24..]);
        Ok(Record {
            key: Uuid::from_bytes(key),
            offset: u64::from_le_bytes(offset),
            length: u64::from_le_bytes(length),
        })
    }

    pub(super) fn read(&mut self, key: Uuid) -> Result<Vec<T>, Error> {
        let mut start = 0;
        let mut end = self.count;
        while start < end {
            let middle = start + (end - start) / 2;
            if self.record(middle)?.key < key {
                start = middle + 1;
            } else {
                end = middle;
            }
        }
        let mut matches = Vec::new();
        for index in start..self.count {
            let record = self.record(index)?;
            if record.key != key {
                break;
            }
            self.buffer.resize(record.length as usize, 0);
            read_at(&mut self.data, &mut self.buffer, record.offset)?;
            matches.push(serde_json::from_slice(&self.buffer).map_err(Error::MatchedValue)?);
        }
        Ok(matches)
    }
}

#[cfg(unix)]
fn read_at(file: &mut File, bytes: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(bytes, offset)
}

#[cfg(not(unix))]
fn read_at(file: &mut File, bytes: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_index_matches_cached_index() -> Result<(), Error> {
        let mut spool = Spool::new(1024)?;
        for (key, value) in [(1, "first"), (1, "second"), (3, "third")] {
            spool.append(Uuid::from_u128(key), &value.to_string())?;
        }
        for use_cache in [true, false] {
            if !use_cache {
                spool.index_cache = None;
            }
            assert_eq!(spool.read(Uuid::from_u128(1))?, ["first", "second"]);
            assert!(spool.read(Uuid::from_u128(2))?.is_empty());
            assert_eq!(spool.read(Uuid::from_u128(3))?, ["third"]);
            assert!(spool.read(Uuid::from_u128(4))?.is_empty());
        }
        Ok(())
    }
}
