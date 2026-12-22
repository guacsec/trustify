//! Published verdicts are immutable. Never consult current evidence to decode an old page.
use crate::{error::Error, model::VerdictSummary};
use anyhow::{Context, ensure};
use sha2::{Digest, Sha256};
use zstd::{
    bulk::{Compressor, Decompressor},
    zstd_safe::{CParameter, DParameter, find_frame_compressed_size},
};

// Magic, format version and dictionary version. Never replace a released dictionary.
const PREFIX: &[u8; 4] = b"TV\x01\x01";
const DICTIONARY: &[u8] = include_bytes!("snapshot/v1.zdict");
const HEADER: usize = PREFIX.len() + 4;
const MAX_SIZE: usize = 64 * 1024 * 1024;

pub(crate) struct VerdictSnapshotCodec<T>(T);
pub(crate) type Encoder = VerdictSnapshotCodec<Compressor<'static>>;
pub(crate) type Decoder = VerdictSnapshotCodec<Decompressor<'static>>;

impl Encoder {
    pub(crate) fn encoder() -> Result<Self, Error> {
        let mut compressor = Compressor::with_dictionary(3, DICTIONARY)
            .context("loading verdict dictionary")
            .map_err(Error::Snapshot)?;
        compressor
            .set_parameter(CParameter::ChecksumFlag(true))
            .context("enabling verdict checksum")
            .map_err(Error::Snapshot)?;
        Ok(Self(compressor))
    }

    pub(crate) fn encode(&mut self, verdict: &VerdictSummary) -> Result<(Vec<u8>, Vec<u8>), Error> {
        // VerdictSummary contains ordered fields and sequences. Hash the typed JSON,
        // independently of dictionary, compression level and frame version.
        let json = serde_json::to_vec(verdict).map_err(Error::MatchedValue)?;
        self.compress(&json).map_err(Error::Snapshot)
    }

    fn compress(&mut self, json: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        ensure!(json.len() <= MAX_SIZE, "verdict snapshot exceeds 64 MiB");
        let compressed = self.0.compress(json)?;
        let mut frame = Vec::with_capacity(HEADER + compressed.len());
        frame.extend_from_slice(PREFIX);
        frame.extend_from_slice(&(json.len() as u32).to_be_bytes());
        frame.extend_from_slice(&compressed);
        Ok((frame, Sha256::digest(json).to_vec()))
    }
}

impl Decoder {
    pub(crate) fn decoder() -> Result<Self, Error> {
        let mut decoder = Decompressor::with_dictionary(DICTIONARY)
            .context("loading verdict dictionary")
            .map_err(Error::Snapshot)?;
        decoder
            .set_parameter(DParameter::WindowLogMax(26))
            .context("limiting verdict window")
            .map_err(Error::Snapshot)?;
        Ok(Self(decoder))
    }

    fn decompress(&mut self, bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        ensure!(
            bytes.len() > HEADER && bytes.starts_with(PREFIX),
            "invalid verdict format or dictionary"
        );
        let size = u32::from_be_bytes(bytes[4..HEADER].try_into()?) as usize;
        ensure!((1..=MAX_SIZE).contains(&size), "invalid verdict length");
        let frame = &bytes[HEADER..];
        ensure!(
            find_frame_compressed_size(frame) == Ok(frame.len()),
            "invalid verdict frame"
        );
        let json = self.0.decompress(frame, size)?;
        ensure!(json.len() == size, "verdict length mismatch");
        Ok(json)
    }

    pub(crate) fn decode(&mut self, bytes: &[u8]) -> Result<VerdictSummary, Error> {
        let json = self.decompress(bytes).map_err(Error::Snapshot)?;
        serde_json::from_slice(&json).map_err(Error::MatchedValue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_envelope_and_checksum() -> anyhow::Result<()> {
        let mut encoder = Encoder::encoder()?;
        let mut decoder = Decoder::decoder()?;
        let original = br#"{"status":"affected"}"#;
        let (bytes, hash) = encoder.compress(original)?;
        assert_eq!(decoder.decompress(&bytes)?, original);
        assert_eq!(hash, Sha256::digest(original).to_vec());
        for pos in [0, 2, 3, 4, 7, bytes.len() - 1] {
            let mut corrupted = bytes.clone();
            corrupted[pos] ^= 0xff;
            assert!(decoder.decompress(&corrupted).is_err());
        }
        for len in 0..bytes.len() {
            assert!(decoder.decompress(&bytes[..len]).is_err());
        }
        assert!(
            decoder
                .decompress(&[bytes.clone(), bytes].concat())
                .is_err()
        );
        assert_eq!(
            decoder.decompress(&encoder.compress(original)?.0)?,
            original
        );
        Ok(())
    }
}
