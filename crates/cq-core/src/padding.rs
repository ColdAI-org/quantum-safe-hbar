//! Size-bucket padding (ISO/IEC 7816-4 style: `data || 0x80 || 0x00*`).
//!
//! Buckets double from 256 bytes up to 64 KiB, then grow in 64 KiB steps, so a
//! ciphertext reveals only a coarse size class.

use crate::CoreError;

const MIN_BUCKET: usize = 256;
const STEP_AFTER: usize = 64 * 1024;

/// The padded size for `len` bytes of content (including the 0x80 marker).
pub fn bucket(len: usize) -> usize {
    let need = len + 1;
    if need <= STEP_AFTER {
        let mut b = MIN_BUCKET;
        while b < need {
            b *= 2;
        }
        b
    } else {
        need.div_ceil(STEP_AFTER) * STEP_AFTER
    }
}

pub fn pad(data: &[u8]) -> Vec<u8> {
    let size = bucket(data.len());
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(data);
    out.push(0x80);
    out.resize(size, 0);
    out
}

pub fn unpad(padded: &[u8]) -> Result<&[u8], CoreError> {
    let pos = padded.iter().rposition(|&b| b != 0).ok_or(CoreError::Encoding("padding"))?;
    if padded[pos] != 0x80 {
        return Err(CoreError::Encoding("padding marker"));
    }
    Ok(&padded[..pos])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_and_round_trip() {
        assert_eq!(bucket(0), 256);
        assert_eq!(bucket(255), 256);
        assert_eq!(bucket(256), 512);
        assert_eq!(bucket(5000), 8192);
        assert_eq!(bucket(70_000), 128 * 1024);
        for n in [0usize, 1, 255, 256, 1000, 65_535, 65_536, 200_000] {
            let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let p = pad(&data);
            assert_eq!(p.len(), bucket(n));
            assert_eq!(unpad(&p).unwrap(), &data[..]);
        }
        assert!(unpad(&[0u8; 16]).is_err());
    }
}
