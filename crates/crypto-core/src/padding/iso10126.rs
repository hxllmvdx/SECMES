use super::{Padding, PaddingKind};
use crate::errors::CryptoError;

pub struct Iso10126Padding;

impl Padding for Iso10126Padding {
    fn kind(&self) -> PaddingKind {
        PaddingKind::Iso10126
    }
    fn apply(&self, block: &mut [u8], data_len: usize) -> Result<(), CryptoError> {
        let suffix = super::tail(block, data_len)?;
        let last = suffix.len() - 1;
        getrandom::fill(&mut suffix[..last]).map_err(|_| CryptoError::Random)?;
        suffix[last] = suffix.len() as u8;
        Ok(())
    }
    fn valid(&self, suffix: &[u8]) -> bool {
        suffix.last().is_some_and(|&n| n as usize == suffix.len())
    }
}
