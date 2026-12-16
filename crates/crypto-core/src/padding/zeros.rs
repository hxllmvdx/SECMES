use super::{Padding, PaddingKind};
use crate::errors::CryptoError;

pub struct ZerosPadding;

impl Padding for ZerosPadding {
    fn kind(&self) -> PaddingKind {
        PaddingKind::Zeros
    }
    fn apply(&self, block: &mut [u8], data_len: usize) -> Result<(), CryptoError> {
        let suffix = super::tail(block, data_len)?;
        suffix.fill(0);
        Ok(())
    }
    fn valid(&self, suffix: &[u8]) -> bool {
        !suffix.is_empty() && suffix.iter().all(|&b| b == 0)
    }
}
