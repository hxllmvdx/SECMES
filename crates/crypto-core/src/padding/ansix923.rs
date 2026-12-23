use super::{Padding, PaddingKind};
use crate::errors::CryptoError;

pub struct AnsiX923Padding;

impl Padding for AnsiX923Padding {
    fn kind(&self) -> PaddingKind {
        PaddingKind::AnsiX923
    }
    fn apply(&self, block: &mut [u8], data_len: usize) -> Result<(), CryptoError> {
        let suffix = super::tail(block, data_len)?;
        suffix.fill(0);
        suffix[suffix.len() - 1] = suffix.len() as u8;
        Ok(())
    }
    fn valid(&self, suffix: &[u8]) -> bool {
        suffix
            .split_last()
            .is_some_and(|(&n, body)| n as usize == suffix.len() && body.iter().all(|&b| b == 0))
    }
}
