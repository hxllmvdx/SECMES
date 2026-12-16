use super::{Padding, PaddingKind};
use crate::errors::CryptoError;

pub struct Pkcs7Padding;

impl Padding for Pkcs7Padding {
    fn kind(&self) -> PaddingKind {
        PaddingKind::Pkcs7
    }
    fn apply(&self, block: &mut [u8], data_len: usize) -> Result<(), CryptoError> {
        let suffix = super::tail(block, data_len)?;
        suffix.fill(suffix.len() as u8);
        Ok(())
    }
    fn valid(&self, suffix: &[u8]) -> bool {
        !suffix.is_empty() && suffix.iter().all(|&b| b as usize == suffix.len())
    }
}
