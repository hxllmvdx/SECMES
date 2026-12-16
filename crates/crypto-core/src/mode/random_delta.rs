use super::*;
// IV = initial counter (BE64) || nonzero step (BE64), arithmetic modulo 2^128.
pub(super) fn from_iv(iv: Block) -> Result<ctr::Counter, CryptoError> {
    let value = u128::from_be_bytes(iv);
    let delta = value & u64::MAX as u128;
    if delta == 0 {
        return Err(CryptoError::InvalidInput);
    }
    Ok(ctr::Counter::new(value >> 64, delta))
}
