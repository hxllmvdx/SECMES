use crate::errors::CryptoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum PaddingKind {
    Zeros = 1,
    Pkcs7 = 2,
    AnsiX923 = 3,
    Iso10126 = 4,
}

pub trait Padding: Send + Sync {
    fn kind(&self) -> PaddingKind;

    /// Aligned messages always receive one full block.
    fn pad_len(&self, data_len: usize) -> usize {
        crate::BLOCK_SIZE - data_len % crate::BLOCK_SIZE
    }

    fn apply(&self, block: &mut [u8], data_len: usize) -> Result<(), CryptoError>;

    /// Validate against the authenticated length, including for Zeros.
    fn unpad<'a>(&self, block: &'a [u8], data_len: usize) -> Result<&'a [u8], CryptoError> {
        if data_len >= block.len() || block.len() > 255 || !self.valid(&block[data_len..]) {
            return Err(CryptoError::InvalidPadding);
        }
        Ok(&block[..data_len])
    }
    fn valid(&self, suffix: &[u8]) -> bool;
}

fn tail(block: &mut [u8], data_len: usize) -> Result<&mut [u8], CryptoError> {
    if data_len >= block.len() || block.len() > 255 {
        return Err(CryptoError::InvalidInput);
    }
    Ok(&mut block[data_len..])
}

pub fn create_padding(kind: PaddingKind) -> Box<dyn Padding> {
    match kind {
        PaddingKind::Zeros => Box::new(zeros::ZerosPadding),
        PaddingKind::Pkcs7 => Box::new(pkcs7::Pkcs7Padding),
        PaddingKind::AnsiX923 => Box::new(ansix923::AnsiX923Padding),
        PaddingKind::Iso10126 => Box::new(iso10126::Iso10126Padding),
    }
}

pub mod ansix923;
pub mod iso10126;
pub mod pkcs7;
pub mod zeros;
