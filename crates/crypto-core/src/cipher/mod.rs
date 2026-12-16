use crate::errors::CryptoError;

pub mod rc6;
pub mod serpent;

pub const BLOCK_SIZE: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum CipherKind {
    Rc6 = 1,
    Serpent = 2,
}

pub type Block = [u8; BLOCK_SIZE];

pub trait BlockCipher: Send + Sync {
    fn encrypt_block(&self, block: &mut Block);
    fn decrypt_block(&self, block: &mut Block);
}

pub fn create_cipher(kind: CipherKind, key: &[u8]) -> Result<Box<dyn BlockCipher>, CryptoError> {
    match kind {
        CipherKind::Rc6 => Ok(Box::new(rc6::RC6::new(key)?)),
        CipherKind::Serpent => Ok(Box::new(serpent::Serpent::new(key)?)),
    }
}
