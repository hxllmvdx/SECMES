//! SECMES. For authenticated messages use RatchetState or aead, for files use chunker.
//! Encryptor and Decryptor are unauthenticated low-level primitives.
#![forbid(unsafe_code)]
pub mod aead;
pub mod chat;
pub mod chunker;
pub mod cipher;
pub mod ecdh;
pub mod errors;
pub mod mode;
pub mod padding;
pub mod ratchet;
mod session;
pub mod x3dh;

pub use chat::{Chat, Device, Invitation, Message};
pub use chunker::{CancellationToken, NeverCancels, ProgressSink};
pub use cipher::{BLOCK_SIZE, Block, BlockCipher, CipherKind, create_cipher};
pub use ecdh::{EcPoint, Ecdh, EcdhPrivateKey, EcdhPublicKey};
pub use errors::CryptoError;
pub use mode::ModeKind;
pub use padding::{Padding, PaddingKind, create_padding};
pub use ratchet::{RatchetHeader, RatchetState};
pub use session::{Decryptor, Encryptor};
pub use x3dh::{PreKeyBundle, X3dhResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CipherConfig {
    pub cipher: CipherKind,
    pub mode: ModeKind,
    pub padding: PaddingKind,
}
impl CipherConfig {
    pub(crate) fn ids(self) -> [u8; 3] {
        [self.cipher as u8, self.mode as u8, self.padding as u8]
    }
    pub fn generate_iv(self) -> Result<Vec<u8>, CryptoError> {
        if self.mode == ModeKind::Ecb {
            return Ok(Vec::new());
        }
        let mut iv: Block = random()?;
        if self.mode == ModeKind::RandomDelta {
            iv[15] |= 1;
        }
        Ok(iv.to_vec())
    }
}
fn random<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;
    Ok(bytes)
}
