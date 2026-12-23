//! Desktop-facing API. Private keys and ratchets stay in Rust.
use crate::{
    CipherConfig, CryptoError, RatchetHeader, RatchetState,
    chunker::{ChunkDecryptor, ChunkEncryptor, FileHeader},
    x3dh::{
        self, IdentityKeyPair, InitialHeader, OneTimePreKey, PreKeyBundle, PublicIdentity,
        SignedPreKey,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub header: RatchetHeader,
    pub ciphertext: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invitation {
    pub config: CipherConfig,
    pub initial: InitialHeader,
    pub first: Message,
}

/// In-memory device keys. Each issued bundle is intended for one chat.
#[cfg_attr(feature = "local-state", derive(Serialize, Deserialize))]
pub struct Device {
    identity: IdentityKeyPair,
    signed: SignedPreKey,
    pending: HashMap<u32, OneTimePreKey>,
    next: u32,
}
impl Device {
    pub fn generate() -> Result<Self, CryptoError> {
        let identity = IdentityKeyPair::generate()?;
        let signed = identity.signed_prekey(1)?;
        Ok(Self {
            identity,
            signed,
            pending: HashMap::new(),
            next: 1,
        })
    }
    pub fn public(&self) -> Result<PublicIdentity, CryptoError> {
        self.identity.public()
    }
    pub fn issue_bundle(&mut self) -> Result<PreKeyBundle, CryptoError> {
        let opk = OneTimePreKey::generate(self.next)?;
        let bundle = x3dh::publish_bundle(&self.identity, &self.signed, Some(&opk))?;
        self.next = self.next.checked_add(1).ok_or(CryptoError::InvalidInput)?;
        self.pending.insert(opk.id(), opk);
        Ok(bundle)
    }
    pub fn revoke_bundle(&mut self, id: u32) {
        self.pending.remove(&id);
    }
    /// trusted_peer must come from an independently verified contact.
    pub fn start(
        &self,
        id: &[u8],
        config: CipherConfig,
        peer: &PublicIdentity,
        bundle: &PreKeyBundle,
        first: &[u8],
    ) -> Result<(Chat, Invitation), CryptoError> {
        if id.is_empty() || bundle.one_time_prekey.is_none() {
            return Err(CryptoError::InvalidInput);
        }
        let result = x3dh::initiate(&self.identity, bundle, peer)?;
        let state = RatchetState::init_alice(result.shared_secret, &bundle.signed_prekey, config)?;
        let mut chat = Chat::new(id, state);
        let first = chat.encrypt(first)?;
        Ok((
            chat,
            Invitation {
                config,
                initial: result.header,
                first,
            },
        ))
    }
    /// Reject changes to the agreed suite and consume the OPK only on success.
    pub fn accept(
        &mut self,
        id: &[u8],
        config: CipherConfig,
        peer: &PublicIdentity,
        invitation: &Invitation,
    ) -> Result<(Chat, Vec<u8>), CryptoError> {
        if id.is_empty() || invitation.config != config {
            return Err(CryptoError::InvalidInput);
        }
        let header = &invitation.initial;
        let key_id = header
            .one_time_prekey_id
            .ok_or(CryptoError::InvalidMessage)?;
        let opk = self
            .pending
            .get(&key_id)
            .ok_or(CryptoError::InvalidMessage)?;
        let root = x3dh::respond(&self.identity, &self.signed, Some(opk), header, peer)?;
        let mut chat = Chat::new(id, RatchetState::init_bob(root, &self.signed, config));
        let pt = chat.decrypt(&invitation.first)?;
        self.pending.remove(&key_id);
        Ok((chat, pt))
    }
}
#[cfg_attr(feature = "local-state", derive(Serialize, Deserialize))]
pub struct Chat {
    state: RatchetState,
    context: Vec<u8>,
}
impl Chat {
    fn new(id: &[u8], state: RatchetState) -> Self {
        Self {
            state,
            context: [b"SECMES/v1/chat".as_slice(), id].concat(),
        }
    }
    pub fn config(&self) -> CipherConfig {
        self.state.config()
    }
    pub fn encrypt(&mut self, data: &[u8]) -> Result<Message, CryptoError> {
        let (header, ciphertext) = self.state.encrypt(data, &self.context)?;
        Ok(Message { header, ciphertext })
    }
    pub fn decrypt(&mut self, message: &Message) -> Result<Vec<u8>, CryptoError> {
        self.state
            .decrypt(&message.header, &message.ciphertext, &self.context)
    }
    pub fn send_file(&mut self, length: u64) -> Result<(ChunkEncryptor, FileHeader), CryptoError> {
        ChunkEncryptor::new(&mut self.state, length, &self.context)
    }
    pub fn receive_file(&mut self, header: &FileHeader) -> Result<ChunkDecryptor, CryptoError> {
        ChunkDecryptor::new(&mut self.state, header, &self.context)
    }
}
