//! Double Ratchet. Receive-side changes are staged until the tag verifies.
use crate::{
    CipherConfig, CryptoError, Ecdh, EcdhPrivateKey,
    aead::{self, Mac256},
    x3dh::SignedPreKey,
};
use hmac::Mac;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const MAX_SKIP: u32 = 1000;
pub const MAX_SKIPPED_KEYS: usize = 2000;
type Key = Zeroizing<[u8; 32]>;
type Skipped = HashMap<(Vec<u8>, u32), Key>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RatchetHeader {
    pub ratchet_public: Vec<u8>,
    pub previous_chain_len: u32,
    pub message_number: u32,
}
impl RatchetHeader {
    fn ad(&self, context: &[u8]) -> Vec<u8> {
        [
            b"SECMES/v1/ratchet".as_slice(),
            &self.ratchet_public,
            &self.previous_chain_len.to_be_bytes(),
            &self.message_number.to_be_bytes(),
            context,
        ]
        .concat()
    }
}
#[derive(Clone)]
#[cfg_attr(feature = "local-state", derive(Serialize, Deserialize))]
struct Chain {
    key: Key,
    next: u32,
}
impl Chain {
    fn take(&mut self) -> Result<Key, CryptoError> {
        self.next = self
            .next
            .checked_add(1)
            .ok_or(CryptoError::InvalidMessage)?;
        let derive = |label| {
            let mut mac = Mac256::new_from_slice(&*self.key).expect("fixed HMAC key");
            mac.update(&[label]);
            Zeroizing::new(mac.finalize().into_bytes().into())
        };
        let message = derive(1);
        self.key = derive(2);
        Ok(message)
    }
}
#[derive(Clone)]
#[cfg_attr(feature = "local-state", derive(Serialize, Deserialize))]
struct Chains {
    local: EcdhPrivateKey,
    peer: Vec<u8>,
    root: Key,
    send: Option<Chain>,
    recv: Option<Chain>,
    previous: u32,
}
impl Chains {
    fn advance(&mut self) -> Result<Chain, CryptoError> {
        let curve = Ecdh::p256();
        let peer = curve.deserialize_public(&self.peer)?;
        let secret = Zeroizing::new(curve.shared_secret(&self.local, &peer)?);
        let keys = aead::derive::<64>(&*self.root, &*secret, b"SECMES/v1/root");
        self.root.copy_from_slice(&keys[..32]);
        Ok(Chain {
            key: Zeroizing::new(keys[32..].try_into().unwrap()),
            next: 0,
        })
    }
    fn skip(&mut self, until: u32, pending: &mut Skipped) -> Result<(), CryptoError> {
        let next = self.recv.as_ref().map_or(0, |c| c.next);
        let gap = until.checked_sub(next).ok_or(CryptoError::InvalidMessage)?;
        if gap > MAX_SKIP {
            return Err(CryptoError::SkipLimit);
        }
        if gap != 0 {
            let chain = self.recv.as_mut().ok_or(CryptoError::InvalidMessage)?;
            for i in next..until {
                pending.insert((self.peer.clone(), i), chain.take()?);
            }
        }
        Ok(())
    }
}
#[cfg_attr(feature = "local-state", derive(Serialize, Deserialize))]
pub struct RatchetState {
    config: CipherConfig,
    chains: Chains,
    skipped: Skipped,
}
impl RatchetState {
    pub fn init_alice(
        root: Key,
        bob_signed_prekey: &[u8],
        config: CipherConfig,
    ) -> Result<Self, CryptoError> {
        let mut chains = Chains {
            local: Ecdh::p256().generate_keypair()?,
            peer: bob_signed_prekey.to_vec(),
            root,
            send: None,
            recv: None,
            previous: 0,
        };
        chains.send = Some(chains.advance()?);
        Ok(Self {
            config,
            chains,
            skipped: Skipped::new(),
        })
    }
    pub fn init_bob(root: Key, spk: &SignedPreKey, config: CipherConfig) -> Self {
        Self {
            config,
            chains: Chains {
                local: spk.key.clone(),
                peer: Vec::new(),
                root,
                send: None,
                recv: None,
                previous: 0,
            },
            skipped: Skipped::new(),
        }
    }
    pub fn config(&self) -> CipherConfig {
        self.config
    }
    /// Bind the record type and chat identifier through context.
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        context: &[u8],
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        let s = &mut self.chains;
        let mut send = s.send.clone().ok_or(CryptoError::InvalidMessage)?;
        let header = RatchetHeader {
            ratchet_public: Ecdh::p256().serialize_public(s.local.public())?,
            previous_chain_len: s.previous,
            message_number: send.next,
        };
        let data = aead::seal(self.config, &*send.take()?, &header.ad(context), plaintext)?;
        s.send = Some(send);
        Ok((header, data))
    }
    pub fn decrypt(
        &mut self,
        h: &RatchetHeader,
        data: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if h.ratchet_public.len() != 65 {
            return Err(CryptoError::InvalidPublicKey);
        }
        let ad = h.ad(context);
        let id = (h.ratchet_public.clone(), h.message_number);
        if let Some(key) = self.skipped.get(&id) {
            let pt = aead::open(self.config, key, &ad, data)?;
            self.skipped.remove(&id);
            return Ok(pt);
        }
        let mut s = self.chains.clone();
        let mut pending = Skipped::new();
        let changed = s.peer != h.ratchet_public;
        if changed {
            if h.message_number > MAX_SKIP {
                return Err(CryptoError::SkipLimit);
            }
            s.skip(h.previous_chain_len, &mut pending)?;
            s.peer = h.ratchet_public.clone();
            s.recv = Some(s.advance()?);
        }
        s.skip(h.message_number, &mut pending)?;
        let key = s.recv.as_mut().ok_or(CryptoError::InvalidMessage)?.take()?;
        let pt = aead::open(self.config, &key, &ad, data)?;
        if changed {
            s.previous = s.send.as_ref().map_or(0, |c| c.next);
            s.local = Ecdh::p256().generate_keypair()?;
            s.send = Some(s.advance()?);
        }
        if self.skipped.len() + pending.len() > MAX_SKIPPED_KEYS {
            return Err(CryptoError::SkipLimit);
        }
        self.chains = s;
        self.skipped.extend(pending);
        Ok(pt)
    }
}
