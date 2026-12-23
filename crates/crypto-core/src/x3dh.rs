//! SECMES X3DH profile: P-256 SEC1, separate Ed25519 signing identity, HKDF-SHA256.
//! Pin both identity keys outside this exchange. Consume the selected OPK only
//! after authentication of the first ratchet message.
use crate::{CryptoError, Ecdh, EcdhPrivateKey, aead::derive};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[cfg_attr(feature = "local-state", derive(Serialize, Deserialize))]
pub struct IdentityKeyPair {
    dh: EcdhPrivateKey,
    signing: SigningKey,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicIdentity {
    pub dh: Vec<u8>,
    pub signing: [u8; 32],
}
impl IdentityKeyPair {
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self {
            dh: Ecdh::p256().generate_keypair()?,
            signing: SigningKey::from_bytes(&crate::random()?),
        })
    }
    pub fn public(&self) -> Result<PublicIdentity, CryptoError> {
        Ok(PublicIdentity {
            dh: encode(&self.dh)?,
            signing: self.signing.verifying_key().to_bytes(),
        })
    }
    pub fn signed_prekey(&self, id: u32) -> Result<SignedPreKey, CryptoError> {
        let key = Ecdh::p256().generate_keypair()?;
        let signature = self
            .signing
            .sign(&signed_data(&self.public()?, id, &encode(&key)?));
        Ok(SignedPreKey { id, key, signature })
    }
}
#[cfg_attr(feature = "local-state", derive(Serialize, Deserialize))]
pub struct SignedPreKey {
    id: u32,
    pub(crate) key: EcdhPrivateKey,
    signature: Signature,
}
#[cfg_attr(feature = "local-state", derive(Serialize, Deserialize))]
pub struct OneTimePreKey {
    id: u32,
    key: EcdhPrivateKey,
}
impl OneTimePreKey {
    pub fn generate(id: u32) -> Result<Self, CryptoError> {
        Ok(Self {
            id,
            key: Ecdh::p256().generate_keypair()?,
        })
    }
    pub fn id(&self) -> u32 {
        self.id
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub identity: PublicIdentity,
    pub signed_prekey_id: u32,
    pub signed_prekey: Vec<u8>,
    pub signature: Vec<u8>,
    pub one_time_prekey: Option<(u32, Vec<u8>)>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InitialHeader {
    pub identity: PublicIdentity,
    pub ephemeral: Vec<u8>,
    pub signed_prekey_id: u32,
    pub one_time_prekey_id: Option<u32>,
}
pub struct X3dhResult {
    pub shared_secret: Zeroizing<[u8; 32]>,
    pub header: InitialHeader,
}
fn encode(key: &EcdhPrivateKey) -> Result<Vec<u8>, CryptoError> {
    Ecdh::p256().serialize_public(key.public())
}
fn signed_data(owner: &PublicIdentity, id: u32, spk: &[u8]) -> Vec<u8> {
    [
        b"SECMES/v1/spk".as_slice(),
        &owner.dh,
        &id.to_be_bytes(),
        spk,
    ]
    .concat()
}
pub fn publish_bundle(
    identity: &IdentityKeyPair,
    spk: &SignedPreKey,
    opk: Option<&OneTimePreKey>,
) -> Result<PreKeyBundle, CryptoError> {
    let bundle = PreKeyBundle {
        identity: identity.public()?,
        signed_prekey_id: spk.id,
        signed_prekey: encode(&spk.key)?,
        signature: spk.signature.to_bytes().to_vec(),
        one_time_prekey: match opk {
            Some(k) => Some((k.id, encode(&k.key)?)),
            None => None,
        },
    };
    bundle.verify()?;
    Ok(bundle)
}
impl PreKeyBundle {
    fn verify(&self) -> Result<(), CryptoError> {
        let err = |_| CryptoError::InvalidSignature;
        let key = VerifyingKey::from_bytes(&self.identity.signing).map_err(err)?;
        let signature = Signature::from_slice(&self.signature).map_err(err)?;
        key.verify_strict(
            &signed_data(&self.identity, self.signed_prekey_id, &self.signed_prekey),
            &signature,
        )
        .map_err(err)
    }
}
// Same order on both sides. Fixed-width public identities bind the signing keys too.
fn exchange(
    alice: &PublicIdentity,
    bob: &PublicIdentity,
    pairs: [(&EcdhPrivateKey, &[u8]); 3],
    extra: Option<(&EcdhPrivateKey, &[u8])>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let curve = Ecdh::p256();
    let mut input = Zeroizing::new(Vec::with_capacity(160));
    input.resize(32, 0xff);
    for (private, bytes) in pairs.into_iter().chain(extra) {
        let peer = curve.deserialize_public(bytes)?;
        input.extend_from_slice(&curve.shared_secret(private, &peer)?);
    }
    let info = [
        b"SECMES/v1/x3dh".as_slice(),
        &alice.dh,
        &alice.signing,
        &bob.dh,
        &bob.signing,
    ]
    .concat();
    Ok(derive(&[0; 32], &input, &info))
}
pub fn initiate(
    identity: &IdentityKeyPair,
    bundle: &PreKeyBundle,
    trusted_bob: &PublicIdentity,
) -> Result<X3dhResult, CryptoError> {
    if &bundle.identity != trusted_bob {
        return Err(CryptoError::InvalidPublicKey);
    }
    bundle.verify()?;
    let ek = Ecdh::p256().generate_keypair()?;
    let header = InitialHeader {
        identity: identity.public()?,
        ephemeral: encode(&ek)?,
        signed_prekey_id: bundle.signed_prekey_id,
        one_time_prekey_id: bundle.one_time_prekey.as_ref().map(|p| p.0),
    };
    let shared_secret = exchange(
        &header.identity,
        trusted_bob,
        [
            (&identity.dh, &bundle.signed_prekey),
            (&ek, &trusted_bob.dh),
            (&ek, &bundle.signed_prekey),
        ],
        bundle
            .one_time_prekey
            .as_ref()
            .map(|(_, key)| (&ek, key.as_slice())),
    )?;
    Ok(X3dhResult {
        shared_secret,
        header,
    })
}
pub fn respond(
    identity: &IdentityKeyPair,
    spk: &SignedPreKey,
    opk: Option<&OneTimePreKey>,
    header: &InitialHeader,
    trusted_alice: &PublicIdentity,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if &header.identity != trusted_alice
        || spk.id != header.signed_prekey_id
        || opk.map(|k| k.id) != header.one_time_prekey_id
    {
        return Err(CryptoError::InvalidMessage);
    }
    exchange(
        trusted_alice,
        &identity.public()?,
        [
            (&spk.key, &trusted_alice.dh),
            (&identity.dh, &header.ephemeral),
            (&spk.key, &header.ephemeral),
        ],
        opk.map(|k| (&k.key, header.ephemeral.as_slice())),
    )
}
