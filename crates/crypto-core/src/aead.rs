//! SECMES v1 Encrypt-then-MAC. Header = magic, suite, original length (BE64), IV.
//! HKDF binds keys to the suite and IV. HMAC covers length-prefixed AD, header and body.
use crate::{BLOCK_SIZE, CipherConfig, CryptoError, Decryptor, Encryptor, ModeKind};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;
pub(crate) type Mac256 = Hmac<Sha256>;
const TAG: usize = 32;
const PREFIX: usize = 15;
fn header_len(config: CipherConfig) -> usize {
    PREFIX
        + if config.mode == ModeKind::Ecb {
            0
        } else {
            BLOCK_SIZE
        }
}
pub(crate) fn sealed_len(config: CipherConfig, len: usize) -> Result<usize, CryptoError> {
    (len - len % BLOCK_SIZE)
        .checked_add(header_len(config) + BLOCK_SIZE + TAG)
        .ok_or(CryptoError::InvalidInput)
}
pub(crate) fn derive<const N: usize>(salt: &[u8], input: &[u8], info: &[u8]) -> Zeroizing<[u8; N]> {
    let mut keys = Zeroizing::new([0; N]);
    Hkdf::<Sha256>::new(Some(salt), input)
        .expand(info, &mut *keys)
        .expect("fixed HKDF output <= 64 bytes");
    keys
}
fn mac(key: &[u8], ad: &[u8], data: &[u8]) -> Mac256 {
    let mut mac = Mac256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&(ad.len() as u64).to_be_bytes());
    mac.update(ad);
    mac.update(data);
    mac
}
/// Use a fresh message key for each record.
pub fn seal(
    config: CipherConfig,
    message_key: &[u8; 32],
    ad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let iv = config.generate_iv()?;
    let mut out = Vec::with_capacity(sealed_len(config, plaintext.len())?);
    out.extend_from_slice(b"SEC1");
    out.extend_from_slice(&config.ids());
    out.extend_from_slice(&(plaintext.len() as u64).to_be_bytes());
    out.extend_from_slice(&iv);
    let keys = derive::<64>(&out, message_key, b"SECMES/v1/record");
    let mut enc = Encryptor::new(config, &keys[..32], &iv)?;
    enc.update(plaintext, &mut out);
    enc.finish(&mut out)?;
    let tag = mac(&keys[32..], ad, &out).finalize().into_bytes();
    out.extend_from_slice(&tag);
    Ok(out)
}
pub fn open(
    config: CipherConfig,
    message_key: &[u8; 32],
    ad: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let h = header_len(config);
    let invalid = || CryptoError::AuthenticationFailed;
    if data.len() < h + BLOCK_SIZE + TAG {
        return Err(invalid());
    }
    let (body, tag) = data.split_at(data.len() - TAG);
    let keys = derive::<64>(&body[..h], message_key, b"SECMES/v1/record");
    mac(&keys[32..], ad, body)
        .verify_slice(tag)
        .map_err(|_| invalid())?;
    if &body[..4] != b"SEC1" || body[4..7] != config.ids() {
        return Err(invalid());
    }
    let len = u64::from_be_bytes(body[7..PREFIX].try_into().unwrap());
    if len / BLOCK_SIZE as u64 != ((body.len() - h) / BLOCK_SIZE - 1) as u64
        || !(body.len() - h).is_multiple_of(BLOCK_SIZE)
    {
        return Err(invalid());
    }
    let mut dec = Decryptor::new(config, &keys[..32], &body[PREFIX..h], len)?;
    let mut out = Vec::with_capacity(len as usize);
    dec.update(&body[h..], &mut out)?;
    dec.finish(&mut out)?;
    Ok(out)
}
