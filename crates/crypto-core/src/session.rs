use crate::{
    BLOCK_SIZE as BS, Block, BlockCipher, CipherConfig, CryptoError, Padding, create_cipher,
    create_padding,
    mode::{CipherMode, Direction, create_mode},
};

struct Session {
    cipher: Box<dyn BlockCipher>,
    mode: Box<dyn CipherMode>,
    padding: Box<dyn Padding>,
    tail: Block,
    used: usize,
}
impl Session {
    fn new(config: CipherConfig, key: &[u8], iv: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            cipher: create_cipher(config.cipher, key)?,
            mode: create_mode(config.mode, iv)?,
            padding: create_padding(config.padding),
            tail: [0; BS],
            used: 0,
        })
    }
    fn blocks(&mut self, dir: Direction, blocks: &[Block], out: &mut Vec<u8>) {
        let start = out.len();
        out.resize(start + blocks.len() * BS, 0);
        self.mode.apply(
            &*self.cipher,
            dir,
            blocks,
            out[start..].as_chunks_mut::<BS>().0,
        );
    }
    fn update(&mut self, dir: Direction, mut data: &[u8], out: &mut Vec<u8>) {
        if self.used != 0 {
            let n = data.len().min(BS - self.used);
            self.tail[self.used..self.used + n].copy_from_slice(&data[..n]);
            self.used += n;
            data = &data[n..];
            if self.used < BS {
                return;
            }
            self.blocks(dir, &[self.tail], out);
        }
        let (blocks, tail) = data.as_chunks::<BS>();
        if !blocks.is_empty() {
            self.blocks(dir, blocks, out)
        }
        self.tail[..tail.len()].copy_from_slice(tail);
        self.used = tail.len();
    }
}

/// Single-use, unauthenticated encryption. Always adds a final padded block.
pub struct Encryptor(Session);
impl Encryptor {
    pub fn new(config: CipherConfig, key: &[u8], iv: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(Session::new(config, key, iv)?))
    }
    pub fn update(&mut self, data: &[u8], out: &mut Vec<u8>) {
        self.0.update(Direction::Encrypt, data, out)
    }
    pub fn finish(self, out: &mut Vec<u8>) -> Result<(), CryptoError> {
        let mut s = self.0;
        s.padding.apply(&mut s.tail, s.used)?;
        s.blocks(Direction::Encrypt, &[s.tail], out);
        Ok(())
    }
}

/// Only pass authenticated ciphertext and length. Last block is held until finish.
pub struct Decryptor {
    session: Session,
    remaining: u64,
    final_len: usize,
    last: Block,
    used: usize,
}
impl Decryptor {
    pub fn new(
        config: CipherConfig,
        key: &[u8],
        iv: &[u8],
        plaintext_len: u64,
    ) -> Result<Self, CryptoError> {
        let final_len = (plaintext_len % BS as u64) as usize;
        Ok(Self {
            session: Session::new(config, key, iv)?,
            remaining: plaintext_len - final_len as u64,
            final_len,
            last: [0; BS],
            used: 0,
        })
    }
    pub fn update(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), CryptoError> {
        let n = self.remaining.min(data.len() as u64) as usize;
        let (body, last) = data.split_at(n);
        if last.len() > BS - self.used {
            return Err(CryptoError::InvalidCiphertextLength);
        }
        self.session.update(Direction::Decrypt, body, out);
        self.remaining -= n as u64;
        self.last[self.used..self.used + last.len()].copy_from_slice(last);
        self.used += last.len();
        Ok(())
    }
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<(), CryptoError> {
        if self.remaining != 0 || self.used != BS {
            return Err(CryptoError::InvalidCiphertextLength);
        }
        let s = &mut self.session;
        let mut block = [[0; BS]];
        s.mode
            .apply(&*s.cipher, Direction::Decrypt, &[self.last], &mut block);
        let [block] = block;
        out.extend_from_slice(s.padding.unpad(&block, self.final_len)?);
        Ok(())
    }
}
