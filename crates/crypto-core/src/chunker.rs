//! Authenticated file records with bounded memory. Send FileHeader once, then
//! concatenate records. A reader must be scoped to one file. Use a temporary
//! destination and commit only on success (earlier records may already be written).
use crate::{CipherConfig, CryptoError, RatchetHeader, RatchetState, aead};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

pub const CHUNK_SIZE: usize = 256 * 1024;
pub trait ProgressSink: Send + Sync {
    fn report(&self, done_bytes: u64, total_bytes: u64);
}
impl<F: Fn(u64, u64) + Send + Sync> ProgressSink for F {
    fn report(&self, done: u64, total: u64) {
        self(done, total)
    }
}
pub trait CancellationToken: Send + Sync {
    fn is_cancelled(&self) -> bool;
}
impl CancellationToken for AtomicBool {
    fn is_cancelled(&self) -> bool {
        self.load(Ordering::Relaxed)
    }
}
pub struct NeverCancels;
impl CancellationToken for NeverCancels {
    fn is_cancelled(&self) -> bool {
        false
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileHeader {
    pub ratchet: RatchetHeader,
    pub length: u64,
    pub wrapped_key: Vec<u8>,
}
fn context(length: u64, chat: &[u8]) -> Vec<u8> {
    [b"SECMES/v1/file".as_slice(), &length.to_be_bytes(), chat].concat()
}
#[derive(Clone)]
struct File {
    length: u64,
    config: CipherConfig,
    key: Zeroizing<[u8; 32]>,
}
pub struct ChunkEncryptor(File);
pub struct ChunkDecryptor(File);
impl ChunkEncryptor {
    pub fn new(
        state: &mut RatchetState,
        length: u64,
        chat: &[u8],
    ) -> Result<(Self, FileHeader), CryptoError> {
        let key = Zeroizing::new(crate::random()?);
        let (ratchet, wrapped_key) = state.encrypt(&*key, &context(length, chat))?;
        Ok((
            Self(File {
                length,
                config: state.config(),
                key,
            }),
            FileHeader {
                ratchet,
                length,
                wrapped_key,
            },
        ))
    }
    pub fn into_transfer(self) -> FileTransfer {
        FileTransfer::new(self.0, true)
    }
    pub fn encrypt_stream(
        self,
        reader: impl Read,
        writer: impl Write,
        progress: &dyn ProgressSink,
        cancel: &dyn CancellationToken,
    ) -> Result<(), CryptoError> {
        self.into_transfer()
            .process(reader, writer, progress, cancel)
    }
}
impl ChunkDecryptor {
    pub fn new(
        state: &mut RatchetState,
        header: &FileHeader,
        chat: &[u8],
    ) -> Result<Self, CryptoError> {
        let length = header.length;
        let bytes = Zeroizing::new(state.decrypt(
            &header.ratchet,
            &header.wrapped_key,
            &context(length, chat),
        )?);
        let key = Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidMessage)?,
        );
        Ok(Self(File {
            length,
            key,
            config: state.config(),
        }))
    }
    pub fn into_transfer(self) -> FileTransfer {
        FileTransfer::new(self.0, false)
    }
    pub fn decrypt_stream(
        &self,
        reader: impl Read,
        writer: impl Write,
        progress: &dyn ProgressSink,
        cancel: &dyn CancellationToken,
    ) -> Result<(), CryptoError> {
        FileTransfer::new(self.0.clone(), false).process(reader, writer, progress, cancel)
    }
}
/// A single in-order file transfer for IPC. Dropping it cancels processing.
pub struct FileTransfer {
    file: File,
    encrypt: bool,
    offset: u64,
    finished: bool,
}
impl FileTransfer {
    fn new(file: File, encrypt: bool) -> Self {
        Self {
            file,
            encrypt,
            offset: 0,
            finished: false,
        }
    }
    pub fn processed(&self) -> u64 {
        self.offset
    }
    fn plain_len(&self) -> usize {
        (self.file.length - self.offset).min(CHUNK_SIZE as u64) as usize
    }
    pub fn next_input_len(&self) -> Option<usize> {
        if self.finished {
            return None;
        }
        let n = self.plain_len();
        Some(if self.encrypt {
            n
        } else {
            aead::sealed_len(self.file.config, n).expect("bounded chunk")
        })
    }
    pub fn transform(&mut self, input: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if self.next_input_len() != Some(input.len()) {
            return Err(CryptoError::InvalidInput);
        }
        let n = self.plain_len();
        let ad = [self.file.length.to_be_bytes(), self.offset.to_be_bytes()].concat();
        let mk = aead::derive::<32>(&ad, &*self.file.key, b"SECMES/v1/chunk");
        let out = if self.encrypt {
            aead::seal(self.file.config, &mk, &ad, input)?
        } else {
            let pt = aead::open(self.file.config, &mk, &ad, input)?;
            if pt.len() != n {
                return Err(CryptoError::InvalidMessage);
            }
            pt
        };
        self.offset += n as u64;
        self.finished = self.offset == self.file.length;
        Ok(out)
    }
    fn process(
        mut self,
        mut reader: impl Read,
        mut writer: impl Write,
        progress: &dyn ProgressSink,
        cancel: &dyn CancellationToken,
    ) -> Result<(), CryptoError> {
        let check = || {
            if cancel.is_cancelled() {
                Err(CryptoError::Cancelled)
            } else {
                Ok(())
            }
        };
        let mut buf = Zeroizing::new(Vec::new());
        progress.report(0, self.file.length);
        while let Some(size) = self.next_input_len() {
            check()?;
            buf.resize(size, 0);
            reader.read_exact(&mut buf)?;
            check()?;
            let out = Zeroizing::new(self.transform(&buf)?);
            check()?;
            if self.finished && reader.read(&mut [0])? != 0 {
                return Err(CryptoError::InvalidInput);
            }
            writer.write_all(&out)?;
            if self.finished {
                writer.flush()?;
            }
            progress.report(self.offset, self.file.length);
        }
        Ok(())
    }
}
