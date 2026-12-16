//! Modes operate only on full blocks. Session owns the partial block and padding.
use crate::{BLOCK_SIZE, Block, BlockCipher, CryptoError};
use rayon::prelude::*;

mod cbc;
mod cfb;
mod ctr;
mod ecb;
mod ofb;
mod pcbc;
mod random_delta;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum ModeKind {
    Ecb = 1,
    Cbc = 2,
    Pcbc = 3,
    Cfb = 4,
    Ofb = 5,
    Ctr = 6,
    RandomDelta = 7,
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Direction {
    Encrypt,
    Decrypt,
}

pub(crate) trait CipherMode: Send {
    fn apply(&mut self, c: &dyn BlockCipher, dir: Direction, input: &[Block], out: &mut [Block]);
}
pub(crate) fn create_mode(kind: ModeKind, iv: &[u8]) -> Result<Box<dyn CipherMode>, CryptoError> {
    let expected = if kind == ModeKind::Ecb { 0 } else { BLOCK_SIZE };
    if iv.len() != expected {
        return Err(CryptoError::InvalidIvLength {
            expected,
            got: iv.len(),
        });
    }
    if kind == ModeKind::Ecb {
        return Ok(Box::new(ecb::Ecb));
    }
    let iv: Block = iv.try_into().map_err(|_| CryptoError::InvalidInput)?;
    Ok(match kind {
        ModeKind::Ecb => unreachable!(),
        ModeKind::Cbc => Box::new(cbc::Cbc(iv)),
        ModeKind::Pcbc => Box::new(pcbc::Pcbc(iv)),
        ModeKind::Cfb => Box::new(cfb::Cfb(iv)),
        ModeKind::Ofb => Box::new(ofb::Ofb(iv)),
        ModeKind::Ctr => Box::new(ctr::Counter::new(u128::from_be_bytes(iv), 1)),
        ModeKind::RandomDelta => Box::new(random_delta::from_iv(iv)?),
    })
}
fn xor(mut a: Block, b: Block) -> Block {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y
    }
    a
}
// Parallel output ranges are disjoint, input stays immutable for feedback modes.
fn independent(out: &mut [Block], f: impl Fn(usize) -> Block + Send + Sync) {
    if out.len() >= 256 {
        out.par_iter_mut()
            .with_min_len(64)
            .enumerate()
            .for_each(|(i, b)| *b = f(i))
    } else {
        for (i, b) in out.iter_mut().enumerate() {
            *b = f(i)
        }
    }
}
fn decrypt_feedback(
    prev: &mut Block,
    input: &[Block],
    out: &mut [Block],
    f: impl Fn(Block, Block) -> Block + Send + Sync,
) {
    independent(out, |i| {
        f(input[i], if i == 0 { *prev } else { input[i - 1] })
    });
    if let Some(last) = input.last() {
        *prev = *last
    }
}
