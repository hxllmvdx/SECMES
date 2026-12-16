use super::*;
pub(super) struct Ecb;
impl CipherMode for Ecb {
    fn apply(&mut self, c: &dyn BlockCipher, dir: Direction, input: &[Block], out: &mut [Block]) {
        independent(out, |i| {
            let mut b = input[i];
            match dir {
                Direction::Encrypt => c.encrypt_block(&mut b),
                Direction::Decrypt => c.decrypt_block(&mut b),
            }
            b
        })
    }
}
