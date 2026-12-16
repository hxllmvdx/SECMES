use super::*;
pub(super) struct Ofb(pub Block);
impl CipherMode for Ofb {
    fn apply(&mut self, c: &dyn BlockCipher, _: Direction, input: &[Block], out: &mut [Block]) {
        for (&src, dst) in input.iter().zip(out) {
            c.encrypt_block(&mut self.0);
            *dst = xor(src, self.0);
        }
    }
}
