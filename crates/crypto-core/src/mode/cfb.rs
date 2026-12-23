use super::*;
pub(super) struct Cfb(pub Block);
impl CipherMode for Cfb {
    fn apply(&mut self, c: &dyn BlockCipher, dir: Direction, input: &[Block], out: &mut [Block]) {
        let step = |data, mut prev| {
            c.encrypt_block(&mut prev);
            xor(data, prev)
        };
        if dir == Direction::Decrypt {
            return decrypt_feedback(&mut self.0, input, out, step);
        }
        for (&pt, ct) in input.iter().zip(out) {
            *ct = step(pt, self.0);
            self.0 = *ct;
        }
    }
}
