use super::*;
pub(super) struct Cbc(pub Block);
impl CipherMode for Cbc {
    fn apply(&mut self, c: &dyn BlockCipher, dir: Direction, input: &[Block], out: &mut [Block]) {
        if dir == Direction::Decrypt {
            return decrypt_feedback(&mut self.0, input, out, |mut ct, prev| {
                c.decrypt_block(&mut ct);
                xor(ct, prev)
            });
        }
        for (&pt, ct) in input.iter().zip(out) {
            *ct = xor(pt, self.0);
            c.encrypt_block(ct);
            self.0 = *ct;
        }
    }
}
