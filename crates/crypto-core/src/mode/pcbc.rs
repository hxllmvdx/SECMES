use super::*;

pub(super) struct Pcbc(pub Block);

impl CipherMode for Pcbc {
    fn apply(&mut self, c: &dyn BlockCipher, dir: Direction, input: &[Block], out: &mut [Block]) {
        if dir == Direction::Decrypt {
            // D(C_i) is independent. Only the feedback XOR needs the previous plaintext.
            independent(out, |i| {
                let mut block = input[i];
                c.decrypt_block(&mut block);
                block
            });
            for (&ct, pt) in input.iter().zip(out) {
                *pt = xor(*pt, self.0);
                self.0 = xor(*pt, ct);
            }
        } else {
            for (&pt, ct) in input.iter().zip(out) {
                *ct = xor(pt, self.0);
                c.encrypt_block(ct);
                self.0 = xor(pt, *ct);
            }
        }
    }
}
