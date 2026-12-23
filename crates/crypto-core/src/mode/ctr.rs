use super::*;
pub(super) struct Counter {
    value: u128,
    step: u128,
}
impl Counter {
    pub(super) fn new(value: u128, step: u128) -> Self {
        Self { value, step }
    }
}
impl CipherMode for Counter {
    fn apply(&mut self, c: &dyn BlockCipher, _: Direction, input: &[Block], out: &mut [Block]) {
        let at = |i: usize| self.value.wrapping_add(self.step.wrapping_mul(i as u128));
        independent(out, |i| {
            let mut block = at(i).to_be_bytes();
            c.encrypt_block(&mut block);
            xor(input[i], block)
        });
        self.value = at(input.len());
    }
}
