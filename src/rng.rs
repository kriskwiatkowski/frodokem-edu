use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::cipher::generic_array::GenericArray;

pub struct AesCtrDrbg {
    key: [u8; 32],
    v: [u8; 16],
    reseed_counter: u64,
}

impl AesCtrDrbg {
    pub fn new(entropy_input: &[u8; 48]) -> Self {
        let mut ctx = AesCtrDrbg { key: [0u8; 32], v: [0u8; 16], reseed_counter: 1 };
        ctx.drbg_update(Some(entropy_input));
        ctx
    }

    fn aes256_ecb_block(key: &[u8; 32], input: &[u8; 16]) -> [u8; 16] {
        let cipher = Aes256::new(GenericArray::from_slice(key));
        let mut block = GenericArray::clone_from_slice(input);
        cipher.encrypt_block(&mut block);
        let mut out = [0u8; 16];
        out.copy_from_slice(&block);
        out
    }

    fn increment_v(&mut self) {
        for j in (0..16).rev() {
            if self.v[j] == 0xff {
                self.v[j] = 0x00;
            } else {
                self.v[j] += 1;
                return;
            }
        }
    }

    fn drbg_update(&mut self, provided_data: Option<&[u8; 48]>) {
        let mut temp = [0u8; 48];
        for i in 0..3 {
            self.increment_v();
            let block = Self::aes256_ecb_block(&self.key, &self.v);
            temp[16 * i..16 * (i + 1)].copy_from_slice(&block);
        }
        if let Some(data) = provided_data {
            for i in 0..48 {
                temp[i] ^= data[i];
            }
        }
        self.key.copy_from_slice(&temp[0..32]);
        self.v.copy_from_slice(&temp[32..48]);
    }

    pub fn randombytes(&mut self, out: &mut [u8]) {
        let mut pos = 0;
        while pos < out.len() {
            self.increment_v();
            let block = Self::aes256_ecb_block(&self.key, &self.v);
            let n = (out.len() - pos).min(16);
            out[pos..pos + n].copy_from_slice(&block[..n]);
            pos += n;
        }
        self.drbg_update(None);
        self.reseed_counter += 1;
    }
}
