// FrodoKEM: Learning with Errors Key Encapsulation
//
// Abstract: AES-256 CTR DRBG used for deterministic Known-Answer Test (KAT)
//           random-byte generation.  This is a direct port of rng.c from the
//           reference C test suite, which itself follows the NIST SP 800-90A
//           AES-CTR_DRBG construction (without derivation function, security
//           strength 256 bits).
//
// Used only in tests — production callers should supply their own CSPRNG.

use aes::Aes256;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};

/// AES-256 CTR DRBG context (matches `AES256_CTR_DRBG_struct` in rng.h).
pub struct AesCtrDrbg {
    key: [u8; 32],
    v: [u8; 16],
    reseed_counter: u64,
}

impl AesCtrDrbg {
    /// Initialise the DRBG from a 48-byte entropy input
    /// (and optional 48-byte personalisation string, not used in the KAT harness).
    ///
    /// Corresponds to `randombytes_init(entropy_input, NULL, 256)` in rng.c.
    pub fn new(entropy_input: &[u8; 48]) -> Self {
        let mut ctx = AesCtrDrbg {
            key: [0u8; 32],
            v: [0u8; 16],
            reseed_counter: 1,
        };
        ctx.drbg_update(Some(entropy_input));
        ctx
    }

    /// AES-256 ECB single-block encryption used internally by the DRBG.
    fn aes256_ecb_block(key: &[u8; 32], input: &[u8; 16]) -> [u8; 16] {
        let cipher = Aes256::new(GenericArray::from_slice(key));
        let mut block = GenericArray::clone_from_slice(input);
        cipher.encrypt_block(&mut block);
        let mut out = [0u8; 16];
        out.copy_from_slice(&block);
        out
    }

    /// Increment the 128-bit big-endian counter V by 1.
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

    /// DRBG_Update: generate 3 AES blocks, XOR with provided_data (if any),
    /// then update Key and V.  Corresponds to `AES256_CTR_DRBG_Update` in rng.c.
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

    /// Fill `out` with deterministic pseudo-random bytes.
    ///
    /// Corresponds to `randombytes(x, xlen)` in rng.c.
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
