pub static CDF_640: [u16; 13] = [4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767];
pub static CDF_976: [u16; 11] = [5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767];
pub static CDF_1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

pub struct Params {
    pub n: usize,
    pub nbar: usize,
    pub logq: usize,
    pub extracted_bits: usize,
    pub stripe_step: usize,
    pub crypto_bytes: usize,
    pub bytes_seed_a: usize,
    pub bytes_pkhash: usize,
    pub bytes_mu: usize,
    pub bytes_salt: usize,
    pub bytes_seed_se: usize,
    pub crypto_publickeybytes: usize,
    pub crypto_secretkeybytes: usize,
    pub crypto_ciphertextbytes: usize,
    pub cdf_table: &'static [u16],
    pub use_aes_for_a: bool,
    pub use_shake256: bool,
    pub ephemeral: bool,
}

pub static FRODO640_AES: Params = Params {
    n: 640, nbar: 8, logq: 15, extracted_bits: 2, stripe_step: 8,
    crypto_bytes: 16, bytes_seed_a: 16, bytes_pkhash: 16, bytes_mu: 16,
    bytes_salt: 32, bytes_seed_se: 32,
    crypto_publickeybytes: 9616, crypto_secretkeybytes: 19888, crypto_ciphertextbytes: 9752,
    cdf_table: &CDF_640, use_aes_for_a: true, use_shake256: false, ephemeral: false,
};

pub static FRODO640_SHAKE: Params = Params {
    n: 640, nbar: 8, logq: 15, extracted_bits: 2, stripe_step: 8,
    crypto_bytes: 16, bytes_seed_a: 16, bytes_pkhash: 16, bytes_mu: 16,
    bytes_salt: 32, bytes_seed_se: 32,
    crypto_publickeybytes: 9616, crypto_secretkeybytes: 19888, crypto_ciphertextbytes: 9752,
    cdf_table: &CDF_640, use_aes_for_a: false, use_shake256: false, ephemeral: false,
};

pub static FRODO976_AES: Params = Params {
    n: 976, nbar: 8, logq: 16, extracted_bits: 3, stripe_step: 8,
    crypto_bytes: 24, bytes_seed_a: 16, bytes_pkhash: 24, bytes_mu: 24,
    bytes_salt: 48, bytes_seed_se: 48,
    crypto_publickeybytes: 15632, crypto_secretkeybytes: 31296, crypto_ciphertextbytes: 15792,
    cdf_table: &CDF_976, use_aes_for_a: true, use_shake256: true, ephemeral: false,
};

pub static FRODO976_SHAKE: Params = Params {
    n: 976, nbar: 8, logq: 16, extracted_bits: 3, stripe_step: 8,
    crypto_bytes: 24, bytes_seed_a: 16, bytes_pkhash: 24, bytes_mu: 24,
    bytes_salt: 48, bytes_seed_se: 48,
    crypto_publickeybytes: 15632, crypto_secretkeybytes: 31296, crypto_ciphertextbytes: 15792,
    cdf_table: &CDF_976, use_aes_for_a: false, use_shake256: true, ephemeral: false,
};

pub static FRODO1344_AES: Params = Params {
    n: 1344, nbar: 8, logq: 16, extracted_bits: 4, stripe_step: 8,
    crypto_bytes: 32, bytes_seed_a: 16, bytes_pkhash: 32, bytes_mu: 32,
    bytes_salt: 64, bytes_seed_se: 64,
    crypto_publickeybytes: 21520, crypto_secretkeybytes: 43088, crypto_ciphertextbytes: 21696,
    cdf_table: &CDF_1344, use_aes_for_a: true, use_shake256: true, ephemeral: false,
};

pub static FRODO1344_SHAKE: Params = Params {
    n: 1344, nbar: 8, logq: 16, extracted_bits: 4, stripe_step: 8,
    crypto_bytes: 32, bytes_seed_a: 16, bytes_pkhash: 32, bytes_mu: 32,
    bytes_salt: 64, bytes_seed_se: 64,
    crypto_publickeybytes: 21520, crypto_secretkeybytes: 43088, crypto_ciphertextbytes: 21696,
    cdf_table: &CDF_1344, use_aes_for_a: false, use_shake256: true, ephemeral: false,
};

pub static EFRODO640_AES: Params = Params {
    n: 640, nbar: 8, logq: 15, extracted_bits: 2, stripe_step: 8,
    crypto_bytes: 16, bytes_seed_a: 16, bytes_pkhash: 16, bytes_mu: 16,
    bytes_salt: 0, bytes_seed_se: 16,
    crypto_publickeybytes: 9616, crypto_secretkeybytes: 19888, crypto_ciphertextbytes: 9720,
    cdf_table: &CDF_640, use_aes_for_a: true, use_shake256: false, ephemeral: true,
};

pub static EFRODO640_SHAKE: Params = Params {
    n: 640, nbar: 8, logq: 15, extracted_bits: 2, stripe_step: 8,
    crypto_bytes: 16, bytes_seed_a: 16, bytes_pkhash: 16, bytes_mu: 16,
    bytes_salt: 0, bytes_seed_se: 16,
    crypto_publickeybytes: 9616, crypto_secretkeybytes: 19888, crypto_ciphertextbytes: 9720,
    cdf_table: &CDF_640, use_aes_for_a: false, use_shake256: false, ephemeral: true,
};

pub static EFRODO976_AES: Params = Params {
    n: 976, nbar: 8, logq: 16, extracted_bits: 3, stripe_step: 8,
    crypto_bytes: 24, bytes_seed_a: 16, bytes_pkhash: 24, bytes_mu: 24,
    bytes_salt: 0, bytes_seed_se: 24,
    crypto_publickeybytes: 15632, crypto_secretkeybytes: 31296, crypto_ciphertextbytes: 15744,
    cdf_table: &CDF_976, use_aes_for_a: true, use_shake256: true, ephemeral: true,
};

pub static EFRODO976_SHAKE: Params = Params {
    n: 976, nbar: 8, logq: 16, extracted_bits: 3, stripe_step: 8,
    crypto_bytes: 24, bytes_seed_a: 16, bytes_pkhash: 24, bytes_mu: 24,
    bytes_salt: 0, bytes_seed_se: 24,
    crypto_publickeybytes: 15632, crypto_secretkeybytes: 31296, crypto_ciphertextbytes: 15744,
    cdf_table: &CDF_976, use_aes_for_a: false, use_shake256: true, ephemeral: true,
};

pub static EFRODO1344_AES: Params = Params {
    n: 1344, nbar: 8, logq: 16, extracted_bits: 4, stripe_step: 8,
    crypto_bytes: 32, bytes_seed_a: 16, bytes_pkhash: 32, bytes_mu: 32,
    bytes_salt: 0, bytes_seed_se: 32,
    crypto_publickeybytes: 21520, crypto_secretkeybytes: 43088, crypto_ciphertextbytes: 21632,
    cdf_table: &CDF_1344, use_aes_for_a: true, use_shake256: true, ephemeral: true,
};

pub static EFRODO1344_SHAKE: Params = Params {
    n: 1344, nbar: 8, logq: 16, extracted_bits: 4, stripe_step: 8,
    crypto_bytes: 32, bytes_seed_a: 16, bytes_pkhash: 32, bytes_mu: 32,
    bytes_salt: 0, bytes_seed_se: 32,
    crypto_publickeybytes: 21520, crypto_secretkeybytes: 43088, crypto_ciphertextbytes: 21632,
    cdf_table: &CDF_1344, use_aes_for_a: false, use_shake256: true, ephemeral: true,
};
