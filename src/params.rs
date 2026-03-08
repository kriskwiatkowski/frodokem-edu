// FrodoKEM: Learning with Errors Key Encapsulation
//
// Abstract: parameters and API for all FrodoKEM/eFrodoKEM variants.
//           Parameter sets follow the naming from the IETF draft:
//             FrodoKEM-640  / eFrodoKEM-640  (NIST security level 1)
//             FrodoKEM-976  / eFrodoKEM-976  (NIST security level 3)
//             FrodoKEM-1344 / eFrodoKEM-1344 (NIST security level 5)
//           Each is available with AES-128 or SHAKE-128 for matrix A generation.

// CDF tables for discrete Gaussian noise sampling (one per dimension/security level).
// CDF_TABLE[i] = floor(2^15 * Pr[X <= i]) for the target distribution.
pub static CDF_640: [u16; 13] = [
    4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767,
];
pub static CDF_976: [u16; 11] = [
    5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767,
];
pub static CDF_1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

/// All algorithm parameters bundled in one place.  The `ephemeral` flag
/// distinguishes eFrodoKEM (combined keygen+encaps, no salt) from FrodoKEM.
pub struct Params {
    /// Lattice dimension
    pub n: usize,
    /// Number of rows/columns in the key matrices (always 8)
    pub nbar: usize,
    /// log2 of modulus q
    pub logq: usize,
    /// Bits extracted per coefficient during encode/decode
    pub extracted_bits: usize,
    /// AES stripe step (always 8, kept for documentation parity with C)
    pub stripe_step: usize,
    /// Shared-secret / hash output length in bytes
    pub crypto_bytes: usize,
    /// Length of seed_A in bytes (always 16)
    pub bytes_seed_a: usize,
    /// Length of the public-key hash stored in the secret key
    pub bytes_pkhash: usize,
    /// Length of the plaintext message mu in bytes
    pub bytes_mu: usize,
    /// Salt appended to the ciphertext (0 for eFrodoKEM)
    pub bytes_salt: usize,
    /// Seed for S/E generation (= 2*crypto_bytes for FrodoKEM, crypto_bytes for eFrodoKEM)
    pub bytes_seed_se: usize,
    /// sizeof(pk) = bytes_seed_a + (logq*n*nbar)/8
    pub crypto_publickeybytes: usize,
    /// sizeof(sk) = crypto_bytes + crypto_publickeybytes + 2*n*nbar + bytes_pkhash
    pub crypto_secretkeybytes: usize,
    /// sizeof(ct) = (logq*n*nbar)/8 + (logq*nbar*nbar)/8 + bytes_salt
    pub crypto_ciphertextbytes: usize,
    pub cdf_table: &'static [u16],
    /// true → AES-128 ECB for A generation; false → SHAKE-128
    pub use_aes_for_a: bool,
    /// true → SHAKE-256 for KEM/noise; false → SHAKE-128 (used for 976 and 1344)
    pub use_shake256: bool,
    /// true → eFrodoKEM (ephemeral, combined keygen+encaps, no salt)
    pub ephemeral: bool,
}

// ── FrodoKEM-640 ─────────────────────────────────────────────────────────────
// Parameters for "FrodoKEM-640" (NIST level 1).
// Selecting SHAKE-128 XOF for the KEM, noise sampling, and (optionally) matrix A.
pub static FRODO640_AES: Params = Params {
    n: 640,
    nbar: 8,
    logq: 15,
    extracted_bits: 2,
    stripe_step: 8,
    crypto_bytes: 16,
    bytes_seed_a: 16,
    bytes_pkhash: 16,
    bytes_mu: 16,
    bytes_salt: 32,
    bytes_seed_se: 32,
    crypto_publickeybytes: 9616,
    crypto_secretkeybytes: 19888,
    crypto_ciphertextbytes: 9752,
    cdf_table: &CDF_640,
    use_aes_for_a: true,
    use_shake256: false,
    ephemeral: false,
};

pub static FRODO640_SHAKE: Params = Params {
    n: 640,
    nbar: 8,
    logq: 15,
    extracted_bits: 2,
    stripe_step: 8,
    crypto_bytes: 16,
    bytes_seed_a: 16,
    bytes_pkhash: 16,
    bytes_mu: 16,
    bytes_salt: 32,
    bytes_seed_se: 32,
    crypto_publickeybytes: 9616,
    crypto_secretkeybytes: 19888,
    crypto_ciphertextbytes: 9752,
    cdf_table: &CDF_640,
    use_aes_for_a: false,
    use_shake256: false,
    ephemeral: false,
};

// ── FrodoKEM-976 ─────────────────────────────────────────────────────────────
// Parameters for "FrodoKEM-976" (NIST level 3).
// Selecting SHAKE-256 XOF for the KEM and noise sampling.
pub static FRODO976_AES: Params = Params {
    n: 976,
    nbar: 8,
    logq: 16,
    extracted_bits: 3,
    stripe_step: 8,
    crypto_bytes: 24,
    bytes_seed_a: 16,
    bytes_pkhash: 24,
    bytes_mu: 24,
    bytes_salt: 48,
    bytes_seed_se: 48,
    crypto_publickeybytes: 15632,
    crypto_secretkeybytes: 31296,
    crypto_ciphertextbytes: 15792,
    cdf_table: &CDF_976,
    use_aes_for_a: true,
    use_shake256: true,
    ephemeral: false,
};

pub static FRODO976_SHAKE: Params = Params {
    n: 976,
    nbar: 8,
    logq: 16,
    extracted_bits: 3,
    stripe_step: 8,
    crypto_bytes: 24,
    bytes_seed_a: 16,
    bytes_pkhash: 24,
    bytes_mu: 24,
    bytes_salt: 48,
    bytes_seed_se: 48,
    crypto_publickeybytes: 15632,
    crypto_secretkeybytes: 31296,
    crypto_ciphertextbytes: 15792,
    cdf_table: &CDF_976,
    use_aes_for_a: false,
    use_shake256: true,
    ephemeral: false,
};

// ── FrodoKEM-1344 ────────────────────────────────────────────────────────────
// Parameters for "FrodoKEM-1344" (NIST level 5).
// Selecting SHAKE-256 XOF for the KEM and noise sampling.
pub static FRODO1344_AES: Params = Params {
    n: 1344,
    nbar: 8,
    logq: 16,
    extracted_bits: 4,
    stripe_step: 8,
    crypto_bytes: 32,
    bytes_seed_a: 16,
    bytes_pkhash: 32,
    bytes_mu: 32,
    bytes_salt: 64,
    bytes_seed_se: 64,
    crypto_publickeybytes: 21520,
    crypto_secretkeybytes: 43088,
    crypto_ciphertextbytes: 21696,
    cdf_table: &CDF_1344,
    use_aes_for_a: true,
    use_shake256: true,
    ephemeral: false,
};

pub static FRODO1344_SHAKE: Params = Params {
    n: 1344,
    nbar: 8,
    logq: 16,
    extracted_bits: 4,
    stripe_step: 8,
    crypto_bytes: 32,
    bytes_seed_a: 16,
    bytes_pkhash: 32,
    bytes_mu: 32,
    bytes_salt: 64,
    bytes_seed_se: 64,
    crypto_publickeybytes: 21520,
    crypto_secretkeybytes: 43088,
    crypto_ciphertextbytes: 21696,
    cdf_table: &CDF_1344,
    use_aes_for_a: false,
    use_shake256: true,
    ephemeral: false,
};

// ── eFrodoKEM-640 ────────────────────────────────────────────────────────────
// Parameters for "eFrodoKEM-640" (NIST level 1, ephemeral).
// No salt; seed_SE length equals crypto_bytes (not 2×crypto_bytes).
pub static EFRODO640_AES: Params = Params {
    n: 640,
    nbar: 8,
    logq: 15,
    extracted_bits: 2,
    stripe_step: 8,
    crypto_bytes: 16,
    bytes_seed_a: 16,
    bytes_pkhash: 16,
    bytes_mu: 16,
    bytes_salt: 0,
    bytes_seed_se: 16,
    crypto_publickeybytes: 9616,
    crypto_secretkeybytes: 19888,
    crypto_ciphertextbytes: 9720,
    cdf_table: &CDF_640,
    use_aes_for_a: true,
    use_shake256: false,
    ephemeral: true,
};

pub static EFRODO640_SHAKE: Params = Params {
    n: 640,
    nbar: 8,
    logq: 15,
    extracted_bits: 2,
    stripe_step: 8,
    crypto_bytes: 16,
    bytes_seed_a: 16,
    bytes_pkhash: 16,
    bytes_mu: 16,
    bytes_salt: 0,
    bytes_seed_se: 16,
    crypto_publickeybytes: 9616,
    crypto_secretkeybytes: 19888,
    crypto_ciphertextbytes: 9720,
    cdf_table: &CDF_640,
    use_aes_for_a: false,
    use_shake256: false,
    ephemeral: true,
};

// ── eFrodoKEM-976 ────────────────────────────────────────────────────────────
// Parameters for "eFrodoKEM-976" (NIST level 3, ephemeral).
pub static EFRODO976_AES: Params = Params {
    n: 976,
    nbar: 8,
    logq: 16,
    extracted_bits: 3,
    stripe_step: 8,
    crypto_bytes: 24,
    bytes_seed_a: 16,
    bytes_pkhash: 24,
    bytes_mu: 24,
    bytes_salt: 0,
    bytes_seed_se: 24,
    crypto_publickeybytes: 15632,
    crypto_secretkeybytes: 31296,
    crypto_ciphertextbytes: 15744,
    cdf_table: &CDF_976,
    use_aes_for_a: true,
    use_shake256: true,
    ephemeral: true,
};

pub static EFRODO976_SHAKE: Params = Params {
    n: 976,
    nbar: 8,
    logq: 16,
    extracted_bits: 3,
    stripe_step: 8,
    crypto_bytes: 24,
    bytes_seed_a: 16,
    bytes_pkhash: 24,
    bytes_mu: 24,
    bytes_salt: 0,
    bytes_seed_se: 24,
    crypto_publickeybytes: 15632,
    crypto_secretkeybytes: 31296,
    crypto_ciphertextbytes: 15744,
    cdf_table: &CDF_976,
    use_aes_for_a: false,
    use_shake256: true,
    ephemeral: true,
};

// ── eFrodoKEM-1344 ───────────────────────────────────────────────────────────
// Parameters for "eFrodoKEM-1344" (NIST level 5, ephemeral).
pub static EFRODO1344_AES: Params = Params {
    n: 1344,
    nbar: 8,
    logq: 16,
    extracted_bits: 4,
    stripe_step: 8,
    crypto_bytes: 32,
    bytes_seed_a: 16,
    bytes_pkhash: 32,
    bytes_mu: 32,
    bytes_salt: 0,
    bytes_seed_se: 32,
    crypto_publickeybytes: 21520,
    crypto_secretkeybytes: 43088,
    crypto_ciphertextbytes: 21632,
    cdf_table: &CDF_1344,
    use_aes_for_a: true,
    use_shake256: true,
    ephemeral: true,
};

pub static EFRODO1344_SHAKE: Params = Params {
    n: 1344,
    nbar: 8,
    logq: 16,
    extracted_bits: 4,
    stripe_step: 8,
    crypto_bytes: 32,
    bytes_seed_a: 16,
    bytes_pkhash: 32,
    bytes_mu: 32,
    bytes_salt: 0,
    bytes_seed_se: 32,
    crypto_publickeybytes: 21520,
    crypto_secretkeybytes: 43088,
    crypto_ciphertextbytes: 21632,
    cdf_table: &CDF_1344,
    use_aes_for_a: false,
    use_shake256: true,
    ephemeral: true,
};
