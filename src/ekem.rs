// FrodoKEM: Learning with Errors Key Encapsulation
//
// Abstract: Ephemeral Key Encapsulation Mechanism (KEM) based on Frodo.
//           eFrodoKEM differs from FrodoKEM in three ways:
//             1. Key generation and encapsulation are combined into a single
//                call (`keypair_enc`) — keys must not be reused.
//             2. No salt is appended to the ciphertext.
//             3. The seed for S/E uses CRYPTO_BYTES rather than 2·CRYPTO_BYTES.
//           This is a direct port of ekem.c.

use crate::kem::shake_xof;
use crate::matrix::{
    frodo_add, frodo_sub, mul_add_as_plus_e, mul_add_sa_plus_e, mul_add_sb_plus_e, mul_bs,
};
use crate::noise::frodo_sample_n;
use crate::pack::{frodo_key_decode, frodo_key_encode, frodo_pack, frodo_unpack};
use crate::params::Params;
use crate::rng::AesCtrDrbg;

/// Compare two u16 slices in constant time (0 if equal, -1 otherwise).
fn ct_verify(a: &[u16], b: &[u16]) -> i8 {
    let r = a
        .iter()
        .zip(b.iter())
        .fold(0u16, |acc, (&x, &y)| acc | (x ^ y));
    let r_i16 = (-((r >> 1) as i16)) | (-((r & 1) as i16));
    (r_i16 >> 15) as i8
}

/// Select one of two byte slices in constant time (selector 0 → a, -1 → b).
fn ct_select(r: &mut [u8], a: &[u8], b: &[u8], selector: i8) {
    let sel = selector as u8;
    for i in 0..r.len() {
        r[i] = ((!sel) & a[i]) | (sel & b[i]);
    }
}

/// eFrodoKEM internal key generation (not exposed; called from `keypair_enc`).
///
/// Randomness consumed: 2·CRYPTO_BYTES + BYTES_SEED_A  (vs. CRYPTO_BYTES +
/// BYTES_SEED_SE + BYTES_SEED_A in FrodoKEM, where BYTES_SEED_SE = 2·CRYPTO_BYTES).
fn kem_keypair(pk: &mut [u8], sk: &mut [u8], params: &Params, rng: &mut AesCtrDrbg) {
    let n = params.n;
    let nbar = params.nbar;

    let sk_offset_s = 0;
    let sk_offset_pk = params.crypto_bytes;
    let sk_offset_s_mat = params.crypto_bytes + params.crypto_publickeybytes;
    let sk_offset_pkh = sk_offset_s_mat + 2 * n * nbar;

    // randomness = s || seedSE || z  (2*CRYPTO_BYTES + BYTES_SEED_A)
    let rand_len = 2 * params.crypto_bytes + params.bytes_seed_a;
    let mut randomness = vec![0u8; rand_len];
    rng.randombytes(&mut randomness);

    // pk_seedA = shake(z, bytes_seed_a)
    let randomness_z = randomness[2 * params.crypto_bytes..].to_vec();
    shake_xof(
        params.use_shake256,
        &randomness_z,
        &mut pk[0..params.bytes_seed_a],
    );

    // Generate S and E via shake(0x5F || seedSE), where seedSE = randomness[CRYPTO_BYTES..2*CRYPTO_BYTES]
    let mut shake_input = vec![0u8; 1 + params.crypto_bytes];
    shake_input[0] = 0x5F;
    shake_input[1..].copy_from_slice(&randomness[params.crypto_bytes..2 * params.crypto_bytes]);

    let se_len = 2 * n * nbar * 2;
    let mut se_buf = vec![0u8; se_len];
    shake_xof(params.use_shake256, &shake_input, &mut se_buf);

    let mut se: Vec<u16> = se_buf
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();

    frodo_sample_n(&mut se[0..n * nbar], params.cdf_table);
    frodo_sample_n(&mut se[n * nbar..2 * n * nbar], params.cdf_table);

    let (s_vals, _) = se.split_at(n * nbar);
    let s_vals = s_vals.to_vec();
    let e_vals = se[n * nbar..2 * n * nbar].to_vec();

    let mut b = vec![0u16; n * nbar];
    let seed_a = pk[0..params.bytes_seed_a].to_vec();
    mul_add_as_plus_e(&mut b, &s_vals, &e_vals, &seed_a, params);

    frodo_pack(&mut pk[params.bytes_seed_a..], &b, params.logq);

    sk[sk_offset_s..sk_offset_pk].copy_from_slice(&randomness[0..params.crypto_bytes]);
    sk[sk_offset_pk..sk_offset_s_mat].copy_from_slice(pk);

    for (i, &val) in s_vals.iter().enumerate() {
        let le = val.to_le_bytes();
        sk[sk_offset_s_mat + i * 2] = le[0];
        sk[sk_offset_s_mat + i * 2 + 1] = le[1];
    }

    let mut pkh = vec![0u8; params.bytes_pkhash];
    shake_xof(params.use_shake256, pk, &mut pkh);
    sk[sk_offset_pkh..sk_offset_pkh + params.bytes_pkhash].copy_from_slice(&pkh);
}

/// eFrodoKEM internal encapsulation (not exposed; called from `keypair_enc`).
///
/// Key differences from FrodoKEM encaps:
///   - G2in = H(pk) ‖ mu  (no salt)
///   - G2out is 2·CRYPTO_BYTES  (seedSE ‖ k, each CRYPTO_BYTES)
///   - shake_input_seedSE length is 1 + CRYPTO_BYTES
fn kem_enc(ct: &mut [u8], ss: &mut [u8], pk: &[u8], params: &Params, rng: &mut AesCtrDrbg) {
    let n = params.n;
    let nbar = params.nbar;

    let c1_bytes = params.logq * n * nbar / 8;
    let c2_bytes = params.logq * nbar * nbar / 8;

    // G2in = pkh || mu  (no salt for eFrodo)
    let g2in_len = params.bytes_pkhash + params.bytes_mu;
    let mut g2in = vec![0u8; g2in_len];
    shake_xof(params.use_shake256, pk, &mut g2in[0..params.bytes_pkhash]);
    rng.randombytes(&mut g2in[params.bytes_pkhash..]);

    // G2out = seedSE || k  (2*CRYPTO_BYTES)
    let mut g2out = vec![0u8; 2 * params.crypto_bytes];
    shake_xof(params.use_shake256, &g2in, &mut g2out);

    let seed_se = g2out[0..params.crypto_bytes].to_vec();
    let k = g2out[params.crypto_bytes..].to_vec();

    // shake(0x96 || seedSE)
    let mut shake_input = vec![0u8; 1 + params.crypto_bytes];
    shake_input[0] = 0x96;
    shake_input[1..].copy_from_slice(&seed_se);

    let sp_len = (2 * n + nbar) * nbar;
    let mut sp_buf = vec![0u8; sp_len * 2];
    shake_xof(params.use_shake256, &shake_input, &mut sp_buf);

    let mut sp_all: Vec<u16> = sp_buf
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();

    frodo_sample_n(&mut sp_all[0..n * nbar], params.cdf_table);
    frodo_sample_n(&mut sp_all[n * nbar..2 * n * nbar], params.cdf_table);
    frodo_sample_n(&mut sp_all[2 * n * nbar..sp_len], params.cdf_table);

    let sp = sp_all[0..n * nbar].to_vec();
    let ep = sp_all[n * nbar..2 * n * nbar].to_vec();
    let epp = sp_all[2 * n * nbar..sp_len].to_vec();

    let seed_a = &pk[0..params.bytes_seed_a];
    let mut bp = vec![0u16; n * nbar];
    mul_add_sa_plus_e(&mut bp, &sp, &ep, seed_a, params);
    frodo_pack(&mut ct[0..c1_bytes], &bp, params.logq);

    let mut b_mat = vec![0u16; n * nbar];
    frodo_unpack(&mut b_mat, &pk[params.bytes_seed_a..], params.logq);

    let mut v = vec![0u16; nbar * nbar];
    mul_add_sb_plus_e(&mut v, &b_mat, &sp, &epp, n, nbar, params.logq);

    let mu = &g2in[params.bytes_pkhash..];
    let mut enc_mu = vec![0u16; nbar * nbar];
    frodo_key_encode(&mut enc_mu, mu, params);

    let mut c = vec![0u16; nbar * nbar];
    frodo_add(&mut c, &v, &enc_mu, params.logq);
    frodo_pack(&mut ct[c1_bytes..c1_bytes + c2_bytes], &c, params.logq);

    // ss = shake(ct || k)
    let mut fin = vec![0u8; params.crypto_ciphertextbytes + params.crypto_bytes];
    fin[0..params.crypto_ciphertextbytes].copy_from_slice(&ct[0..params.crypto_ciphertextbytes]);
    fin[params.crypto_ciphertextbytes..].copy_from_slice(&k);
    shake_xof(params.use_shake256, &fin, ss);
}

/// eFrodoKEM's ephemeral key generation and encapsulation (combined).
///
/// Outputs: `ct`  = C1 ‖ C2              ((LOGQ·N·NBAR)/8 + (LOGQ·NBAR·NBAR)/8 bytes)
///          `ss`                          (CRYPTO_BYTES bytes)
///          `pk`  = seed_A ‖ B            (BYTES_SEED_A + (LOGQ·N·NBAR)/8 bytes)
///          `sk`  = s ‖ pk ‖ S ‖ H(pk)   (CRYPTO_BYTES + |pk| + 2·N·NBAR + BYTES_PKHASH bytes)
pub fn keypair_enc(
    ct: &mut [u8],
    ss: &mut [u8],
    pk: &mut [u8],
    sk: &mut [u8],
    params: &Params,
    rng: &mut AesCtrDrbg,
) {
    kem_keypair(pk, sk, params, rng);
    kem_enc(ct, ss, pk, params, rng);
}

/// eFrodoKEM's key decapsulation.
///
/// Inputs:  `ct` = C1 ‖ C2
///          `sk` = s ‖ pk ‖ S ‖ H(pk)
/// Output:  `ss` (CRYPTO_BYTES bytes)
///
/// Constant-time implicit rejection: if the re-encapsulation does not match,
/// ss is derived from the secret value s instead of k'.
pub fn decaps(ss: &mut [u8], ct: &[u8], sk: &[u8], params: &Params) {
    let n = params.n;
    let nbar = params.nbar;

    let c1_bytes = params.logq * n * nbar / 8;
    let c2_bytes = params.logq * nbar * nbar / 8;

    let sk_s = &sk[0..params.crypto_bytes];
    let sk_pk = &sk[params.crypto_bytes..params.crypto_bytes + params.crypto_publickeybytes];
    let sk_s_mat_bytes = &sk[params.crypto_bytes + params.crypto_publickeybytes
        ..params.crypto_bytes + params.crypto_publickeybytes + 2 * n * nbar];
    let sk_pkh = &sk[params.crypto_bytes + params.crypto_publickeybytes + 2 * n * nbar
        ..params.crypto_bytes + params.crypto_publickeybytes + 2 * n * nbar + params.bytes_pkhash];

    let pk_seed_a = &sk_pk[0..params.bytes_seed_a];
    let pk_b = &sk_pk[params.bytes_seed_a..];

    let s_mat: Vec<u16> = sk_s_mat_bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();

    let mut bp = vec![0u16; n * nbar];
    frodo_unpack(&mut bp, &ct[0..c1_bytes], params.logq);

    let mut c_mat = vec![0u16; nbar * nbar];
    frodo_unpack(&mut c_mat, &ct[c1_bytes..c1_bytes + c2_bytes], params.logq);

    let mut bps = vec![0u16; nbar * nbar];
    mul_bs(&mut bps, &bp, &s_mat, n, nbar, params.logq);
    let mut w = vec![0u16; nbar * nbar];
    frodo_sub(&mut w, &c_mat, &bps, params.logq);

    let mut muprime = vec![0u8; params.bytes_mu];
    frodo_key_decode(&mut muprime, &w, params);

    // G2in = pkh || muprime  (no salt for eFrodo)
    let g2in_len = params.bytes_pkhash + params.bytes_mu;
    let mut g2in = vec![0u8; g2in_len];
    g2in[0..params.bytes_pkhash].copy_from_slice(sk_pkh);
    g2in[params.bytes_pkhash..].copy_from_slice(&muprime);

    let mut g2out = vec![0u8; 2 * params.crypto_bytes];
    shake_xof(params.use_shake256, &g2in, &mut g2out);

    let seed_se_prime = g2out[0..params.crypto_bytes].to_vec();
    let kprime = g2out[params.crypto_bytes..].to_vec();

    let mut shake_input = vec![0u8; 1 + params.crypto_bytes];
    shake_input[0] = 0x96;
    shake_input[1..].copy_from_slice(&seed_se_prime);

    let sp_len = (2 * n + nbar) * nbar;
    let mut sp_buf = vec![0u8; sp_len * 2];
    shake_xof(params.use_shake256, &shake_input, &mut sp_buf);

    let mut sp_all: Vec<u16> = sp_buf
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();

    frodo_sample_n(&mut sp_all[0..n * nbar], params.cdf_table);
    frodo_sample_n(&mut sp_all[n * nbar..2 * n * nbar], params.cdf_table);
    frodo_sample_n(&mut sp_all[2 * n * nbar..sp_len], params.cdf_table);

    let sp = sp_all[0..n * nbar].to_vec();
    let ep = sp_all[n * nbar..2 * n * nbar].to_vec();
    let epp = sp_all[2 * n * nbar..sp_len].to_vec();

    let mut bbp = vec![0u16; n * nbar];
    mul_add_sa_plus_e(&mut bbp, &sp, &ep, pk_seed_a, params);
    let q_mask = ((1u32 << params.logq) - 1) as u16;
    for x in bbp.iter_mut() {
        *x &= q_mask;
    }

    let mut b_mat = vec![0u16; n * nbar];
    frodo_unpack(&mut b_mat, pk_b, params.logq);

    let mut w2 = vec![0u16; nbar * nbar];
    mul_add_sb_plus_e(&mut w2, &b_mat, &sp, &epp, n, nbar, params.logq);

    let mut enc_mu = vec![0u16; nbar * nbar];
    frodo_key_encode(&mut enc_mu, &muprime, params);
    let mut cc = vec![0u16; nbar * nbar];
    frodo_add(&mut cc, &w2, &enc_mu, params.logq);

    let selector = ct_verify(&bp, &bbp) | ct_verify(&c_mat, &cc);

    let mut fin_k = vec![0u8; params.crypto_bytes];
    ct_select(&mut fin_k, &kprime, sk_s, selector);

    let mut fin = vec![0u8; params.crypto_ciphertextbytes + params.crypto_bytes];
    fin[0..params.crypto_ciphertextbytes].copy_from_slice(&ct[0..params.crypto_ciphertextbytes]);
    fin[params.crypto_ciphertextbytes..].copy_from_slice(&fin_k);
    shake_xof(params.use_shake256, &fin, ss);
}
