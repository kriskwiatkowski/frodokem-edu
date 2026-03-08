// FrodoKEM: Learning with Errors Key Encapsulation
//
// Abstract: Key Encapsulation Mechanism (KEM) based on Frodo.
//           Implements keypair generation, encapsulation, and decapsulation
//           for all three security levels.  This is a direct port of kem.c.

use crate::matrix::{
    frodo_add, frodo_sub, mul_add_as_plus_e, mul_add_sa_plus_e, mul_add_sb_plus_e, mul_bs,
};
use crate::noise::frodo_sample_n;
use crate::pack::{frodo_key_decode, frodo_key_encode, frodo_pack, frodo_unpack};
use crate::params::Params;
use crate::rng::AesCtrDrbg;
use sha3::{
    Shake128, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

/// Helper: run SHAKE-128 or SHAKE-256 depending on `params.use_shake256`.
pub fn shake_xof(use_shake256: bool, input: &[u8], output: &mut [u8]) {
    if use_shake256 {
        let mut h = Shake256::default();
        h.update(input);
        h.finalize_xof().read(output);
    } else {
        let mut h = Shake128::default();
        h.update(input);
        h.finalize_xof().read(output);
    }
}

/// Compare two u16 slices in constant time.
/// Returns 0 if equal, -1 (0xFF) otherwise.
fn ct_verify(a: &[u16], b: &[u16]) -> i8 {
    let r = a
        .iter()
        .zip(b.iter())
        .fold(0u16, |acc, (&x, &y)| acc | (x ^ y));
    let r_i16 = (-((r >> 1) as i16)) | (-((r & 1) as i16));
    (r_i16 >> 15) as i8
}

/// Select one of two byte slices in constant time.
/// If selector == 0 load r ← a; if selector == -1 (0xFF) load r ← b.
fn ct_select(r: &mut [u8], a: &[u8], b: &[u8], selector: i8) {
    let sel = selector as u8;
    for i in 0..r.len() {
        r[i] = ((!sel) & a[i]) | (sel & b[i]);
    }
}

/// FrodoKEM's key generation.
///
/// Outputs:
///   `pk` = seed_A ‖ B           (BYTES_SEED_A + (LOGQ·N·NBAR)/8 bytes)
///   `sk` = s ‖ pk ‖ S ‖ H(pk)  (CRYPTO_BYTES + |pk| + 2·N·NBAR + BYTES_PKHASH bytes)
pub fn keypair(pk: &mut [u8], sk: &mut [u8], params: &Params, rng: &mut AesCtrDrbg) {
    let n = params.n;
    let nbar = params.nbar;

    let sk_offset_s = 0;
    let sk_offset_pk = params.crypto_bytes;
    let sk_offset_s_mat = params.crypto_bytes + params.crypto_publickeybytes;
    let sk_offset_pkh = sk_offset_s_mat + 2 * n * nbar;

    let rand_len = params.crypto_bytes + params.bytes_seed_se + params.bytes_seed_a;
    let mut randomness = vec![0u8; rand_len];
    rng.randombytes(&mut randomness);

    // pk_seedA = shake(randomness_z, bytes_seed_a)
    let randomness_z = &randomness[params.crypto_bytes + params.bytes_seed_se..].to_vec();
    shake_xof(
        params.use_shake256,
        randomness_z,
        &mut pk[0..params.bytes_seed_a],
    );

    // Generate S and E via shake(0x5F || seedSE)
    let mut shake_input = vec![0u8; 1 + params.bytes_seed_se];
    shake_input[0] = 0x5F;
    shake_input[1..].copy_from_slice(
        &randomness[params.crypto_bytes..params.crypto_bytes + params.bytes_seed_se],
    );

    let se_len = 2 * n * nbar * 2; // bytes for 2*N*NBAR u16 values
    let mut se_buf = vec![0u8; se_len];
    shake_xof(params.use_shake256, &shake_input, &mut se_buf);

    let mut se: Vec<u16> = se_buf
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();

    frodo_sample_n(&mut se[0..n * nbar], params.cdf_table);
    frodo_sample_n(&mut se[n * nbar..2 * n * nbar], params.cdf_table);

    let (s_vals, e_vals) = se.split_at(n * nbar);
    let s_vals = s_vals.to_vec();
    let e_vals = e_vals.to_vec();

    let mut b = vec![0u16; n * nbar];
    let seed_a = pk[0..params.bytes_seed_a].to_vec();
    mul_add_as_plus_e(&mut b, &s_vals, &e_vals, &seed_a, params);

    frodo_pack(&mut pk[params.bytes_seed_a..], &b, params.logq);

    sk[sk_offset_s..sk_offset_pk].copy_from_slice(&randomness[0..params.crypto_bytes]);
    sk[sk_offset_pk..sk_offset_s_mat].copy_from_slice(pk);

    // Store S as LE16 (only N*NBAR elements)
    for (i, &val) in s_vals.iter().enumerate() {
        let le = val.to_le_bytes();
        sk[sk_offset_s_mat + i * 2] = le[0];
        sk[sk_offset_s_mat + i * 2 + 1] = le[1];
    }

    // pk hash
    let mut pkh = vec![0u8; params.bytes_pkhash];
    shake_xof(params.use_shake256, pk, &mut pkh);
    sk[sk_offset_pkh..sk_offset_pkh + params.bytes_pkhash].copy_from_slice(&pkh);
}

/// FrodoKEM's key encapsulation.
///
/// Input:   `pk` = seed_A ‖ B
/// Outputs: `ct` = C1 ‖ C2 ‖ salt  ((LOGQ·N·NBAR)/8 + (LOGQ·NBAR·NBAR)/8 + BYTES_SALT bytes)
///          `ss`                    (CRYPTO_BYTES bytes)
pub fn encaps(ct: &mut [u8], ss: &mut [u8], pk: &[u8], params: &Params, rng: &mut AesCtrDrbg) {
    let n = params.n;
    let nbar = params.nbar;

    let c1_bytes = params.logq * n * nbar / 8;
    let c2_bytes = params.logq * nbar * nbar / 8;

    // G2in = pkh || mu || salt
    let g2in_len = params.bytes_pkhash + params.bytes_mu + params.bytes_salt;
    let mut g2in = vec![0u8; g2in_len];
    // pkh
    shake_xof(params.use_shake256, pk, &mut g2in[0..params.bytes_pkhash]);
    // mu and salt
    rng.randombytes(
        &mut g2in[params.bytes_pkhash..params.bytes_pkhash + params.bytes_mu + params.bytes_salt],
    );

    // G2out = seedSE || k
    let mut g2out = vec![0u8; params.bytes_seed_se + params.crypto_bytes];
    shake_xof(params.use_shake256, &g2in, &mut g2out);

    let seed_se = g2out[0..params.bytes_seed_se].to_vec();
    let k = g2out[params.bytes_seed_se..].to_vec();

    // Generate Sp, Ep, Epp
    let mut shake_input = vec![0u8; 1 + params.bytes_seed_se];
    shake_input[0] = 0x96;
    shake_input[1..].copy_from_slice(&seed_se);

    let sp_len = (2 * n + nbar) * nbar;
    let mut sp_buf = vec![0u8; sp_len * 2];
    shake_xof(params.use_shake256, &shake_input, &mut sp_buf);

    let mut sp_all: Vec<u16> = sp_buf
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();

    frodo_sample_n(&mut sp_all[0..n * nbar], params.cdf_table); // Sp
    frodo_sample_n(&mut sp_all[n * nbar..2 * n * nbar], params.cdf_table); // Ep
    frodo_sample_n(&mut sp_all[2 * n * nbar..sp_len], params.cdf_table); // Epp

    let sp = sp_all[0..n * nbar].to_vec();
    let ep = sp_all[n * nbar..2 * n * nbar].to_vec();
    let epp = sp_all[2 * n * nbar..sp_len].to_vec();

    // Bp = Sp*A + Ep
    let seed_a = &pk[0..params.bytes_seed_a];
    let mut bp = vec![0u16; n * nbar];
    mul_add_sa_plus_e(&mut bp, &sp, &ep, seed_a, params);
    frodo_pack(&mut ct[0..c1_bytes], &bp, params.logq);

    // B = unpack(pk_b)
    let mut b_mat = vec![0u16; n * nbar];
    frodo_unpack(&mut b_mat, &pk[params.bytes_seed_a..], params.logq);

    // V = Sp*B + Epp
    let mut v = vec![0u16; nbar * nbar];
    mul_add_sb_plus_e(&mut v, &b_mat, &sp, &epp, n, nbar, params.logq);

    // C = V + encode(mu)
    let mu = &g2in[params.bytes_pkhash..params.bytes_pkhash + params.bytes_mu];
    let mut enc_mu = vec![0u16; nbar * nbar];
    frodo_key_encode(&mut enc_mu, mu, params);

    let mut c = vec![0u16; nbar * nbar];
    frodo_add(&mut c, &v, &enc_mu, params.logq);
    frodo_pack(&mut ct[c1_bytes..c1_bytes + c2_bytes], &c, params.logq);

    // Append salt
    if params.bytes_salt > 0 {
        let salt = &g2in[params.bytes_pkhash + params.bytes_mu..];
        let salt_off = params.crypto_ciphertextbytes - params.bytes_salt;
        ct[salt_off..salt_off + params.bytes_salt].copy_from_slice(salt);
    }

    // ss = shake(ct || k)
    let mut fin = vec![0u8; params.crypto_ciphertextbytes + params.crypto_bytes];
    fin[0..params.crypto_ciphertextbytes].copy_from_slice(&ct[0..params.crypto_ciphertextbytes]);
    fin[params.crypto_ciphertextbytes..].copy_from_slice(&k);
    shake_xof(params.use_shake256, &fin, ss);
}

/// FrodoKEM's key decapsulation.
///
/// Inputs:  `ct` = C1 ‖ C2 ‖ salt
///          `sk` = s ‖ pk ‖ S ‖ H(pk)
/// Output:  `ss` (CRYPTO_BYTES bytes)
///
/// Implicitly rejects (outputs a pseudorandom ss derived from s rather than
/// the encapsulator's k) if the ciphertext does not verify — constant-time.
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

    // Load S from sk (LE16)
    let s_mat: Vec<u16> = sk_s_mat_bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();

    // Bp = unpack(ct_c1)
    let mut bp = vec![0u16; n * nbar];
    frodo_unpack(&mut bp, &ct[0..c1_bytes], params.logq);

    // C = unpack(ct_c2)
    let mut c_mat = vec![0u16; nbar * nbar];
    frodo_unpack(&mut c_mat, &ct[c1_bytes..c1_bytes + c2_bytes], params.logq);

    // W = C - Bp*S
    let mut bps = vec![0u16; nbar * nbar];
    mul_bs(&mut bps, &bp, &s_mat, n, nbar, params.logq);
    let mut w = vec![0u16; nbar * nbar];
    frodo_sub(&mut w, &c_mat, &bps, params.logq);

    // muprime = key_decode(W)
    let mut muprime = vec![0u8; params.bytes_mu];
    frodo_key_decode(&mut muprime, &w, params);

    // G2in = pkh || muprime || salt
    let salt = if params.bytes_salt > 0 {
        ct[params.crypto_ciphertextbytes - params.bytes_salt..params.crypto_ciphertextbytes]
            .to_vec()
    } else {
        vec![]
    };

    let g2in_len = params.bytes_pkhash + params.bytes_mu + params.bytes_salt;
    let mut g2in = vec![0u8; g2in_len];
    g2in[0..params.bytes_pkhash].copy_from_slice(sk_pkh);
    g2in[params.bytes_pkhash..params.bytes_pkhash + params.bytes_mu].copy_from_slice(&muprime);
    if params.bytes_salt > 0 {
        g2in[params.bytes_pkhash + params.bytes_mu..].copy_from_slice(&salt);
    }

    let mut g2out = vec![0u8; params.bytes_seed_se + params.crypto_bytes];
    shake_xof(params.use_shake256, &g2in, &mut g2out);

    let seed_se_prime = g2out[0..params.bytes_seed_se].to_vec();
    let kprime = g2out[params.bytes_seed_se..].to_vec();

    // Regenerate Sp, Ep, Epp
    let mut shake_input = vec![0u8; 1 + params.bytes_seed_se];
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

    // BBp = Sp*A + Ep
    let mut bbp = vec![0u16; n * nbar];
    mul_add_sa_plus_e(&mut bbp, &sp, &ep, pk_seed_a, params);
    let q_mask = ((1u32 << params.logq) - 1) as u16;
    for x in bbp.iter_mut() {
        *x &= q_mask;
    }

    // B = unpack(pk_b)
    let mut b_mat = vec![0u16; n * nbar];
    frodo_unpack(&mut b_mat, pk_b, params.logq);

    // W2 = Sp*B + Epp
    let mut w2 = vec![0u16; nbar * nbar];
    mul_add_sb_plus_e(&mut w2, &b_mat, &sp, &epp, n, nbar, params.logq);

    // CC = W2 + encode(muprime)
    let mut enc_mu = vec![0u16; nbar * nbar];
    frodo_key_encode(&mut enc_mu, &muprime, params);
    let mut cc = vec![0u16; nbar * nbar];
    frodo_add(&mut cc, &w2, &enc_mu, params.logq);

    // selector
    let selector = ct_verify(&bp, &bbp) | ct_verify(&c_mat, &cc);

    // fin_k = select(kprime, sk_s, selector)
    let mut fin_k = vec![0u8; params.crypto_bytes];
    ct_select(&mut fin_k, &kprime, sk_s, selector);

    let mut fin = vec![0u8; params.crypto_ciphertextbytes + params.crypto_bytes];
    fin[0..params.crypto_ciphertextbytes].copy_from_slice(&ct[0..params.crypto_ciphertextbytes]);
    fin[params.crypto_ciphertextbytes..].copy_from_slice(&fin_k);
    shake_xof(params.use_shake256, &fin, ss);
}
