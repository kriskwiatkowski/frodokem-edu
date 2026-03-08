// FrodoKEM: Learning with Errors Key Encapsulation
//
// Abstract: matrix arithmetic functions used by the KEM.
//           Provides two methods for generating the public matrix A on-the-fly
//           (AES-128 ECB or SHAKE-128) and the four multiply-accumulate
//           operations needed by keygen, encaps, and decaps.

use crate::params::Params;
use aes::Aes128;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use sha3::{
    Shake128,
    digest::{ExtendableOutput, Update, XofReader},
};

// ── Matrix A generation ──────────────────────────────────────────────────────

/// Generate the N×N public matrix A using AES-128 ECB (the "AES" variant).
///
/// Each 8-column stripe of row i is seeded by placing LE16(i) at byte 0
/// and LE16(j) at byte 2 of a 16-byte block (all other bytes are 0), then
/// encrypting the whole N×N·2-byte buffer in-place with key = seed_A.
/// This matches the reference C implementation in frodo_macrify_reference.c.
pub fn gen_a_aes(seed_a: &[u8], n: usize) -> Vec<u16> {
    let stripe_step = 8usize;
    // Allocate buffer as u16 LE values (2 bytes each)
    let mut a_bytes = vec![0u8; n * n * 2];

    // Fill with row/col indices in LE
    for i in 0..n {
        for j in (0..n).step_by(stripe_step) {
            let row_le = (i as u16).to_le_bytes();
            let col_le = (j as u16).to_le_bytes();
            let base = (i * n + j) * 2;
            a_bytes[base] = row_le[0];
            a_bytes[base + 1] = row_le[1];
            a_bytes[base + 2] = col_le[0];
            a_bytes[base + 3] = col_le[1];
        }
    }

    // AES-128 ECB encrypt in-place, 16-byte blocks
    let key_arr: [u8; 16] = seed_a[..16].try_into().unwrap();
    let cipher = Aes128::new(GenericArray::from_slice(&key_arr));
    for chunk in a_bytes.chunks_exact_mut(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
    }

    // Convert LE bytes back to u16
    a_bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect()
}

/// Generate the N×N public matrix A using SHAKE-128 (the "SHAKE" variant).
///
/// Row i is generated as:
///   A[i, 0..N] = SHAKE-128(LE16(i) || seed_A)[0 .. 2·N]
/// The two-byte little-endian row index is prepended to seed_A before hashing.
/// Note: matrix A always uses SHAKE-128 regardless of whether the KEM uses
/// SHAKE-128 or SHAKE-256 for other operations.
pub fn gen_a_shake(seed_a: &[u8], n: usize) -> Vec<u16> {
    let mut a = vec![0u16; n * n];
    let mut seed_sep = vec![0u8; 2 + seed_a.len()];
    seed_sep[2..].copy_from_slice(seed_a);

    for i in 0..n {
        let i_le = (i as u16).to_le_bytes();
        seed_sep[0] = i_le[0];
        seed_sep[1] = i_le[1];

        let mut row_bytes = vec![0u8; 2 * n];
        let mut h = Shake128::default();
        h.update(&seed_sep);
        h.finalize_xof().read(&mut row_bytes);

        for j in 0..n {
            a[i * n + j] = u16::from_le_bytes([row_bytes[j * 2], row_bytes[j * 2 + 1]]);
        }
    }
    a
}

fn gen_a(seed_a: &[u8], params: &Params) -> Vec<u16> {
    if params.use_aes_for_a {
        gen_a_aes(seed_a, params.n)
    } else {
        gen_a_shake(seed_a, params.n)
    }
}

// ── Multiply-accumulate operations ──────────────────────────────────────────

/// Generate-and-multiply: generate matrix A (N×N) row-wise, multiply by s
/// on the right.
///
/// Inputs:  s (N×NBAR), e (N×NBAR)  — both use row-major layout s[k·N + j]
/// Output:  out = A·S + E  (N×NBAR), layout out[i·NBAR + k]
///
/// Used in keygen to compute the public matrix B = A·S + E.
pub fn mul_add_as_plus_e(out: &mut [u16], s: &[u16], e: &[u16], seed_a: &[u8], params: &Params) {
    let n = params.n;
    let nbar = params.nbar;
    let a = gen_a(seed_a, params);

    out[..n * nbar].copy_from_slice(&e[..n * nbar]);

    for i in 0..n {
        for k in 0..nbar {
            let mut sum = 0u16;
            for j in 0..n {
                sum = sum.wrapping_add(a[i * n + j].wrapping_mul(s[k * n + j]));
            }
            out[i * nbar + k] = out[i * nbar + k].wrapping_add(sum);
        }
    }
}

/// Generate-and-multiply: generate matrix A (N×N) column-wise, multiply by
/// s' on the left.
///
/// Inputs:  s (NBAR×N), e (NBAR×N)  — layout s[k·N + j]
/// Output:  out = S'·A + E'  (NBAR×N), layout out[k·N + i]
///
/// Used in encaps and decaps to compute Bp = S'·A + E'.
pub fn mul_add_sa_plus_e(out: &mut [u16], s: &[u16], e: &[u16], seed_a: &[u8], params: &Params) {
    let n = params.n;
    let nbar = params.nbar;
    let a = gen_a(seed_a, params);

    out[..nbar * n].copy_from_slice(&e[..nbar * n]);

    for i in 0..n {
        for k in 0..nbar {
            let mut sum = 0u16;
            for j in 0..n {
                sum = sum.wrapping_add(a[j * n + i].wrapping_mul(s[k * n + j]));
            }
            out[k * n + i] = out[k * n + i].wrapping_add(sum);
        }
    }
}

/// Multiply by s on the right: out = B·S  (mod q)
///
/// Inputs:  b (NBAR×N, layout b[i·N + k]),
///          s (N×NBAR stored as NBAR×N, layout s[j·N + k])
/// Output:  out (NBAR×NBAR), layout out[i·NBAR + j]
///
/// Used in decaps to compute W = C − B·S.
pub fn mul_bs(out: &mut [u16], b: &[u16], s: &[u16], n: usize, nbar: usize, logq: usize) {
    let q_mask = ((1u32 << logq) - 1) as u16;
    for i in 0..nbar {
        for j in 0..nbar {
            let mut sum = 0u16;
            for k in 0..n {
                sum = sum.wrapping_add(b[i * n + k].wrapping_mul(s[j * n + k] as i16 as u16));
            }
            out[i * nbar + j] = sum & q_mask;
        }
    }
}

/// Multiply by s on the left and add error: out = S·B + E  (mod q)
///
/// Inputs:  b (N×NBAR, layout b[j·NBAR + i]),
///          s (NBAR×N, layout s[k·N + j]),
///          e (NBAR×NBAR, layout e[k·NBAR + i])
/// Output:  out (NBAR×NBAR), layout out[k·NBAR + i]
///
/// Used in encaps and decaps to compute V = S'·B + E''.
pub fn mul_add_sb_plus_e(
    out: &mut [u16],
    b: &[u16],
    s: &[u16],
    e: &[u16],
    n: usize,
    nbar: usize,
    logq: usize,
) {
    let q_mask = ((1u32 << logq) - 1) as u16;
    for k in 0..nbar {
        for i in 0..nbar {
            out[k * nbar + i] = e[k * nbar + i];
            for j in 0..n {
                out[k * nbar + i] = out[k * nbar + i]
                    .wrapping_add((s[k * n + j] as i16 as u16).wrapping_mul(b[j * nbar + i]));
            }
            out[k * nbar + i] &= q_mask;
        }
    }
}

/// Add two NBAR×NBAR matrices modulo q: out = a + b  (mod q)
pub fn frodo_add(out: &mut [u16], a: &[u16], b: &[u16], logq: usize) {
    let q_mask = ((1u32 << logq) - 1) as u16;
    for i in 0..out.len() {
        out[i] = a[i].wrapping_add(b[i]) & q_mask;
    }
}

/// Subtract two NBAR×NBAR matrices modulo q: out = a − b  (mod q)
pub fn frodo_sub(out: &mut [u16], a: &[u16], b: &[u16], logq: usize) {
    let q_mask = ((1u32 << logq) - 1) as u16;
    for i in 0..out.len() {
        out[i] = a[i].wrapping_sub(b[i]) & q_mask;
    }
}
