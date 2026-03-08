use crate::params::Params;
use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::cipher::generic_array::GenericArray;
use sha3::{Shake128, digest::{Update, ExtendableOutput, XofReader}};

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
    a_bytes.chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect()
}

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

/// B = A*S^T + E  (N×NBAR output)
/// s layout: s[k*n + j], k in 0..nbar, j in 0..n
/// e layout: e[i*nbar + k], i in 0..n, k in 0..nbar
/// out layout: out[i*nbar + k]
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

/// Bp = S*A + E  (NBAR×N output)
/// s layout: s[k*n + j], k in 0..nbar, j in 0..n
/// e layout: e[k*n + i], k in 0..nbar, i in 0..n
/// out layout: out[k*n + i]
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

/// W = B*S^T  (NBAR×NBAR output)
/// b layout: b[i*n + k], i in 0..nbar, k in 0..n
/// s layout: s[j*n + k], j in 0..nbar, k in 0..n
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

/// V = S*B + E  (NBAR×NBAR output)
/// s layout: s[k*n + j], k in 0..nbar, j in 0..n
/// b layout: b[j*nbar + i], j in 0..n, i in 0..nbar
/// e layout: e[k*nbar + i], k in 0..nbar, i in 0..nbar
pub fn mul_add_sb_plus_e(out: &mut [u16], b: &[u16], s: &[u16], e: &[u16], n: usize, nbar: usize, logq: usize) {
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

pub fn frodo_add(out: &mut [u16], a: &[u16], b: &[u16], logq: usize) {
    let q_mask = ((1u32 << logq) - 1) as u16;
    for i in 0..out.len() {
        out[i] = a[i].wrapping_add(b[i]) & q_mask;
    }
}

pub fn frodo_sub(out: &mut [u16], a: &[u16], b: &[u16], logq: usize) {
    let q_mask = ((1u32 << logq) - 1) as u16;
    for i in 0..out.len() {
        out[i] = a[i].wrapping_sub(b[i]) & q_mask;
    }
}
