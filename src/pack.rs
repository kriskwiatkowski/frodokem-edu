// FrodoKEM: Learning with Errors Key Encapsulation
//
// Abstract: packing/unpacking and key encoding/decoding functions.
//           These are direct ports of frodo_pack, frodo_unpack,
//           frodo_key_encode and frodo_key_decode from util.c.

use crate::params::Params;

/// Pack the input u16 vector into a byte vector, copying `lsb` bits from
/// each input element.
///
/// If `in_vals.len() * lsb / 8 > out.len()`, only `out.len() * 8` bits are
/// copied.  This is the inverse of `frodo_unpack`.
pub fn frodo_pack(out: &mut [u8], in_vals: &[u16], lsb: usize) {
    let outlen = out.len();
    let inlen = in_vals.len();
    for b in out.iter_mut() {
        *b = 0;
    }

    let mut i = 0usize;
    let mut j = 0usize;
    let mut w: u16 = 0;
    let mut bits: usize = 0;

    while i < outlen && (j < inlen || (j == inlen && bits > 0)) {
        let mut b = 0usize;
        while b < 8 {
            let nbits = (8 - b).min(bits);
            let mask: u16 = if nbits == 0 { 0 } else { (1u16 << nbits) - 1 };
            let t = ((w >> bits.saturating_sub(nbits)) & mask) as u8;
            // use u32 to avoid shift-by-8 overflow on u8
            out[i] = out[i].wrapping_add(((t as u32) << (8 - b - nbits)) as u8);
            b += nbits;
            bits = bits.saturating_sub(nbits);
            // w &= !(mask << bits) is "not strictly necessary" per spec

            if bits == 0 {
                if j < inlen {
                    w = in_vals[j];
                    bits = lsb;
                    j += 1;
                } else {
                    break;
                }
            }
        }
        if b == 8 {
            i += 1;
        }
    }
}

/// Unpack the input byte vector into a u16 vector, copying `lsb` bits for
/// each output element.
///
/// `out.len()` must be at least `ceil(in_bytes.len() * 8 / lsb)`.
/// This is the inverse of `frodo_pack`.
pub fn frodo_unpack(out: &mut [u16], in_bytes: &[u8], lsb: usize) {
    let outlen = out.len();
    let inlen = in_bytes.len();
    for v in out.iter_mut() {
        *v = 0;
    }

    let mut i = 0usize;
    let mut j = 0usize;
    let mut w: u8 = 0;
    let mut bits: usize = 0;

    while i < outlen && (j < inlen || (j == inlen && bits > 0)) {
        let mut b = 0usize;
        while b < lsb {
            let nbits = (lsb - b).min(bits);
            let mask: u8 = if nbits == 0 {
                0
            } else if nbits >= 8 {
                0xFF
            } else {
                (1u8 << nbits) - 1
            };
            let t = ((w >> bits.saturating_sub(nbits)) & mask) as u16;
            // use u32 to avoid shift-by-lsb overflow on u16
            out[i] = out[i].wrapping_add(((t as u32) << (lsb - b - nbits)) as u16);
            b += nbits;
            bits = bits.saturating_sub(nbits);

            if bits == 0 {
                if j < inlen {
                    w = in_bytes[j];
                    bits = 8;
                    j += 1;
                } else {
                    break;
                }
            }
        }
        if b == lsb {
            i += 1;
        }
    }
}

/// Encode `params.bytes_mu` bytes of plaintext `in_bytes` into
/// NBAR×NBAR u16 coefficients for use as matrix C = V + encode(mu).
///
/// Each group of `extracted_bits` input bits is placed in the
/// `extracted_bits` most-significant bits of the corresponding modulus
/// position (i.e. shifted left by `logq - extracted_bits`).
pub fn frodo_key_encode(out: &mut [u16], in_bytes: &[u8], params: &Params) {
    let nwords = (params.nbar * params.nbar) / 8;
    let extracted_bits = params.extracted_bits;
    let logq = params.logq;
    let mask = ((1u64 << extracted_bits) - 1) as u64;

    for i in 0..nwords {
        let mut temp: u64 = 0;
        for j in 0..extracted_bits {
            temp |= (in_bytes[i * extracted_bits + j] as u64) << (8 * j);
        }
        for j in 0..8 {
            out[i * 8 + j] = ((temp & mask) << (logq - extracted_bits)) as u16;
            temp >>= extracted_bits;
        }
    }
}

/// Decode NBAR×NBAR u16 coefficients back to `params.bytes_mu` bytes.
///
/// Each coefficient is rounded to the nearest `extracted_bits`-bit value:
///   temp = floor(in[i] · 2^{-logq+extracted_bits} + 0.5)
pub fn frodo_key_decode(out_bytes: &mut [u8], in_vals: &[u16], params: &Params) {
    let nwords = (params.nbar * params.nbar) / 8;
    let extracted_bits = params.extracted_bits;
    let logq = params.logq;
    let maskq: u16 = ((1u32 << logq) - 1) as u16;
    let maskex: u64 = ((1u64 << extracted_bits) - 1) as u64;

    for i in 0..nwords {
        let mut templong: u64 = 0;
        for j in 0..8 {
            let temp = (((in_vals[i * 8 + j] & maskq) as u32
                + (1u32 << (logq - extracted_bits - 1)))
                >> (logq - extracted_bits)) as u64;
            templong |= (temp & maskex) << (extracted_bits * j);
        }
        for j in 0..extracted_bits {
            out_bytes[i * extracted_bits + j] = ((templong >> (8 * j)) & 0xFF) as u8;
        }
    }
}
