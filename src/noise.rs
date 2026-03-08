// FrodoKEM: Learning with Errors Key Encapsulation
//
// Abstract: noise sampling functions.
//           Samples from the discrete Gaussian distribution using its
//           pre-computed CDF table.  The implementation is constant-time:
//           no secret-dependent branches or memory accesses.

/// Fill slice `s` with samples from the noise distribution.
///
/// The distribution is specified by its CDF table.  Each input element
/// is consumed as 16 bits of pseudo-random data:
///   - the LSB selects the sign (Bernoulli ±1 symmetrisation)
///   - the remaining 15 bits are compared against the CDF to obtain the
///     unsigned sample value
///
/// Input: pseudo-random values (2·n bytes) already stored in `s`.
///        The input is overwritten by the output.
pub fn frodo_sample_n(s: &mut [u16], cdf_table: &[u16]) {
    for x in s.iter_mut() {
        let prnd = *x >> 1;    // drop the least significant bit
        let sign = *x & 1;     // pick the least significant bit
        let mut sample: u16 = 0;
        // Constant-time comparison: add 1 if CDF_TABLE[j] < prnd, 0 otherwise.
        // Uses the fact that both CDF_TABLE[j] and prnd fit in 15 bits, so
        // the subtraction underflows (wraps) exactly when CDF_TABLE[j] < prnd,
        // setting the high bit which the >> 15 extracts.
        // No need to compare with the last value (it is always 32767 = 2^15-1).
        for j in 0..cdf_table.len() - 1 {
            sample += cdf_table[j].wrapping_sub(prnd) >> 15;
        }
        // Assuming sign is 0 or 1, flip sample iff sign = 1:
        //   sign=0 → neg_sign=0x0000 → result =  sample
        //   sign=1 → neg_sign=0xFFFF → result = ~sample + 1 = -sample
        let neg_sign = (sign as u16).wrapping_neg();
        *x = (neg_sign ^ sample).wrapping_add(sign);
    }
}

