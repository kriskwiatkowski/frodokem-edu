pub fn frodo_sample_n(s: &mut [u16], cdf_table: &[u16]) {
    for x in s.iter_mut() {
        let prnd = *x >> 1;
        let sign = *x & 1;
        let mut sample: u16 = 0;
        for j in 0..cdf_table.len() - 1 {
            sample += cdf_table[j].wrapping_sub(prnd) >> 15;
        }
        let neg_sign = (sign as u16).wrapping_neg();
        *x = (neg_sign ^ sample).wrapping_add(sign);
    }
}
