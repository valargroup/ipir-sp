use crate::{backend::validate_power_of_two, FirstDimKernel, KernelError};
use rayon::prelude::*;
#[cfg(target_arch = "x86_64")]
use spiral_rs::arith::barrett_reduction_u128;

/// AVX512 first-dimension kernel specialized for `u16` database columns.
///
/// For odd-modulus RLWE queries (`multiply_query`), this mirrors YPIR's
/// split-limb pass with delayed Barrett reduction controlled by `chunk_rows`.
/// For power-of-two moduli (`try_multiply_power_of_two`), it dispatches to
/// AVX-512 VNNI (for `q <= 2^56`), AVX-512DQ, or AVX-512F without `chunk_rows`
/// delay windows, and falls back to [`crate::ChunkedSplitKernel`] when AVX-512F
/// is unavailable. Call [`Self::is_supported`] before calling `multiply_query`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct U16Avx512Kernel {
    /// Rows per delayed-reduction window. Rounded down to a multiple of eight
    /// for the vector body; any tail rows are handled scalarly.
    pub chunk_rows: usize,
}

impl Default for U16Avx512Kernel {
    fn default() -> Self {
        Self {
            chunk_rows: crate::chunked::DEFAULT_CHUNK_ROWS,
        }
    }
}

impl U16Avx512Kernel {
    #[must_use]
    pub const fn new(chunk_rows: usize) -> Self {
        Self { chunk_rows }
    }

    /// Return whether this process can execute the AVX512 implementation.
    #[must_use]
    pub fn is_supported() -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            std::is_x86_feature_detected!("avx512f")
        }

        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    }
}

impl FirstDimKernel<u16> for U16Avx512Kernel {
    fn try_multiply_power_of_two(
        &self,
        q: u64,
        db: &[u16],
        rows: usize,
        cols: usize,
        query: &[u64],
        out: &mut [u64],
    ) -> Result<(), KernelError> {
        validate_power_of_two(q, db.len(), rows, cols, query, out)?;
        if !Self::is_supported() {
            return crate::ChunkedSplitKernel::default()
                .try_multiply_power_of_two(q, db, rows, cols, query, out);
        }

        let mask = q - 1;

        #[cfg(target_arch = "x86_64")]
        {
            // Query coefficients are server-visible LWE ciphertexts; skipping
            // shared zero low byte planes reveals no client secret.
            if q <= (1u64 << 56)
                && std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512vnni")
                && std::is_x86_feature_detected!("avx512bw")
                && std::is_x86_feature_detected!("avx512dq")
            {
                let (digits, kept_limbs, skip) = byte_digits_flat(query, q);
                let base = 8 * skip as u32;
                let q_bits = q.trailing_zeros();
                out.par_iter_mut()
                    .zip(db.par_chunks_exact(rows))
                    .for_each(|(dst, col)| {
                        // SAFETY: AVX-512F/DQ/BW/VNNI verified above; slices have equal length `rows`.
                        let sum = unsafe {
                            match kept_limbs {
                                1 => u16_dot_vnni::<1>(col, query, &digits, base, q_bits),
                                2 => u16_dot_vnni::<2>(col, query, &digits, base, q_bits),
                                3 => u16_dot_vnni::<3>(col, query, &digits, base, q_bits),
                                4 => u16_dot_vnni::<4>(col, query, &digits, base, q_bits),
                                5 => u16_dot_vnni::<5>(col, query, &digits, base, q_bits),
                                6 => u16_dot_vnni::<6>(col, query, &digits, base, q_bits),
                                7 => u16_dot_vnni::<7>(col, query, &digits, base, q_bits),
                                _ => unreachable!("validated radix-256 limb count"),
                            }
                        };
                        *dst = sum & mask;
                    });
                return Ok(());
            }

            if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512dq")
            {
                out.par_iter_mut()
                    .zip(db.par_chunks_exact(rows))
                    .for_each(|(dst, col)| {
                        // SAFETY: AVX-512F/DQ verified above; slices have equal length `rows`.
                        *dst = unsafe { u16_dot_avx512dq(col, query) } & mask;
                    });
                return Ok(());
            }

            out.par_iter_mut()
                .zip(db.par_chunks_exact(rows))
                .for_each(|(dst, col)| {
                    // SAFETY: AVX-512F verified above; slices have equal length `rows`.
                    *dst = unsafe { u16_dot_avx512f(col, query) } & mask;
                });
            Ok(())
        }

        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = mask;
            unreachable!("U16Avx512Kernel::is_supported() is always false off x86_64");
        }
    }

    fn multiply_query(
        &self,
        rlwe: &inspiring::RlweParams,
        db: &[u16],
        rows_padded: usize,
        cols: usize,
        query: &[u64],
        element_max: u64,
        out: &mut [u64],
    ) {
        assert_eq!(query.len(), rows_padded, "query length must match rows");
        assert_eq!(db.len(), rows_padded * cols, "database shape mismatch");
        assert_eq!(out.len(), cols, "output length must match cols");
        assert!(
            Self::is_supported(),
            "U16Avx512Kernel requires AVX512F CPU support"
        );

        // The delayed-reduction accumulators are `u64`, so the window has to
        // respect the plaintext bound exactly as the portable kernel does. This
        // clamp was previously missing here and the kernel was correct only
        // because production plaintexts happen to be 14-bit.
        let safe_rows = crate::chunked::max_safe_chunk_rows_for(element_max);
        // The vector body needs at least one eight-row step, and `.max(8)`
        // below would override the overflow clamp if the safe window were ever
        // narrower than that. It cannot be for `u16` elements (the bound is
        // 65,536 at `u16::MAX`), but that is what this assertion pins.
        assert!(
            safe_rows >= 8,
            "delayed-reduction window {safe_rows} is narrower than one vector step"
        );
        let chunk_rows = self.chunk_rows.min(safe_rows).min(rows_padded).max(8);
        let band_cols = crate::band_cols::<u16>(rows_padded, cols);

        // Column bands are disjoint and contiguous in a column-major database,
        // so each task owns its own database stripe and output slice outright.
        out[..cols]
            .par_chunks_mut(band_cols)
            .zip(db[..cols * rows_padded].par_chunks(band_cols * rows_padded))
            .for_each(|(out_band, db_band)| {
                // SAFETY: CPU support is checked above, and every slice/shape
                // has been validated; each band is `out_band.len()` whole
                // columns of `rows_padded` elements. The implementation uses
                // unaligned vector loads/stores.
                unsafe {
                    multiply_query_avx512_u16(
                        rlwe,
                        db_band,
                        rows_padded,
                        out_band.len(),
                        query,
                        out_band,
                        chunk_rows,
                    );
                }
            });
    }
}

#[cfg(target_arch = "x86_64")]
const VNNI_WINDOW_ROWS: usize = 65536;
#[cfg(target_arch = "x86_64")]
const _: () = assert!(VNNI_WINDOW_ROWS as i64 * 255 * 128 <= i32::MAX as i64);

/// Signed radix-256 digits in a single flat buffer `[kept_limbs * words.len()]`,
/// pre-skipping shared all-zero low byte planes before allocating.
#[cfg(target_arch = "x86_64")]
fn byte_digits_flat(words: &[u64], q: u64) -> (Vec<i8>, usize, usize) {
    let limbs = (q.trailing_zeros() as usize).div_ceil(8);
    let or_all = words.iter().fold(0u64, |acc, &x| acc | x);
    let skip = ((or_all.trailing_zeros() as usize) / 8).min(limbs - 1);
    let kept = limbs - skip;
    let n = words.len();
    let mut digits = vec![0i8; kept * n];
    for (i, &word) in words.iter().enumerate() {
        let mut x = word >> (8 * skip);
        for j in 0..kept {
            digits[j * n + i] = x as u8 as i8;
            x = (x + 128) >> 8;
        }
    }
    (digits, kept, skip)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512dq,avx512bw,avx512vnni")]
unsafe fn u16_dot_vnni<const L: usize>(
    a: &[u16],
    b: &[u64],
    digits: &[i8],
    base: u32,
    q_bits: u32,
) -> u64 {
    use std::arch::x86_64::{
        _mm512_castsi256_si512, _mm512_cvtepi16_epi8, _mm512_dpbusd_epi32, _mm512_inserti64x4,
        _mm512_loadu_si512, _mm512_reduce_add_epi32, _mm512_setzero_si512, _mm512_srli_epi16,
    };

    let n = a.len();
    let end = n / 64 * 64;
    let mut result = 0u64;
    // Each window sums at most VNNI_WINDOW_ROWS * 255 * 128 <= i32::MAX,
    // keeping even the horizontal lane reduction strictly inside signed i32.
    for start in (0..end).step_by(VNNI_WINDOW_ROWS) {
        let stop = (start + VNNI_WINDOW_ROWS).min(end);
        let mut low = [_mm512_setzero_si512(); L];
        let mut high = [_mm512_setzero_si512(); L];
        for i in (start..stop).step_by(64) {
            // SAFETY: whole 64-element groups inside equal-length slices; `digits` has `L * n` entries.
            unsafe {
                let x0 = _mm512_loadu_si512(a.as_ptr().add(i).cast());
                let x1 = _mm512_loadu_si512(a.as_ptr().add(i + 32).cast());
                let lo = _mm512_inserti64x4::<1>(
                    _mm512_castsi256_si512(_mm512_cvtepi16_epi8(x0)),
                    _mm512_cvtepi16_epi8(x1),
                );
                let hi = _mm512_inserti64x4::<1>(
                    _mm512_castsi256_si512(_mm512_cvtepi16_epi8(_mm512_srli_epi16::<8>(x0))),
                    _mm512_cvtepi16_epi8(_mm512_srli_epi16::<8>(x1)),
                );
                for j in 0..L {
                    let y = _mm512_loadu_si512(digits.as_ptr().add(j * n + i).cast());
                    low[j] = _mm512_dpbusd_epi32(low[j], lo, y);
                    if base + 8 * j as u32 + 8 < q_bits {
                        high[j] = _mm512_dpbusd_epi32(high[j], hi, y);
                    }
                }
            }
        }
        for j in 0..L {
            let l = _mm512_reduce_add_epi32(low[j]) as i64 as u64;
            let shift = base + 8 * j as u32;
            result = result.wrapping_add(l.wrapping_shl(shift));
            if shift + 8 < q_bits {
                let h = _mm512_reduce_add_epi32(high[j]) as i64 as u64;
                result = result.wrapping_add(h.wrapping_shl(shift + 8));
            }
        }
    }
    a[end..].iter().zip(&b[end..]).fold(result, |s, (&x, &y)| {
        s.wrapping_add(u64::from(x).wrapping_mul(y))
    })
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512dq")]
unsafe fn u16_dot_avx512dq(a: &[u16], b: &[u64]) -> u64 {
    use std::arch::x86_64::{
        _mm512_add_epi64, _mm512_cvtepu16_epi64, _mm512_loadu_si512, _mm512_mullo_epi64,
        _mm512_setzero_si512, _mm512_storeu_si512, _mm_loadu_si128,
    };

    let end = a.len() / 32 * 32;
    let mut sums = [_mm512_setzero_si512(); 4];
    for i in (0..end).step_by(32) {
        for (j, sum) in sums.iter_mut().enumerate() {
            // SAFETY: i + 32 <= both slice lengths; loads are unaligned.
            unsafe {
                let x = _mm512_cvtepu16_epi64(_mm_loadu_si128(a.as_ptr().add(i + j * 8).cast()));
                let y = _mm512_loadu_si512(b.as_ptr().add(i + j * 8).cast());
                *sum = _mm512_add_epi64(*sum, _mm512_mullo_epi64(x, y));
            }
        }
    }
    let sum = _mm512_add_epi64(
        _mm512_add_epi64(sums[0], sums[1]),
        _mm512_add_epi64(sums[2], sums[3]),
    );
    let mut words = [0u64; 8];
    // SAFETY: `words` holds exactly one 512-bit vector.
    unsafe {
        _mm512_storeu_si512(words.as_mut_ptr().cast(), sum);
    }
    let tail = a[end..].iter().zip(&b[end..]).fold(0u64, |s, (&x, &y)| {
        s.wrapping_add(u64::from(x).wrapping_mul(y))
    });
    words.into_iter().fold(tail, u64::wrapping_add)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
unsafe fn u16_dot_avx512f(a: &[u16], b: &[u64]) -> u64 {
    use std::arch::x86_64::{
        __m512i, _mm512_add_epi64, _mm512_cvtepu16_epi64, _mm512_loadu_si512, _mm512_mul_epu32,
        _mm512_setzero_si512, _mm512_slli_epi64, _mm512_srli_epi64, _mm512_storeu_si512,
        _mm_loadu_si128,
    };

    let end = a.len() / 8 * 8;
    let mut total_lo = _mm512_setzero_si512();
    let mut total_hi = _mm512_setzero_si512();
    for i in (0..end).step_by(8) {
        // SAFETY: i + 8 <= both slice lengths; loads are unaligned.
        unsafe {
            let y = _mm512_loadu_si512(b.as_ptr().add(i).cast::<__m512i>());
            let x = _mm512_cvtepu16_epi64(_mm_loadu_si128(a.as_ptr().add(i).cast()));
            total_lo = _mm512_add_epi64(total_lo, _mm512_mul_epu32(y, x));
            total_hi = _mm512_add_epi64(total_hi, _mm512_mul_epu32(_mm512_srli_epi64::<32>(y), x));
        }
    }
    let combined = _mm512_add_epi64(total_lo, _mm512_slli_epi64::<32>(total_hi));
    let mut words = [0u64; 8];
    // SAFETY: `words` holds exactly one 512-bit vector.
    unsafe {
        _mm512_storeu_si512(words.as_mut_ptr().cast(), combined);
    }
    let tail = a[end..].iter().zip(&b[end..]).fold(0u64, |s, (&x, &y)| {
        s.wrapping_add(u64::from(x).wrapping_mul(y))
    });
    words.into_iter().fold(tail, u64::wrapping_add)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
unsafe fn multiply_query_avx512_u16(
    rlwe: &inspiring::RlweParams,
    db: &[u16],
    rows_padded: usize,
    cols: usize,
    query: &[u64],
    out: &mut [u64],
    chunk_rows: usize,
) {
    use std::arch::x86_64::{
        __m512i, _mm512_add_epi64, _mm512_cvtepu16_epi64, _mm512_loadu_si512, _mm512_mul_epu32,
        _mm512_setzero_si512, _mm512_srli_epi64, _mm512_storeu_si512, _mm_loadu_si128,
    };

    out.fill(0);

    let vector_rows = 8;
    let chunk_rows = chunk_rows.max(vector_rows);
    let chunk_rows = chunk_rows - (chunk_rows % vector_rows);
    let chunk_rows = chunk_rows.max(vector_rows);

    let mut row_start = 0;
    while row_start < rows_padded {
        let row_end = (row_start + chunk_rows).min(rows_padded);
        let vector_end = row_start + ((row_end - row_start) / vector_rows) * vector_rows;

        for (col, out_col) in out.iter_mut().enumerate().take(cols) {
            let col_offset = col * rows_padded;
            let mut total_lo = _mm512_setzero_si512();
            let mut total_hi = _mm512_setzero_si512();

            let mut row = row_start;
            while row < vector_end {
                let query_vec =
                    unsafe { _mm512_loadu_si512(query.as_ptr().add(row).cast::<__m512i>()) };
                let db_chunk = unsafe { _mm_loadu_si128(db.as_ptr().add(col_offset + row).cast()) };
                let db_vec = _mm512_cvtepu16_epi64(db_chunk);

                total_lo = _mm512_add_epi64(total_lo, _mm512_mul_epu32(query_vec, db_vec));
                total_hi = _mm512_add_epi64(
                    total_hi,
                    _mm512_mul_epu32(_mm512_srli_epi64(query_vec, 32), db_vec),
                );

                row += vector_rows;
            }

            let mut values_lo = [0u64; 8];
            let mut values_hi = [0u64; 8];
            unsafe {
                _mm512_storeu_si512(values_lo.as_mut_ptr().cast::<__m512i>(), total_lo);
                _mm512_storeu_si512(values_hi.as_mut_ptr().cast::<__m512i>(), total_hi);
            }

            let mut res_lo = values_lo.iter().copied().sum::<u64>();
            let mut res_hi = values_hi.iter().copied().sum::<u64>();

            for row in vector_end..row_end {
                let query_val = query[row];
                let db_val = u64::from(db[col_offset + row]);
                res_lo += u64::from(query_val as u32) * db_val;
                res_hi += (query_val >> 32) * db_val;
            }

            let chunk_sum = u128::from(res_lo) + (u128::from(res_hi) << 32);
            let chunk_reduced = barrett_reduction_u128(&rlwe.spiral, chunk_sum);
            *out_col = add_mod(*out_col, chunk_reduced, rlwe.q);
        }

        row_start = row_end;
    }
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn multiply_query_avx512_u16(
    _rlwe: &inspiring::RlweParams,
    _db: &[u16],
    _rows_padded: usize,
    _cols: usize,
    _query: &[u64],
    _out: &mut [u64],
    _chunk_rows: usize,
) {
    unreachable!("U16Avx512Kernel is only available on x86_64");
}

#[cfg(target_arch = "x86_64")]
fn add_mod(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    debug_assert!(lhs < modulus);
    debug_assert!(rhs < modulus);

    let sum = u128::from(lhs) + u128::from(rhs);
    let modulus = u128::from(modulus);
    if sum >= modulus {
        (sum - modulus) as u64
    } else {
        sum as u64
    }
}

#[cfg(test)]
mod tests {
    use super::U16Avx512Kernel;
    use crate::{ChunkedSplitKernel, FirstDimKernel};
    use inspiring::{GadgetParams, RlweParams};
    use rand_chacha::rand_core::{RngCore, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    const PRODUCTION_Q: u64 = 72_057_594_037_641_217;

    fn production_like_rlwe() -> RlweParams {
        RlweParams::new(
            2048,
            PRODUCTION_Q,
            1 << 14,
            6.4,
            GadgetParams {
                bits_per: 19,
                ell: 3,
            },
        )
        .expect("valid production-like params")
    }

    #[test]
    fn avx512_u16_matches_chunked_when_supported() {
        if !U16Avx512Kernel::is_supported() {
            return;
        }

        let rlwe = production_like_rlwe();
        let rows = 129;
        let cols = 5;
        let mut rng = ChaCha20Rng::seed_from_u64(0x4156_5835_3132);
        let db: Vec<u16> = (0..rows * cols)
            .map(|_| (rng.next_u64() % (1 << 14)) as u16)
            .collect();
        let element_max = db.iter().map(|value| u64::from(*value)).max().unwrap_or(0);
        let query: Vec<_> = (0..rows).map(|_| rng.next_u64() % rlwe.q).collect();
        let mut chunked = vec![0u64; cols];
        let mut avx512 = vec![rlwe.q - 1; cols];

        ChunkedSplitKernel::new(16).multiply_query(
            &rlwe,
            &db,
            rows,
            cols,
            &query,
            element_max,
            &mut chunked,
        );
        U16Avx512Kernel::new(16).multiply_query(
            &rlwe,
            &db,
            rows,
            cols,
            &query,
            element_max,
            &mut avx512,
        );

        assert_eq!(avx512, chunked);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn direct_power_of_two_helpers_match_u128_oracle() {
        let rows_cases = [1usize, 7, 8, 31, 32, 63, 64, 65, 257];
        for rows in rows_cases {
            let col: Vec<u16> = (0..rows).map(|i| (i * 257 + 65535) as u16).collect();
            for q_bits in [1u32, 8, 16, 24, 32, 48, 54, 56, 63] {
                let q = 1u64 << q_bits;
                let mask = q - 1;
                for shift in [0u32, 10, 26] {
                    let query: Vec<u64> = (0..rows)
                        .map(|i| {
                            if shift >= q_bits {
                                0
                            } else {
                                ((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) << shift) & mask
                            }
                        })
                        .collect();
                    let expected = (col
                        .iter()
                        .zip(&query)
                        .map(|(&a, &b)| u128::from(a) * u128::from(b))
                        .sum::<u128>()
                        % u128::from(q)) as u64;

                    if std::is_x86_feature_detected!("avx512f") {
                        // SAFETY: avx512f checked; equal-length slices.
                        let got = unsafe { super::u16_dot_avx512f(&col, &query) } & mask;
                        assert_eq!(got, expected, "avx512f rows={rows} q_bits={q_bits}");
                    }
                    if std::is_x86_feature_detected!("avx512f")
                        && std::is_x86_feature_detected!("avx512dq")
                    {
                        // SAFETY: avx512f+dq checked; equal-length slices.
                        let got = unsafe { super::u16_dot_avx512dq(&col, &query) } & mask;
                        assert_eq!(got, expected, "avx512dq rows={rows} q_bits={q_bits}");
                    }
                    if q_bits <= 56
                        && std::is_x86_feature_detected!("avx512f")
                        && std::is_x86_feature_detected!("avx512dq")
                        && std::is_x86_feature_detected!("avx512bw")
                        && std::is_x86_feature_detected!("avx512vnni")
                    {
                        let (digits, kept, skip) = super::byte_digits_flat(&query, q);
                        let base = 8 * skip as u32;
                        // SAFETY: VNNI features checked; equal-length slices and flat digits.
                        let got = unsafe {
                            match kept {
                                1 => super::u16_dot_vnni::<1>(&col, &query, &digits, base, q_bits),
                                2 => super::u16_dot_vnni::<2>(&col, &query, &digits, base, q_bits),
                                3 => super::u16_dot_vnni::<3>(&col, &query, &digits, base, q_bits),
                                4 => super::u16_dot_vnni::<4>(&col, &query, &digits, base, q_bits),
                                5 => super::u16_dot_vnni::<5>(&col, &query, &digits, base, q_bits),
                                6 => super::u16_dot_vnni::<6>(&col, &query, &digits, base, q_bits),
                                7 => super::u16_dot_vnni::<7>(&col, &query, &digits, base, q_bits),
                                _ => unreachable!(),
                            }
                        } & mask;
                        assert_eq!(got, expected, "vnni rows={rows} q_bits={q_bits}");
                    }
                }
            }
        }
    }
}
