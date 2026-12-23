use crate::{backend::validate_power_of_two, FirstDimKernel, KernelError, ToU64};
use rayon::prelude::*;
use spiral_rs::arith::barrett_reduction_u128;

/// Minimum database bytes handed to one rayon task.
///
/// Column bands are sized so each task streams a contiguous multi-megabyte
/// stripe. Splitting finer would trade DRAM bandwidth — the actual ceiling for
/// this kernel — for scheduling overhead.
pub const MIN_BAND_BYTES: usize = 1 << 21;

/// Default delayed-reduction window for the portable split kernel.
///
/// This is a requested maximum; `multiply_query` clamps it to the number of
/// rows and to what the database's element bound allows. At the deployed shape
/// (28,672 rows of 14-bit plaintexts) both clamps land above the row count, so
/// a column is swept in a single pass.
///
/// The value is chosen for the production IPIR-SP shape where query
/// coefficients are below a 56-bit modulus and database elements are 14-bit
/// plaintext values. For wider database scalar types, [`ChunkedSplitKernel`]
/// automatically clamps the effective window to a type-safe value.
pub const DEFAULT_CHUNK_ROWS: usize = 1 << 16;

/// Portable YPIR-style first-dimension kernel.
///
/// For odd-modulus RLWE queries (`multiply_query`), this kernel splits each
/// `u64` query coefficient into low/high 32-bit limbs, sweeps row chunks of up
/// to `chunk_rows`, and performs one Barrett reduction per chunk. For
/// power-of-two moduli (`try_multiply_power_of_two`), `chunk_rows` is unused:
/// wrapping arithmetic is exact modulo `2^k` and evaluates columns in parallel
/// with rayon, using a 32-bit wrapping path when shifted queries fit in 32
/// bits of precision.
///
/// The implementation is safe Rust and uses no architecture intrinsics. Column
/// bands are evaluated in parallel with rayon: the database is column-major, so
/// a band is a contiguous, disjoint slice writing a disjoint output slice, and
/// no reduction or synchronization is needed. For `u8`, `u16`, and `u32`
/// databases it uses the chunked split-accumulation path. For element types
/// whose maximum value would make one limb product overflow `u64` (currently
/// `u64`), it conservatively falls back to the scalar reference algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkedSplitKernel {
    /// Rows per delayed-reduction window.
    ///
    /// This is a requested maximum, not a guarantee. The kernel clamps it to the
    /// number of rows and to the largest value that cannot overflow the
    /// low/high `u64` limb accumulators for `T::MAX_VALUE`.
    pub chunk_rows: usize,
}

impl Default for ChunkedSplitKernel {
    fn default() -> Self {
        Self {
            chunk_rows: DEFAULT_CHUNK_ROWS,
        }
    }
}

impl ChunkedSplitKernel {
    /// Build a kernel with an explicit delayed-reduction window.
    ///
    /// `chunk_rows == 0` is accepted and behaves like `1`; oversized windows are
    /// clamped at execution time based on the input shape and database scalar
    /// type. Use [`Default::default`] for the production-oriented
    /// [`DEFAULT_CHUNK_ROWS`] setting.
    #[must_use]
    pub const fn new(chunk_rows: usize) -> Self {
        Self { chunk_rows }
    }
}

impl<T> FirstDimKernel<T> for ChunkedSplitKernel
where
    T: Copy + ToU64,
{
    fn try_multiply_power_of_two(
        &self,
        q: u64,
        db: &[T],
        rows: usize,
        cols: usize,
        query: &[u64],
        out: &mut [u64],
    ) -> Result<(), KernelError> {
        validate_power_of_two(q, db.len(), rows, cols, query, out)?;

        let mask = q - 1;

        // Query coefficients are server-visible LWE ciphertexts; branching on
        // shared zero low bits reveals no client secret.
        let or_all = query.iter().fold(0u64, |acc, &x| acc | x);
        if or_all == 0 {
            out.fill(0);
            return Ok(());
        }

        // When every query coefficient shares at least `shift` trailing zero
        // bits such that the remaining precision fits in 32 bits (for example,
        // 28-bit P8 dithered queries shifted left by 26 bits into q = 2^54),
        // wrapping u32 arithmetic is exact modulo q.
        if T::MAX_VALUE <= u32::MAX as u64 {
            let shift = or_all.trailing_zeros();
            if q.trailing_zeros().saturating_sub(shift) <= 32 {
                let shifted_query: Vec<u32> = query.iter().map(|&x| (x >> shift) as u32).collect();
                out.par_iter_mut()
                    .zip(db.par_chunks_exact(rows))
                    .for_each(|(dst, col)| {
                        let sum = dot_wrapping_u32(col, &shifted_query);
                        *dst = (u64::from(sum) << shift) & mask;
                    });
                return Ok(());
            }
        }

        out.par_iter_mut()
            .zip(db.par_chunks_exact(rows))
            .for_each(|(dst, col)| {
                *dst = dot_wrapping_u64(col, query) & mask;
            });
        Ok(())
    }

    fn multiply_query(
        &self,
        rlwe: &inspiring::RlweParams,
        db: &[T],
        rows_padded: usize,
        cols: usize,
        query: &[u64],
        element_max: u64,
        out: &mut [u64],
    ) {
        assert_eq!(query.len(), rows_padded, "query length must match rows");
        assert_eq!(db.len(), rows_padded * cols, "database shape mismatch");
        assert_eq!(out.len(), cols, "output length must match cols");

        if needs_wide_products::<T>() {
            scalar_fallback(rlwe, db, rows_padded, cols, query, out);
            return;
        }

        let chunk_rows = self
            .chunk_rows
            .min(max_safe_chunk_rows_for(element_max))
            .min(rows_padded)
            .max(1);

        out.fill(0);

        let band_cols = crate::band_cols::<T>(rows_padded, cols);

        // Row chunks stay the outer, sequential loop: the query window for one
        // chunk is small enough to stay resident while every column streams past
        // it. Inverting the nest would re-read the whole query once per column.
        let mut row_start = 0;
        while row_start < rows_padded {
            let row_end = (row_start + chunk_rows).min(rows_padded);

            out[..cols]
                .par_chunks_mut(band_cols)
                .zip(db[..cols * rows_padded].par_chunks(band_cols * rows_padded))
                .for_each(|(out_band, db_band)| {
                    for (band_col, out_col) in out_band.iter_mut().enumerate() {
                        let col_offset = band_col * rows_padded;
                        let mut total_lo = 0u64;
                        let mut total_hi = 0u64;

                        for row in row_start..row_end {
                            let query_val = query[row];
                            let db_val = db_band[col_offset + row].to_u64();
                            total_lo += ((query_val as u32) as u64) * db_val;
                            total_hi += (query_val >> 32) * db_val;
                        }

                        let chunk_sum = (total_lo as u128) + ((total_hi as u128) << 32);
                        let chunk_reduced = barrett_reduction_u128(&rlwe.spiral, chunk_sum);
                        *out_col = add_mod(*out_col, chunk_reduced, rlwe.q);
                    }
                });

            row_start = row_end;
        }
    }
}

// Plain fold lets LLVM widen to full SIMD lanes (for example, 8x NEON mla.4s
// on aarch64 or AVX2 vpmulld when target-cpu enables it); manual 4-way unrolling
// constrained LLVM to 4-lane chains.
#[inline]
fn dot_wrapping_u32<T: Copy + ToU64>(col: &[T], query: &[u32]) -> u32 {
    col.iter().zip(query).fold(0u32, |sum, (&c, &q)| {
        sum.wrapping_add((c.to_u64() as u32).wrapping_mul(q))
    })
}

#[inline]
fn dot_wrapping_u64<T: Copy + ToU64>(col: &[T], query: &[u64]) -> u64 {
    col.iter().zip(query).fold(0u64, |sum, (&c, &q)| {
        sum.wrapping_add(c.to_u64().wrapping_mul(q))
    })
}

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

fn needs_wide_products<T>() -> bool
where
    T: ToU64,
{
    u128::from(u32::MAX) * u128::from(T::MAX_VALUE) > u128::from(u64::MAX)
}

/// Rows that can share one delayed-reduction window for a given element bound.
///
/// The split accumulators are `u64` and each term is at most
/// `u32::MAX * element_max`, so this is how many terms fit before a reduction
/// is forced. The caller supplies the real bound rather than the storage
/// type's maximum; see [`crate::FirstDimKernel::multiply_query`].
pub(crate) fn max_safe_chunk_rows_for(element_max: u64) -> usize {
    if element_max == 0 {
        return usize::MAX;
    }

    let max_term = u128::from(u32::MAX) * u128::from(element_max);
    if max_term > u128::from(u64::MAX) {
        1
    } else {
        (u128::from(u64::MAX) / max_term) as usize
    }
}

fn scalar_fallback<T>(
    rlwe: &inspiring::RlweParams,
    db: &[T],
    rows_padded: usize,
    cols: usize,
    query: &[u64],
    out: &mut [u64],
) where
    T: Copy + ToU64,
{
    let modulus = rlwe.q as u128;
    for (col, out_col) in out.iter_mut().enumerate().take(cols) {
        let col_offset = col * rows_padded;
        let mut acc = 0u128;
        for (row, query_val) in query.iter().enumerate() {
            acc += (*query_val as u128) * (db[col_offset + row].to_u64() as u128);
            acc %= modulus;
        }
        *out_col = acc as u64;
    }
}

#[cfg(test)]
mod tests {
    use inspiring::{GadgetParams, RlweParams};
    use rand_chacha::rand_core::{RngCore, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    use crate::{FirstDimKernel, ScalarKernel, ToU64};

    use super::ChunkedSplitKernel;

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

    fn compare<T, F>(rows: usize, cols: usize, chunk_rows: usize, mut sample_db: F)
    where
        T: Copy + Default + PartialEq + std::fmt::Debug + ToU64,
        F: FnMut(&mut ChaCha20Rng) -> T,
    {
        let rlwe = production_like_rlwe();
        let mut rng = ChaCha20Rng::seed_from_u64(0x5950_4952_5350);
        let db: Vec<_> = (0..rows * cols).map(|_| sample_db(&mut rng)).collect();
        let element_max = db.iter().map(|value| value.to_u64()).max().unwrap_or(0);
        let query: Vec<_> = (0..rows).map(|_| rng.next_u64() % rlwe.q).collect();
        let mut scalar = vec![0u64; cols];
        let mut chunked = vec![0u64; cols];

        ScalarKernel.multiply_query(&rlwe, &db, rows, cols, &query, element_max, &mut scalar);
        ChunkedSplitKernel::new(chunk_rows).multiply_query(
            &rlwe,
            &db,
            rows,
            cols,
            &query,
            element_max,
            &mut chunked,
        );

        assert_eq!(chunked, scalar);
    }

    #[test]
    fn chunked_split_matches_scalar_on_random_u16_inputs() {
        for (rows, cols) in [(1, 1), (7, 3), (31, 5), (65, 4), (129, 2)] {
            compare::<u16, _>(rows, cols, 16, |rng| (rng.next_u64() % (1 << 14)) as u16);
        }
    }

    #[test]
    fn chunked_split_handles_chunk_boundaries() {
        for rows in [15, 16, 17, 31, 32, 33] {
            compare::<u16, _>(rows, 3, 16, |rng| (rng.next_u64() % (1 << 14)) as u16);
        }
    }

    /// The column loop is split across rayon tasks, so the shapes above (which
    /// all fit in a single band) do not exercise the parallel path. This one
    /// forces many bands and several row chunks at once.
    #[test]
    fn chunked_split_matches_scalar_across_many_parallel_bands() {
        let rows = 512;
        let cols = 257;
        assert!(
            crate::band_cols::<u16>(rows, cols) < cols,
            "shape must split into more than one column band"
        );

        // chunk_rows below `rows` also forces the sequential outer chunk loop,
        // so this covers accumulation across chunks inside a parallel band.
        compare::<u16, _>(rows, cols, 100, |rng| (rng.next_u64() % (1 << 14)) as u16);
    }

    #[test]
    fn chunked_split_matches_scalar_for_u8_u16_u32() {
        compare::<u8, _>(41, 4, 16, |rng| rng.next_u32() as u8);
        compare::<u16, _>(41, 4, 16, |rng| rng.next_u32() as u16);
        compare::<u32, _>(41, 4, 16, |rng| rng.next_u32());
    }

    #[test]
    fn chunked_split_overwrites_reused_output_buffers() {
        let rlwe = production_like_rlwe();
        let rows = 33;
        let cols = 5;
        let mut rng = ChaCha20Rng::seed_from_u64(0x4f55_5450_5554);
        let db: Vec<u16> = (0..rows * cols)
            .map(|_| (rng.next_u64() % (1 << 14)) as u16)
            .collect();
        let element_max = db.iter().map(|value| u64::from(*value)).max().unwrap_or(0);
        let query: Vec<_> = (0..rows).map(|_| rng.next_u64() % rlwe.q).collect();
        let mut scalar = vec![0u64; cols];
        let mut chunked = vec![rlwe.q - 1; cols];

        ScalarKernel.multiply_query(&rlwe, &db, rows, cols, &query, element_max, &mut scalar);
        ChunkedSplitKernel::new(16).multiply_query(
            &rlwe,
            &db,
            rows,
            cols,
            &query,
            element_max,
            &mut chunked,
        );

        assert_eq!(chunked, scalar);
    }

    #[test]
    fn chunked_split_falls_back_for_wide_u64_database_values() {
        compare::<u64, _>(19, 2, 16, |rng| rng.next_u64());
    }
}
