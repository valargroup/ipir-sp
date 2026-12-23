//! Compact signed matrix storage with power-of-two and exact odd-modulus kernels.
use crate::{error::ReinspiringError, lift_ntt::centered, matrix::PackingMatrix};
use rayon::prelude::*;

const PACKED_TILE_ROWS: usize = 8;

pub(crate) enum Words {
    Narrow(crate::prepared_native::Storage<i32>),
    Packed {
        bits: usize,
        data: crate::prepared_native::Storage<u8>,
    },
    /// Signed 40-bit entries stored in 4-entry blocks of 5 `u32` words
    /// (4 low 32-bit words followed by 1 word packing four signed high bytes).
    Packed40(crate::prepared_native::Storage<u32>),
    Wide(crate::prepared_native::Storage<i64>),
}

/// Signed word width chosen for a compiled matrix. Selection depends on the
/// actual entry bound and on host SIMD support (packed 27/28-bit widths need
/// AVX-512 VBMI; 40-bit storage is portable and 4-byte aligned).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NativeMatrixStorage {
    /// Signed 27-bit entries, bit-packed.
    Packed27,
    /// Signed 28-bit entries, bit-packed.
    Packed28,
    /// Signed 32-bit words.
    I32,
    /// Signed 40-bit entries, 5 bytes each in 4-entry `u32` blocks.
    Packed40,
    /// Signed 64-bit words.
    I64,
}
impl NativeMatrixStorage {
    /// Stable lowercase label for reports.
    pub fn label(self) -> &'static str {
        match self {
            Self::Packed27 => "packed27",
            Self::Packed28 => "packed28",
            Self::I32 => "i32",
            Self::Packed40 => "packed40",
            Self::I64 => "i64",
        }
    }
}

/// Smallest w such that every value lies in [-2^(w-1), 2^(w-1)).
fn signed_width(min: i64, max: i64) -> u32 {
    let width = |v: i64| 65 - (if v < 0 { !v } else { v }).leading_zeros();
    width(min).max(width(max))
}

/// Validated row-major matrix with private dimensions and canonical storage.
pub struct NativeMatrix {
    pub(crate) rows: usize,
    pub(crate) cols: usize,
    pub(crate) q: u64,
    pub(crate) words: Words,
}
impl NativeMatrix {
    /// Convert a compiled matrix, choosing native signed words by its actual bound.
    pub fn from_compiled(m: PackingMatrix) -> Result<Self, ReinspiringError> {
        Self::from_blocks(vec![m])
    }
    /// Concatenate compiled limb matrices directly into compact row-major
    /// storage, avoiding a full-width intermediate H-stack allocation.
    pub fn from_blocks(blocks: Vec<PackingMatrix>) -> Result<Self, ReinspiringError> {
        let first = blocks
            .first()
            .ok_or_else(|| ReinspiringError::InvalidParams("empty native matrix blocks".into()))?;
        let rows = first.rows;
        let q = first.q;
        if !(2..=1 << 56).contains(&q) || rows == 0 {
            return Err(ReinspiringError::InvalidParams(
                "invalid native matrix".into(),
            ));
        }
        let mut cols = 0usize;
        let mut narrow = true;
        let mut fits40 = true;
        let mut fits27 = true;
        let mut packed28 =
            q.is_power_of_two() && rows % 4 == 0 && crate::native_kernel::supports_packed();
        for block in &blocks {
            if block.rows != rows
                || block.q != q
                || block.cols == 0
                || block.rows.checked_mul(block.cols) != Some(block.data.len())
            {
                return Err(ReinspiringError::InvalidParams(
                    "native matrix block mismatch".into(),
                ));
            }
            cols = cols
                .checked_add(block.cols)
                .filter(|&x| x <= 32768)
                .ok_or_else(|| ReinspiringError::InvalidParams("native matrix too wide".into()))?;
            for &x in &block.data {
                if x >= q {
                    return Err(ReinspiringError::InvalidParams(
                        "noncanonical native matrix".into(),
                    ));
                }
                let signed = centered(x, q);
                narrow &= i32::try_from(signed).is_ok();
                fits40 &= (-(1i128 << 39)..(1i128 << 39)).contains(&signed);
                fits27 &= (-(1i128 << 26)..(1i128 << 26)).contains(&signed);
                packed28 &= (-(1i128 << 27)..(1i128 << 27)).contains(&signed);
            }
        }
        let count = rows
            .checked_mul(cols)
            .ok_or_else(|| ReinspiringError::InvalidParams("native matrix size overflow".into()))?;
        let words = if packed28 && cols % 8 == 0 {
            let bits = if fits27 { 27 } else { 28 };
            let stride = cols / 8 * bits;
            let size = rows
                .checked_mul(stride)
                .and_then(|n| n.checked_add(8))
                .ok_or_else(|| {
                    ReinspiringError::InvalidParams("packed matrix size overflow".into())
                })?;
            let mut out = vec![0u8; size];
            out[..rows * stride]
                .par_chunks_mut(stride)
                .enumerate()
                .for_each(|(r, row)| {
                    let mut col = 0;
                    for block in &blocks {
                        for &x in &block.data[r * block.cols..(r + 1) * block.cols] {
                            let value = (centered(x, q) as u64) & ((1 << bits) - 1);
                            let offset = col * bits / 8;
                            let shifted = value << (col * bits % 8);
                            for byte in 0..(bits + col * bits % 8).div_ceil(8) {
                                row[offset + byte] |= (shifted >> (8 * byte)) as u8;
                            }
                            col += 1;
                        }
                    }
                });
            Words::Packed {
                bits,
                data: out.into(),
            }
        } else if narrow {
            let mut out = vec![0i32; count];
            out.par_chunks_mut(cols).enumerate().for_each(|(r, row)| {
                let mut start = 0;
                for block in &blocks {
                    for (dst, &x) in row[start..start + block.cols]
                        .iter_mut()
                        .zip(&block.data[r * block.cols..(r + 1) * block.cols])
                    {
                        *dst = centered(x, q) as i32;
                    }
                    start += block.cols;
                }
            });
            Words::Narrow(out.into())
        } else if fits40 && cols % 4 == 0 {
            let stride = (cols / 4) * 5;
            let words_len = rows.checked_mul(stride).ok_or_else(|| {
                ReinspiringError::InvalidParams("packed40 matrix size overflow".into())
            })?;
            let mut out = vec![0u32; words_len];
            out.par_chunks_mut(stride)
                .enumerate()
                .for_each(|(r, row_dst)| {
                    let mut group_idx = 0usize;
                    let mut lane = 0usize;
                    let mut hi4 = 0u32;
                    for block in &blocks {
                        for &x in &block.data[r * block.cols..(r + 1) * block.cols] {
                            let v = centered(x, q) as i64 as u64;
                            row_dst[group_idx * 5 + lane] = v as u32;
                            hi4 |= (((v >> 32) as u8) as u32) << (lane * 8);
                            lane += 1;
                            if lane == 4 {
                                row_dst[group_idx * 5 + 4] = hi4;
                                group_idx += 1;
                                lane = 0;
                                hi4 = 0;
                            }
                        }
                    }
                    debug_assert_eq!(lane, 0);
                });
            Words::Packed40(out.into())
        } else {
            let mut out = vec![0i64; count];
            out.par_chunks_mut(cols).enumerate().for_each(|(r, row)| {
                let mut start = 0;
                for block in &blocks {
                    for (dst, &x) in row[start..start + block.cols]
                        .iter_mut()
                        .zip(&block.data[r * block.cols..(r + 1) * block.cols])
                    {
                        *dst = centered(x, q) as i64;
                    }
                    start += block.cols;
                }
            });
            Words::Wide(out.into())
        };
        Ok(Self {
            rows,
            cols,
            q,
            words,
        })
    }
    /// Storage width selected for this matrix.
    pub fn storage(&self) -> NativeMatrixStorage {
        match &self.words {
            Words::Packed { bits: 27, .. } => NativeMatrixStorage::Packed27,
            Words::Packed { .. } => NativeMatrixStorage::Packed28,
            Words::Narrow(_) => NativeMatrixStorage::I32,
            Words::Packed40(_) => NativeMatrixStorage::Packed40,
            Words::Wide(_) => NativeMatrixStorage::I64,
        }
    }
    /// Smallest signed width holding every centered entry. Diagnostic only:
    /// scans the retained words once.
    pub fn magnitude_bits(&self) -> u32 {
        let fold = |(lo, hi): (i64, i64), v: i64| (lo.min(v), hi.max(v));
        let merge = |a: (i64, i64), b: (i64, i64)| (a.0.min(b.0), a.1.max(b.1));
        let (lo, hi) = match &self.words {
            Words::Packed { bits, data } => {
                let n = self.rows * self.cols;
                (0..n)
                    .into_par_iter()
                    .fold(
                        || (0i64, 0i64),
                        |acc, i| {
                            let v = if *bits == 27 {
                                crate::native_kernel::read_packed::<27>(data, i)
                            } else {
                                crate::native_kernel::read_packed::<28>(data, i)
                            };
                            fold(acc, v as i64)
                        },
                    )
                    .reduce(|| (0, 0), merge)
            }
            Words::Narrow(x) => x
                .par_chunks(65536)
                .map(|part| part.iter().fold((0, 0), |acc, &v| fold(acc, v as i64)))
                .reduce(|| (0, 0), merge),
            Words::Packed40(x) => x
                .par_chunks(5 * 16384)
                .map(|part| {
                    let mut acc = (0i64, 0i64);
                    for blk in part.chunks_exact(5) {
                        for v in crate::native_kernel::decode_i40_block(blk.try_into().unwrap()) {
                            acc = fold(acc, v);
                        }
                    }
                    acc
                })
                .reduce(|| (0, 0), merge),
            Words::Wide(x) => x
                .par_chunks(65536)
                .map(|part| part.iter().fold((0, 0), |acc, &v| fold(acc, v)))
                .reduce(|| (0, 0), merge),
        };
        signed_width(lo, hi)
    }
    /// Bytes retained for coefficient words (excluding the small object header).
    pub fn storage_bytes(&self) -> usize {
        match &self.words {
            Words::Narrow(x) => x.len() * 4,
            Words::Packed { data: x, .. } => x.len(),
            Words::Packed40(x) => x.len() * 4,
            Words::Wide(x) => x.len() * 8,
        }
    }
    /// Diagnostic read/XOR of the resident coefficient payload. This measures
    /// an optimistic memory-traffic baseline, not a cryptographic checksum.
    pub fn read_checksum(&self) -> u64 {
        match &self.words {
            Words::Packed { data: x, .. } => x
                .par_chunks(65536)
                .map(|part| part.iter().fold(0u8, |s, &x| s ^ x) as u64)
                .reduce(|| 0, |a, b| a ^ b),
            Words::Narrow(x) => x
                .par_chunks(65536)
                .map(|part| part.iter().fold(0i32, |s, &x| s ^ x) as u32 as u64)
                .reduce(|| 0, |a, b| a ^ b),
            Words::Packed40(x) => x
                .par_chunks(65536)
                .map(|part| part.iter().fold(0u32, |s, &x| s ^ x) as u64)
                .reduce(|| 0, |a, b| a ^ b),
            Words::Wide(x) => x
                .par_chunks(65536)
                .map(|part| part.iter().fold(0i64, |s, &x| s ^ x) as u64)
                .reduce(|| 0, |a, b| a ^ b),
        }
    }
    /// Materialize canonical u64 coefficients for diagnostics, outside hot paths.
    pub fn to_compiled(&self) -> PackingMatrix {
        let mut m = PackingMatrix::zero(self.rows, self.cols, self.q);
        match &self.words {
            Words::Packed { bits, data: x } => {
                for (i, dst) in m.data.iter_mut().enumerate() {
                    *dst = (if *bits == 27 {
                        crate::native_kernel::read_packed::<27>(x, i)
                    } else {
                        crate::native_kernel::read_packed::<28>(x, i)
                    } as i128)
                        .rem_euclid(self.q as i128) as u64;
                }
            }
            Words::Narrow(x) => {
                for (dst, &v) in m.data.iter_mut().zip(x) {
                    *dst = (v as i128).rem_euclid(self.q as i128) as u64;
                }
            }
            Words::Packed40(x) => {
                for (i, dst) in m.data.iter_mut().enumerate() {
                    let v = crate::native_kernel::read_i40(x, i);
                    *dst = (v as i128).rem_euclid(self.q as i128) as u64;
                }
            }
            Words::Wide(x) => {
                for (dst, &v) in m.data.iter_mut().zip(x) {
                    *dst = (v as i128).rem_euclid(self.q as i128) as u64;
                }
            }
        }
        m
    }
    /// Multiply using the current Rayon pool. Integer wrapping is exact mod 2^k.
    pub fn multiply(&self, y: &[u64]) -> Result<Vec<u64>, ReinspiringError> {
        if y.len() != self.cols || y.iter().any(|&x| x >= self.q) {
            return Err(ReinspiringError::LweShape(
                "invalid native matrix operand".into(),
            ));
        }
        if !self.q.is_power_of_two() {
            return self.multiply_odd(y);
        }
        let mut out = vec![0; self.rows];
        if let Words::Packed { bits, data: x } = &self.words {
            let stride = self.cols / 8 * bits;
            let tile_rows = if self.rows % PACKED_TILE_ROWS == 0 {
                PACKED_TILE_ROWS
            } else {
                4
            };
            out.par_chunks_mut(tile_rows)
                .enumerate()
                .for_each(|(tile, dst)| {
                    let bytes = &x[tile * tile_rows * stride
                        ..tile * tile_rows * stride + tile_rows * stride + 8];
                    match (*bits, tile_rows) {
                        (27, 4) => packed_tile::<27, 4, 4>(bytes, stride, y, dst, self.q - 1),
                        (28, 4) => packed_tile::<28, 4, 4>(bytes, stride, y, dst, self.q - 1),
                        (27, 8) => packed_tile::<27, 8, 2>(bytes, stride, y, dst, self.q - 1),
                        (28, 8) => packed_tile::<28, 8, 2>(bytes, stride, y, dst, self.q - 1),
                        (27, 16) => packed_tile::<27, 16, 1>(bytes, stride, y, dst, self.q - 1),
                        (28, 16) => packed_tile::<28, 16, 1>(bytes, stride, y, dst, self.q - 1),
                        _ => unreachable!("validated packed width and row tile"),
                    }
                });
            return Ok(out);
        }
        if let Words::Narrow(x) = &self.words {
            out.par_chunks_mut(4).enumerate().for_each(|(tile, dst)| {
                let start = tile * 4 * self.cols;
                if dst.len() == 4 {
                    let sums =
                        crate::native_kernel::dot_i32_rows4(&x[start..start + 4 * self.cols], y);
                    for (dst, sum) in dst.iter_mut().zip(sums) {
                        *dst = sum & (self.q - 1);
                    }
                } else {
                    for (r, dst) in dst.iter_mut().enumerate() {
                        *dst = crate::native_kernel::dot_i32(
                            &x[start + r * self.cols..start + (r + 1) * self.cols],
                            y,
                        ) & (self.q - 1);
                    }
                }
            });
            return Ok(out);
        }
        if let Words::Packed40(x) = &self.words {
            let stride = (self.cols / 4) * 5;
            out.par_chunks_mut(4).enumerate().for_each(|(tile, dst)| {
                let start = tile * 4 * stride;
                if dst.len() == 4 {
                    let sums = crate::native_kernel::dot_i40_rows4(
                        &x[start..start + 4 * stride],
                        stride,
                        y,
                    );
                    for (dst, sum) in dst.iter_mut().zip(sums) {
                        *dst = sum & (self.q - 1);
                    }
                } else {
                    for (r, dst) in dst.iter_mut().enumerate() {
                        *dst = crate::native_kernel::dot_i40(
                            &x[start + r * stride..start + (r + 1) * stride],
                            y,
                        ) & (self.q - 1);
                    }
                }
            });
            return Ok(out);
        }
        out.par_iter_mut().enumerate().for_each(|(r, dst)| {
            *dst = match &self.words {
                Words::Packed { .. } | Words::Packed40(_) => {
                    unreachable!("packed path handled above")
                }
                Words::Narrow(x) => {
                    crate::native_kernel::dot_i32(&x[r * self.cols..(r + 1) * self.cols], y)
                }
                Words::Wide(x) => x[r * self.cols..(r + 1) * self.cols]
                    .iter()
                    .zip(y)
                    .fold(0u64, |s, (&a, &b)| {
                        s.wrapping_add((a as u64).wrapping_mul(b))
                    }),
            } & (self.q - 1);
        });
        Ok(out)
    }
    fn multiply_odd(&self, y: &[u64]) -> Result<Vec<u64>, ReinspiringError> {
        let mut out = vec![0; self.rows];
        match &self.words {
            Words::Packed { .. } => unreachable!("packed storage requires power-of-two modulus"),
            Words::Narrow(x) => {
                // Each partial signed sum is at most 2^31*(2^16-1)*32768
                // in magnitude, strictly below 2^63. Reinterpret the low-word
                // SIMD result as i64, then assemble the exact i128 sum.
                let limbs: Vec<Vec<_>> = (0..4)
                    .map(|j| y.iter().map(|&v| (v >> (j * 16)) & 65535).collect())
                    .collect();
                out.par_iter_mut().enumerate().for_each(|(r, dst)| {
                    let row = &x[r * self.cols..(r + 1) * self.cols];
                    let sum = limbs.iter().enumerate().fold(0i128, |s, (j, limb)| {
                        s + ((crate::native_kernel::dot_i32(row, limb) as i64 as i128) << (j * 16))
                    });
                    *dst = sum.rem_euclid(self.q as i128) as u64;
                });
            }
            Words::Packed40(x) => {
                let stride = (self.cols / 4) * 5;
                out.par_iter_mut().enumerate().for_each(|(r, dst)| {
                    let row = &x[r * stride..(r + 1) * stride];
                    let mut sum = 0i128;
                    for (blk, ys) in row.chunks_exact(5).zip(y.chunks_exact(4)) {
                        let vals = crate::native_kernel::decode_i40_block(blk.try_into().unwrap());
                        for lane in 0..4 {
                            sum += (vals[lane] as i128) * (ys[lane] as i128);
                        }
                    }
                    *dst = sum.rem_euclid(self.q as i128) as u64;
                });
            }
            Words::Wide(x) => out.par_iter_mut().enumerate().for_each(|(r, dst)| {
                // q<=2^56 and cols<=2^15 bound |sum| below 2^126.
                let sum = x[r * self.cols..(r + 1) * self.cols]
                    .iter()
                    .zip(y)
                    .fold(0i128, |s, (&a, &b)| s + (a as i128) * (b as i128));
                *dst = sum.rem_euclid(self.q as i128) as u64;
            }),
        }
        Ok(out)
    }
}

fn packed_tile<const BITS: usize, const ROWS: usize, const GROUPS: usize>(
    x: &[u8],
    stride: usize,
    y: &[u64],
    out: &mut [u64],
    mask: u64,
) {
    for (dst, sum) in
        out.iter_mut()
            .zip(crate::native_kernel::dot_packed_rows::<BITS, ROWS, GROUPS>(
                x, stride, y,
            ))
    {
        *dst = sum & mask;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocks_roundtrip_and_multiply_at_storage_boundaries() {
        let q = 1u64 << 54;
        for rows in [4, 8, 12, 16, 20, 32] {
            for bound in [
                1i64 << 26,
                (1 << 26) + 1,
                1i64 << 27,
                (1 << 27) + 1,
                1 << 31,
                (1 << 31) + 1,
                1i64 << 33,
                1i64 << 39,
                (1i64 << 39) + 1,
            ] {
                let mut blocks = vec![];
                for cols in [3, 5, 8] {
                    let mut m = PackingMatrix::zero(rows, cols, q);
                    for (i, x) in m.data.iter_mut().enumerate() {
                        *x = ([bound - 1, -bound, 0, 1, -1][i % 5] as i128).rem_euclid(q as i128)
                            as u64;
                    }
                    blocks.push(m);
                }
                let expected: Vec<_> = (0..rows)
                    .flat_map(|r| {
                        blocks
                            .iter()
                            .flat_map(move |m| m.data[r * m.cols..(r + 1) * m.cols].iter().copied())
                    })
                    .collect();
                let m = NativeMatrix::from_blocks(blocks).unwrap();
                assert_eq!(m.to_compiled().data, expected);
                let y: Vec<_> = (0..16)
                    .map(|i| [q - 1, 0, q / 2, 12345678][i % 4])
                    .collect();
                let sums: Vec<_> = expected
                    .chunks(16)
                    .map(|row| {
                        row.iter()
                            .zip(&y)
                            .fold(0u64, |s, (&a, &b)| s.wrapping_add(a.wrapping_mul(b)))
                            & (q - 1)
                    })
                    .collect();
                assert_eq!(m.multiply(&y).unwrap(), sums);
                assert_eq!(m.magnitude_bits(), signed_width(-bound, bound - 1));
                let expected_storage = if bound > (1i64 << 39) {
                    NativeMatrixStorage::I64
                } else if bound > (1 << 31) {
                    NativeMatrixStorage::Packed40
                } else if bound > (1 << 27) || !crate::native_kernel::supports_packed() {
                    NativeMatrixStorage::I32
                } else if bound <= (1 << 26) {
                    NativeMatrixStorage::Packed27
                } else {
                    NativeMatrixStorage::Packed28
                };
                assert_eq!(m.storage(), expected_storage, "rows={rows} bound={bound}");
                if bound > (1i64 << 31) && bound <= (1i64 << 39) {
                    assert_eq!(m.storage_bytes(), rows * 16 * 5);
                }
                if bound > (1 << 27) {
                    assert!(!matches!(m.words, Words::Packed { .. }));
                } else if crate::native_kernel::supports_packed() {
                    let expected_bits = if bound <= (1 << 26) { 27 } else { 28 };
                    assert!(matches!(m.words, Words::Packed {bits,..} if bits==expected_bits));
                    assert_eq!(m.storage_bytes(), rows * 16 * expected_bits / 8 + 8);
                }
            }
        }
    }

    #[test]
    fn signed_width_is_tight_at_both_signs() {
        assert_eq!(signed_width(0, 0), 1);
        assert_eq!(signed_width(-1, 0), 1);
        assert_eq!(signed_width(0, 1), 2);
        assert_eq!(signed_width(-(1 << 26), (1 << 26) - 1), 27);
        assert_eq!(signed_width(-(1 << 26) - 1, 0), 28);
        assert_eq!(signed_width(0, 1 << 26), 28);
        assert_eq!(signed_width(i64::MIN, i64::MAX), 64);
    }

    #[test]
    fn packed40_odd_rows_cols_and_odd_modulus_match_exact_oracle() {
        for q in [1u64 << 54, (1u64 << 42) + 15] {
            for rows in [1usize, 3, 4, 5, 7, 8] {
                for cols in [4usize, 8, 12, 20] {
                    let mut raw = PackingMatrix::zero(rows, cols, q);
                    let samples = [
                        (1i64 << 39) - 1,
                        -(1i64 << 39),
                        (1i64 << 35) + 0x1234_5678,
                        -((1i64 << 35) + 0x8765_4321),
                        -1,
                        0,
                        1,
                    ];
                    for (i, x) in raw.data.iter_mut().enumerate() {
                        let v = samples[(i * 7 + i / cols) % samples.len()];
                        *x = (v as i128).rem_euclid(q as i128) as u64;
                    }
                    let m = NativeMatrix::from_compiled(raw.clone()).unwrap();
                    assert_eq!(m.storage(), NativeMatrixStorage::Packed40);
                    assert_eq!(m.storage_bytes(), rows * cols * 5);
                    assert_eq!(m.to_compiled().data, raw.data);
                    let y: Vec<u64> = (0..cols)
                        .map(|c| ((c as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (q - 1)) % q)
                        .collect();
                    let expected: Vec<u64> = raw
                        .data
                        .chunks_exact(cols)
                        .map(|row| {
                            let sum: i128 = row
                                .iter()
                                .zip(&y)
                                .map(|(&a, &b)| centered(a, q) * (b as i128))
                                .sum();
                            sum.rem_euclid(q as i128) as u64
                        })
                        .collect();
                    assert_eq!(
                        m.multiply(&y).unwrap(),
                        expected,
                        "q={q} rows={rows} cols={cols}"
                    );
                }
            }
        }
        // When cols is not divisible by 4, values exceeding i32 fall back to I64.
        let q = 1u64 << 54;
        let mut non_mult4 = PackingMatrix::zero(4, 6, q);
        non_mult4.data[0] = 1u64 << 35;
        let m = NativeMatrix::from_compiled(non_mult4).unwrap();
        assert_eq!(m.storage(), NativeMatrixStorage::I64);
    }

    #[test]
    fn blocks_reject_malformed_and_mismatched_shapes() {
        assert!(NativeMatrix::from_blocks(vec![]).is_err());
        let a = PackingMatrix::zero(4, 8, 256);
        for b in [
            PackingMatrix::zero(3, 8, 256),
            PackingMatrix::zero(4, 8, 512),
            PackingMatrix::zero(4, 0, 256),
        ] {
            assert!(NativeMatrix::from_blocks(vec![a.clone(), b]).is_err());
        }
        let mut bad = a.clone();
        bad.data.pop();
        assert!(NativeMatrix::from_blocks(vec![a.clone(), bad]).is_err());
        let mut bad = a.clone();
        bad.data[0] = 256;
        assert!(NativeMatrix::from_blocks(vec![a, bad]).is_err());
    }
}
