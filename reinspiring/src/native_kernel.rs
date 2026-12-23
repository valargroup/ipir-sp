//! Low-word dot products. Wrapping modulo 2^64 is exact before reduction mod 2^k.
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

/// Query decomposition shared by every database column. Signed radix-256 digits
/// allow exact byte dot products with AVX-512 VNNI; no query precision is lost.
/// The result remains an integer product modulo the validated power-of-two q.
pub struct PreparedU16Query {
    words: Vec<u64>,
    #[cfg(target_arch = "x86_64")]
    digits: Vec<Vec<i8>>,
    /// Low-order digit vectors dropped because every row's digit was zero.
    /// Kept digits are weighted by 2^(8*(skip+j)).
    skip: usize,
    mask: u64,
}
impl PreparedU16Query {
    /// Validate q=2^k, 1<=k<=56 and canonical query words before preprocessing.
    pub fn new(words: &[u64], q: u64) -> Result<Self, crate::ReinspiringError> {
        if !q.is_power_of_two() || !(2..=1u64 << 56).contains(&q) || words.iter().any(|&x| x >= q) {
            return Err(crate::ReinspiringError::InvalidParams(
                "invalid native dot query".into(),
            ));
        }
        #[cfg(target_arch = "x86_64")]
        let (digits, skip) = if Self::supports_interleaved() {
            byte_digits(words, q)
        } else {
            (Vec::new(), 0)
        };
        #[cfg(not(target_arch = "x86_64"))]
        let skip = 0;
        Ok(Self {
            words: words.to_vec(),
            #[cfg(target_arch = "x86_64")]
            digits,
            skip,
            mask: q - 1,
        })
    }
    /// Test-only constructor that forces the portable kernels on any host.
    #[cfg(test)]
    fn without_vnni(words: &[u64], q: u64) -> Self {
        let mut query = Self::new(words, q).unwrap();
        #[cfg(target_arch = "x86_64")]
        query.digits.clear();
        query.skip = 0;
        query
    }
    /// Number of all-zero low radix-256 digit planes skipped by the byte
    /// kernels. A k-bit query lifted to q = 2^54 skips floor((54-k)/8) planes.
    pub fn skipped_low_digits(&self) -> usize {
        self.skip
    }
    /// Dot one equally sized 8-bit database column, including tails.
    pub fn dot_u8(&self, column: &[u8]) -> u64 {
        assert_eq!(column.len(), self.words.len());
        dot_u8(column, &self.words) & self.mask
    }
    /// Offline conversion of whole 16-column bands of 8-bit entries into
    /// byte tiles: each 4-row group stores 64 bytes, column c's four rows at
    /// bytes 4c..4c+3. This is exactly the low plane of the u16 tile layout,
    /// so 8-bit databases need one byte per element and one VNNI pass.
    pub fn interleave_u8_columns(db: &mut [u8], rows: usize) {
        assert!(rows > 0 && rows % 4 == 0 && db.len() % (rows * 16) == 0);
        for band in db.chunks_exact_mut(rows * 16) {
            let mut scratch = vec![0; band.len()];
            for row in (0..rows).step_by(4) {
                for col in 0..16 {
                    for k in 0..4 {
                        scratch[row * 16 + col * 4 + k] = band[col * rows + row + k];
                    }
                }
            }
            band.copy_from_slice(&scratch);
        }
    }
    /// Multiply interleaved 16-column bands of 8-bit entries.
    pub fn multiply_interleaved_u8(&self, db: &[u8], out: &mut [u64]) {
        let rows = self.words.len();
        assert!(rows > 0 && rows % 4 == 0 && out.len() % 16 == 0);
        assert_eq!(db.len(), rows.checked_mul(out.len()).expect("matrix size"));
        for (band, out) in db.chunks_exact(rows * 16).zip(out.chunks_exact_mut(16)) {
            #[cfg(target_arch = "x86_64")]
            if !self.digits.is_empty() {
                // SAFETY: constructor checks SIMD features and digit lengths;
                // shape checks above guarantee complete 4-row/16-column tiles.
                unsafe {
                    x86::interleaved_u8_vnni(
                        band,
                        &self.digits,
                        out,
                        self.mask,
                        8 * self.skip as u32,
                    );
                }
                continue;
            }
            out.fill(0);
            for row in (0..rows).step_by(4) {
                for (col, dst) in out.iter_mut().enumerate() {
                    for k in 0..4 {
                        let value = band[row * 16 + col * 4 + k];
                        *dst = dst.wrapping_add((value as u64).wrapping_mul(self.words[row + k]));
                    }
                }
            }
            for x in out {
                *x &= self.mask;
            }
        }
    }
    /// Dot one equally sized database column, including non-vector tails.
    pub fn dot(&self, column: &[u16]) -> u64 {
        assert_eq!(column.len(), self.words.len());
        self.dot_range(column, 0)
    }
    /// Whether this process supports the interleaved byte kernel.
    pub fn supports_interleaved() -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            std::is_x86_feature_detected!("avx512vnni")
                && std::is_x86_feature_detected!("avx512bw")
                && std::is_x86_feature_detected!("avx512dq")
                && std::is_x86_feature_detected!("avx512f")
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    }
    /// Offline conversion of whole 16-column bands into byte-plane tiles.
    /// A tile contains four rows of each column: first their 64 low bytes, then
    /// their 64 high bytes, stored as little-endian pairs in u16 words. The
    /// storage remains exactly two bytes per database element.
    pub fn interleave_columns(db: &mut [u16], rows: usize) {
        assert!(rows > 0 && rows % 4 == 0 && db.len() % (rows * 16) == 0);
        for band in db.chunks_exact_mut(rows * 16) {
            let mut scratch = vec![0; band.len()];
            for row in (0..rows).step_by(4) {
                for col in 0..16 {
                    for pair in 0..2 {
                        let x = band[col * rows + row + 2 * pair];
                        let y = band[col * rows + row + 2 * pair + 1];
                        scratch[row * 16 + col * 2 + pair] = (x & 255) | ((y & 255) << 8);
                        scratch[row * 16 + 32 + col * 2 + pair] = (x >> 8) | (y & 0xff00);
                    }
                }
            }
            band.copy_from_slice(&scratch);
        }
    }
    /// Multiply interleaved 16-column bands, with bounded i32 byte accumulators.
    pub fn multiply_interleaved(&self, db: &[u16], out: &mut [u64]) {
        let rows = self.words.len();
        assert!(rows > 0 && rows % 4 == 0 && out.len() % 16 == 0);
        assert_eq!(db.len(), rows.checked_mul(out.len()).expect("matrix size"));
        for (band, out) in db.chunks_exact(rows * 16).zip(out.chunks_exact_mut(16)) {
            #[cfg(target_arch = "x86_64")]
            if !self.digits.is_empty() {
                // SAFETY: constructor checks SIMD features and digit lengths;
                // shape checks above guarantee complete 4-row/16-column tiles.
                unsafe {
                    x86::interleaved_vnni(band, &self.digits, out, self.mask, 8 * self.skip as u32);
                }
                continue;
            }
            out.fill(0);
            for row in (0..rows).step_by(4) {
                for (col, dst) in out.iter_mut().enumerate() {
                    for k in 0..4 {
                        let lane = col * 4 + k;
                        let lo = (band[row * 16 + lane / 2] >> ((lane % 2) * 8)) & 255;
                        let hi = (band[row * 16 + 32 + lane / 2] >> ((lane % 2) * 8)) & 255;
                        let value = lo | (hi << 8);
                        *dst = dst.wrapping_add((value as u64).wrapping_mul(self.words[row + k]));
                    }
                }
            }
            for x in out {
                *x &= self.mask;
            }
        }
    }
    fn dot_range(&self, column: &[u16], offset: usize) -> u64 {
        let words = &self.words[offset..offset + column.len()];
        #[cfg(target_arch = "x86_64")]
        if !self.digits.is_empty() {
            // SAFETY: the checked constructor verifies CPU features and limb
            // lengths; private callers keep offset+column.len() within words.
            let base = 8 * self.skip as u32;
            return unsafe {
                match self.digits.len() {
                    1 => x86::u16_dot_vnni::<1>(column, words, &self.digits, offset, base),
                    2 => x86::u16_dot_vnni::<2>(column, words, &self.digits, offset, base),
                    3 => x86::u16_dot_vnni::<3>(column, words, &self.digits, offset, base),
                    4 => x86::u16_dot_vnni::<4>(column, words, &self.digits, offset, base),
                    5 => x86::u16_dot_vnni::<5>(column, words, &self.digits, offset, base),
                    6 => x86::u16_dot_vnni::<6>(column, words, &self.digits, offset, base),
                    7 => x86::u16_dot_vnni::<7>(column, words, &self.digits, offset, base),
                    _ => unreachable!("validated byte limb count"),
                }
            } & self.mask;
        }
        dot_u16(column, words) & self.mask
    }
}

/// Signed radix-256 digits of canonical words modulo q = 2^k, least
/// significant first, with all-zero low digit vectors removed. Returns the
/// kept digits and the number skipped (at most L-1, so one digit remains).
/// Exact: a removed vector contributes zero to every dot product, and the
/// kept digits reconstruct each word as sum_j d_j 2^(8(skip+j)) mod 2^(8L).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn byte_digits(words: &[u64], q: u64) -> (Vec<Vec<i8>>, usize) {
    let limbs = (q.trailing_zeros() as usize).div_ceil(8);
    let mut digits = vec![vec![0i8; words.len()]; limbs];
    for (i, &x) in words.iter().enumerate() {
        let mut x = x;
        for digit in &mut digits {
            digit[i] = x as u8 as i8;
            x = (x + 128) >> 8;
        }
    }
    let skip = digits
        .iter()
        .take(limbs - 1)
        .take_while(|d| d.iter().all(|&x| x == 0))
        .count();
    digits.drain(..skip);
    (digits, skip)
}

/// Runtime-dispatched u8-by-u64 dot product, including all tail elements.
/// The result is the low 64 bits of the integer sum; callers reduce mod 2^k.
pub fn dot_u8(a: &[u8], b: &[u64]) -> u64 {
    assert_eq!(a.len(), b.len());
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512dq") {
        // SAFETY: features detected; equal slices and whole-vector loads.
        return unsafe { x86::u8_dot_512(a, b) };
    }
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") {
        // SAFETY: feature detected, equal-length slices, kernel loads whole groups.
        return unsafe { x86::u8_dot(a, b) };
    }
    a.iter().zip(b).fold(0u64, |s, (&a, &b)| {
        s.wrapping_add((a as u64).wrapping_mul(b))
    })
}

/// Runtime-dispatched u16-by-u64 dot product, including all tail elements.
/// The result is the low 64 bits of the integer sum; callers reduce mod 2^k.
pub fn dot_u16(a: &[u16], b: &[u64]) -> u64 {
    assert_eq!(a.len(), b.len());
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512dq") {
        // SAFETY: features detected; equal slices and whole-vector loads.
        return unsafe { x86::u16_dot_512(a, b) };
    }
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") {
        // SAFETY: feature detected, equal-length slices, kernel loads whole groups.
        return unsafe { x86::u16_dot(a, b) };
    }
    a.iter().zip(b).fold(0u64, |s, (&a, &b)| {
        s.wrapping_add((a as u64).wrapping_mul(b))
    })
}
pub(crate) fn dot_i32(a: &[i32], b: &[u64]) -> u64 {
    assert_eq!(a.len(), b.len());
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512dq") {
        // SAFETY: features detected; equal slices and whole-vector loads.
        return unsafe { x86::i32_dot_512(a, b) };
    }
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") {
        // SAFETY: feature detected, equal-length slices, kernel loads whole groups.
        return unsafe { x86::i32_dot(a, b) };
    }
    scalar_i32(a, b)
}
fn scalar_i32(a: &[i32], b: &[u64]) -> u64 {
    a.iter().zip(b).fold(0u64, |s, (&a, &b)| {
        s.wrapping_add((a as i64 as u64).wrapping_mul(b))
    })
}
pub(crate) fn dot_i32_rows4(a: &[i32], b: &[u64]) -> [u64; 4] {
    assert_eq!(a.len(), 4 * b.len());
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512dq") {
        // SAFETY: both features detected, four complete rows and bounded tails.
        return unsafe { x86::i32_rows4_512(a, b) };
    }
    std::array::from_fn(|r| dot_i32(&a[r * b.len()..(r + 1) * b.len()], b))
}

/// Decode four signed 40-bit entries from one 5-word `u32` block
/// (four low 32-bit words followed by one word packing four signed high bytes).
#[inline]
pub(crate) fn decode_i40_block(blk: &[u32; 5]) -> [i64; 4] {
    let hi4 = blk[4];
    [
        (u64::from(blk[0]) | (((hi4 as i8 as i64) as u64) << 32)) as i64,
        (u64::from(blk[1]) | ((((hi4 >> 8) as i8 as i64) as u64) << 32)) as i64,
        (u64::from(blk[2]) | ((((hi4 >> 16) as i8 as i64) as u64) << 32)) as i64,
        (u64::from(blk[3]) | ((((hi4 >> 24) as i8 as i64) as u64) << 32)) as i64,
    ]
}

/// Decode one signed 40-bit entry from block-of-4 packed `u32` storage.
#[inline]
pub(crate) fn read_i40(blocks: &[u32], index: usize) -> i64 {
    let base = (index / 4) * 5;
    let lane = index & 3;
    let lo = u64::from(blocks[base + lane]);
    let hi = (((blocks[base + 4] >> (lane * 8)) as i8 as i64) as u64) << 32;
    (lo | hi) as i64
}

pub(crate) fn dot_i40(a: &[u32], b: &[u64]) -> u64 {
    assert_eq!(b.len() % 4, 0);
    assert_eq!(a.len(), (b.len() / 4) * 5);
    let mut s0 = 0u64;
    let mut s1 = 0u64;
    let mut s2 = 0u64;
    let mut s3 = 0u64;
    for (blk, y) in a.chunks_exact(5).zip(b.chunks_exact(4)) {
        let vals = decode_i40_block(blk.try_into().unwrap());
        s0 = s0.wrapping_add((vals[0] as u64).wrapping_mul(y[0]));
        s1 = s1.wrapping_add((vals[1] as u64).wrapping_mul(y[1]));
        s2 = s2.wrapping_add((vals[2] as u64).wrapping_mul(y[2]));
        s3 = s3.wrapping_add((vals[3] as u64).wrapping_mul(y[3]));
    }
    s0.wrapping_add(s1).wrapping_add(s2.wrapping_add(s3))
}

pub(crate) fn dot_i40_rows4(a: &[u32], stride_u32: usize, b: &[u64]) -> [u64; 4] {
    assert_eq!(b.len() % 4, 0);
    assert_eq!(stride_u32, (b.len() / 4) * 5);
    assert_eq!(a.len(), 4 * stride_u32);
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512dq") {
        // SAFETY: features verified, four complete rows and validated stride.
        return unsafe { x86::i40_rows4_512(a, stride_u32, b) };
    }
    let mut sums = [0u64; 4];
    let groups = b.len() / 4;
    for g in 0..groups {
        let y0 = b[g * 4];
        let y1 = b[g * 4 + 1];
        let y2 = b[g * 4 + 2];
        let y3 = b[g * 4 + 3];
        let off = g * 5;
        for (r, sum) in sums.iter_mut().enumerate() {
            let blk: &[u32; 5] = a[r * stride_u32 + off..r * stride_u32 + off + 5]
                .try_into()
                .unwrap();
            let vals = decode_i40_block(blk);
            *sum = sum
                .wrapping_add((vals[0] as u64).wrapping_mul(y0))
                .wrapping_add((vals[1] as u64).wrapping_mul(y1))
                .wrapping_add((vals[2] as u64).wrapping_mul(y2))
                .wrapping_add((vals[3] as u64).wrapping_mul(y3));
        }
    }
    sums
}
pub(crate) fn supports_packed() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512dq")
            && std::is_x86_feature_detected!("avx512bw")
            && std::is_x86_feature_detected!("avx512vbmi")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}
pub(crate) fn read_packed<const BITS: usize>(a: &[u8], index: usize) -> i32 {
    let offset = index * BITS / 8;
    let shift = index * BITS % 8;
    let word = u64::from_le_bytes(a[offset..offset + 8].try_into().unwrap());
    ((((word >> shift) << (64 - BITS)) as i64) >> (64 - BITS)) as i32
}
pub(crate) fn dot_packed_rows<const BITS: usize, const ROWS: usize, const GROUPS: usize>(
    a: &[u8],
    stride: usize,
    b: &[u64],
) -> [u64; ROWS] {
    assert!(BITS == 27 || BITS == 28);
    assert!(matches!(ROWS, 4 | 8 | 16) && ROWS * GROUPS == 16);
    assert_eq!(stride * 8, b.len() * BITS);
    assert!(a.len() >= ROWS * stride + 8);
    #[cfg(target_arch = "x86_64")]
    if supports_packed() {
        // SAFETY: features checked, ROWS complete rows plus eight padding bytes.
        return unsafe { x86::packed_rows_512::<BITS, ROWS, GROUPS>(a, stride, b) };
    }
    std::array::from_fn(|r| {
        b.iter().enumerate().fold(0u64, |sum, (i, &y)| {
            sum.wrapping_add(
                (read_packed::<BITS>(&a[r * stride..], i) as i64 as u64).wrapping_mul(y),
            )
        })
    })
}
#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::*;
    #[target_feature(enable = "avx512f,avx512dq,avx512bw,avx512vbmi")]
    pub(super) unsafe fn packed_rows_512<
        const BITS: usize,
        const ROWS: usize,
        const GROUPS: usize,
    >(
        a: &[u8],
        stride: usize,
        b: &[u64],
    ) -> [u64; ROWS] {
        let mut indices = [0u8; 64];
        for lane in 0..8 {
            for byte in 0..5 {
                indices[lane * 8 + byte] = (lane * BITS / 8 + byte) as u8;
            }
        }
        // SAFETY: indices holds one complete vector; all indices select the
        // low 32 bytes loaded from the packed matrix.
        let indices = unsafe { _mm512_loadu_si512(indices.as_ptr().cast()) };
        let shifts = _mm512_set_epi64(
            (7 * BITS % 8) as i64,
            (6 * BITS % 8) as i64,
            (5 * BITS % 8) as i64,
            (4 * BITS % 8) as i64,
            (3 * BITS % 8) as i64,
            (2 * BITS % 8) as i64,
            (BITS % 8) as i64,
            0,
        );
        let n = b.len();
        let width = 8 * GROUPS;
        let end = n / width * width;
        let mut sums = [[_mm512_setzero_si512(); GROUPS]; ROWS];
        for i in (0..end).step_by(width) {
            for j in 0..GROUPS {
                // SAFETY: i+j*8+8<=end<=n.
                let y = unsafe { _mm512_loadu_si512(b.as_ptr().add(i + j * 8).cast()) };
                for (r, row) in sums.iter_mut().enumerate() {
                    // SAFETY: each eight-coefficient group covers BITS bytes, and the allocation
                    // includes eight extra bytes for the final 32-byte load.
                    let packed = unsafe {
                        _mm256_loadu_si256(
                            a.as_ptr().add(r * stride + (i + j * 8) / 8 * BITS).cast(),
                        )
                    };
                    let x = _mm512_permutexvar_epi8(indices, _mm512_castsi256_si512(packed));
                    let x = _mm512_srlv_epi64(x, shifts);
                    let x = if BITS == 27 {
                        _mm512_srai_epi64::<37>(_mm512_slli_epi64::<37>(x))
                    } else {
                        _mm512_srai_epi64::<36>(_mm512_slli_epi64::<36>(x))
                    };
                    row[j] = _mm512_add_epi64(row[j], _mm512_mullo_epi64(x, y));
                }
            }
        }
        std::array::from_fn(|r| {
            let sum = sums[r]
                .iter()
                .fold(_mm512_setzero_si512(), |sum, &v| _mm512_add_epi64(sum, v));
            let mut words = [0u64; 8];
            // SAFETY: the destination holds one complete vector.
            unsafe {
                _mm512_storeu_si512(words.as_mut_ptr().cast(), sum);
            }
            let tail = b[end..].iter().enumerate().fold(0u64, |s, (i, &y)| {
                s.wrapping_add(
                    (super::read_packed::<BITS>(&a[r * stride..], end + i) as i64 as u64)
                        .wrapping_mul(y),
                )
            });
            words.into_iter().fold(tail, u64::wrapping_add)
        })
    }
    #[target_feature(enable = "avx512f,avx512dq")]
    pub(super) unsafe fn i32_rows4_512(a: &[i32], b: &[u64]) -> [u64; 4] {
        let n = b.len();
        let end = n / 32 * 32;
        let mut sums = [[_mm512_setzero_si512(); 4]; 4];
        for i in (0..end).step_by(32) {
            for j in 0..4 {
                // SAFETY: i+j*8+8 <= end <= n.
                let y = unsafe { _mm512_loadu_si512(b.as_ptr().add(i + j * 8).cast()) };
                for (r, row) in sums.iter_mut().enumerate() {
                    // SAFETY: a contains four full n-word rows.
                    let x = unsafe {
                        _mm512_cvtepi32_epi64(_mm256_loadu_si256(
                            a.as_ptr().add(r * n + i + j * 8).cast(),
                        ))
                    };
                    row[j] = _mm512_add_epi64(row[j], _mm512_mullo_epi64(x, y));
                }
            }
        }
        std::array::from_fn(|r| {
            let sum = _mm512_add_epi64(
                _mm512_add_epi64(sums[r][0], sums[r][1]),
                _mm512_add_epi64(sums[r][2], sums[r][3]),
            );
            let mut words = [0u64; 8];
            // SAFETY: the destination holds one full vector.
            unsafe {
                _mm512_storeu_si512(words.as_mut_ptr().cast(), sum);
            }
            let tail = super::scalar_i32(&a[r * n + end..(r + 1) * n], &b[end..]);
            words.into_iter().fold(tail, u64::wrapping_add)
        })
    }
    #[target_feature(enable = "avx512f,avx512dq")]
    pub(super) unsafe fn i40_rows4_512(a: &[u32], stride_u32: usize, b: &[u64]) -> [u64; 4] {
        let n = b.len();
        let groups = n / 8;
        let end = groups * 8;
        let mut sums = [_mm512_setzero_si512(); 4];
        for g in 0..groups {
            // SAFETY: g * 8 + 8 <= end <= n.
            let y = unsafe { _mm512_loadu_si512(b.as_ptr().add(g * 8).cast()) };
            let off = g * 10;
            for (r, sum) in sums.iter_mut().enumerate() {
                // SAFETY: each row holds `stride_u32 == (n / 4) * 5 >= g * 10 + 10` words.
                let (lo_vec, hi_bytes) = unsafe {
                    let p = a.as_ptr().add(r * stride_u32 + off);
                    let lo0 = _mm_loadu_si128(p.cast());
                    let lo1 = _mm_loadu_si128(p.add(5).cast());
                    let lo256 = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(lo0), lo1);
                    let hi0 = u64::from(*p.add(4));
                    let hi1 = u64::from(*p.add(9));
                    let hi64 = hi0 | (hi1 << 32);
                    (
                        _mm512_cvtepu32_epi64(lo256),
                        _mm512_cvtepi8_epi64(_mm_cvtsi64_si128(hi64 as i64)),
                    )
                };
                let x = _mm512_or_si512(lo_vec, _mm512_slli_epi64::<32>(hi_bytes));
                *sum = _mm512_add_epi64(*sum, _mm512_mullo_epi64(x, y));
            }
        }
        std::array::from_fn(|r| {
            let mut words = [0u64; 8];
            // SAFETY: `words` holds one full 512-bit vector.
            unsafe {
                _mm512_storeu_si512(words.as_mut_ptr().cast(), sums[r]);
            }
            let tail = if end < n {
                super::dot_i40(
                    &a[r * stride_u32 + groups * 10..(r + 1) * stride_u32],
                    &b[end..],
                )
            } else {
                0
            };
            words.into_iter().fold(tail, u64::wrapping_add)
        })
    }
    #[target_feature(enable = "avx512f,avx512dq,avx512bw,avx512vnni")]
    pub(super) unsafe fn interleaved_vnni(
        db: &[u16],
        digits: &[Vec<i8>],
        out: &mut [u64],
        mask: u64,
        base: u32,
    ) {
        // Specialize limb count so LLVM keeps the accumulators in registers.
        macro_rules! call {
            ($n:expr) => {
                unsafe { interleaved_inner::<$n>(db, digits, out, mask, base) }
            };
        }
        match digits.len() {
            1 => call!(1),
            2 => call!(2),
            3 => call!(3),
            4 => call!(4),
            5 => call!(5),
            6 => call!(6),
            7 => call!(7),
            _ => unreachable!(),
        }
    }
    #[target_feature(enable = "avx512f,avx512dq,avx512bw,avx512vnni")]
    unsafe fn interleaved_inner<const L: usize>(
        db: &[u16],
        digits: &[Vec<i8>],
        out: &mut [u64],
        mask: u64,
        base: u32,
    ) {
        out.fill(0);
        let rows = db.len() / 16;
        for start in (0..rows).step_by(65536) {
            let end = (start + 65536).min(rows);
            let mut low = [_mm512_setzero_si512(); L];
            let mut high = [_mm512_setzero_si512(); L];
            for row in (start..end).step_by(4) {
                // SAFETY: validated whole tiles and digit lengths; unaligned loads.
                unsafe {
                    // Prepacked byte planes avoid shifts/conversions in the scan.
                    let lo = _mm512_loadu_si512(db.as_ptr().add(row * 16).cast());
                    let hi = _mm512_loadu_si512(db.as_ptr().add(row * 16 + 32).cast());
                    for j in 0..L {
                        let y = _mm512_set1_epi32(
                            digits[j].as_ptr().add(row).cast::<i32>().read_unaligned(),
                        );
                        low[j] = _mm512_dpbusd_epi32(low[j], lo, y);
                        // This term has weight 2^(8*L), which vanishes modulo q.
                        if j + 1 < L {
                            high[j] = _mm512_dpbusd_epi32(high[j], hi, y);
                        }
                    }
                }
            }
            // Each lane sums at most 65536*255*128 < 2^31 in magnitude.
            for j in 0..L {
                let mut low_words = [0i32; 16];
                let mut high_words = [0i32; 16];
                // SAFETY: each output array holds exactly one vector.
                unsafe {
                    _mm512_storeu_si512(low_words.as_mut_ptr().cast(), low[j]);
                    _mm512_storeu_si512(high_words.as_mut_ptr().cast(), high[j]);
                }
                let shift = base + 8 * j as u32;
                for col in 0..16 {
                    out[col] = out[col].wrapping_add((low_words[col] as i64 as u64) << shift);
                    if j + 1 < L {
                        out[col] =
                            out[col].wrapping_add((high_words[col] as i64 as u64) << (shift + 8));
                    }
                }
            }
        }
        for x in out {
            *x &= mask;
        }
    }
    #[target_feature(enable = "avx512f,avx512dq,avx512bw,avx512vnni")]
    pub(super) unsafe fn u16_dot_vnni<const L: usize>(
        a: &[u16],
        b: &[u64],
        digits: &[Vec<i8>],
        offset: usize,
        base: u32,
    ) -> u64 {
        let end = a.len() / 64 * 64;
        let mut result = 0u64;
        // Each i32 lane accumulates at most 65536/16 byte products of magnitude
        // 255*128, below 2^27. There is no saturation or intermediate overflow.
        for start in (0..end).step_by(65536) {
            let stop = (start + 65536).min(end);
            let mut low = [_mm512_setzero_si512(); L];
            let mut high = [_mm512_setzero_si512(); L];
            for i in (start..stop).step_by(64) {
                // SAFETY: whole 64-element groups in equally sized slices.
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
                        let y = _mm512_loadu_si512(digits[j].as_ptr().add(offset + i).cast());
                        low[j] = _mm512_dpbusd_epi32(low[j], lo, y);
                        high[j] = _mm512_dpbusd_epi32(high[j], hi, y);
                    }
                }
            }
            for j in 0..L {
                // Even the sum over ALL lanes fits i32: at most
                // 65536*255*128 = 2^31-2^23 in absolute value.
                let l = _mm512_reduce_add_epi32(low[j]) as i64 as u64;
                let h = _mm512_reduce_add_epi32(high[j]) as i64 as u64;
                result = result
                    .wrapping_add(l.wrapping_shl(base + (8 * j) as u32))
                    .wrapping_add(h.wrapping_shl(base + (8 * j + 8) as u32));
            }
        }
        a[end..].iter().zip(&b[end..]).fold(result, |s, (&x, &y)| {
            s.wrapping_add((x as u64).wrapping_mul(y))
        })
    }
    #[target_feature(enable = "avx512f,avx512dq,avx512bw,avx512vnni")]
    pub(super) unsafe fn interleaved_u8_vnni(
        db: &[u8],
        digits: &[Vec<i8>],
        out: &mut [u64],
        mask: u64,
        base: u32,
    ) {
        macro_rules! call {
            ($n:expr) => {
                unsafe { interleaved_u8_inner::<$n>(db, digits, out, mask, base) }
            };
        }
        match digits.len() {
            1 => call!(1),
            2 => call!(2),
            3 => call!(3),
            4 => call!(4),
            5 => call!(5),
            6 => call!(6),
            7 => call!(7),
            _ => unreachable!(),
        }
    }
    /// One 64-byte tile per four rows: a single load and one dpbusd per
    /// digit, with no high byte plane.
    #[target_feature(enable = "avx512f,avx512dq,avx512bw,avx512vnni")]
    unsafe fn interleaved_u8_inner<const L: usize>(
        db: &[u8],
        digits: &[Vec<i8>],
        out: &mut [u64],
        mask: u64,
        base: u32,
    ) {
        out.fill(0);
        let rows = db.len() / 16;
        for start in (0..rows).step_by(65536) {
            let end = (start + 65536).min(rows);
            let mut acc = [_mm512_setzero_si512(); L];
            for row in (start..end).step_by(4) {
                // SAFETY: validated whole tiles and digit lengths; unaligned loads.
                unsafe {
                    let tile = _mm512_loadu_si512(db.as_ptr().add(row * 16).cast());
                    for j in 0..L {
                        let y = _mm512_set1_epi32(
                            digits[j].as_ptr().add(row).cast::<i32>().read_unaligned(),
                        );
                        acc[j] = _mm512_dpbusd_epi32(acc[j], tile, y);
                    }
                }
            }
            // Each lane sums at most 65536*255*128 < 2^31 in magnitude.
            for (j, acc) in acc.iter().enumerate() {
                let mut words = [0i32; 16];
                // SAFETY: the output array holds exactly one vector.
                unsafe {
                    _mm512_storeu_si512(words.as_mut_ptr().cast(), *acc);
                }
                let shift = base + 8 * j as u32;
                for col in 0..16 {
                    out[col] = out[col].wrapping_add((words[col] as i64 as u64) << shift);
                }
            }
        }
        for x in out {
            *x &= mask;
        }
    }
    #[target_feature(enable = "avx512f,avx512dq")]
    pub(super) unsafe fn u8_dot_512(a: &[u8], b: &[u64]) -> u64 {
        let end = a.len() / 32 * 32;
        let mut sums = [_mm512_setzero_si512(); 4];
        for i in (0..end).step_by(32) {
            for (j, sum) in sums.iter_mut().enumerate() {
                // SAFETY: i+32<=both lengths; loads 8 bytes and 8 words, unaligned.
                unsafe {
                    let x = _mm512_cvtepu8_epi64(_mm_loadl_epi64(a.as_ptr().add(i + j * 8).cast()));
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
        // SAFETY: output holds exactly one vector.
        unsafe {
            _mm512_storeu_si512(words.as_mut_ptr().cast(), sum);
        }
        let tail = a[end..].iter().zip(&b[end..]).fold(0u64, |s, (&x, &y)| {
            s.wrapping_add((x as u64).wrapping_mul(y))
        });
        words.into_iter().fold(tail, u64::wrapping_add)
    }
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn u8_dot(a: &[u8], b: &[u64]) -> u64 {
        let end = a.len() / 4 * 4;
        let mut sum = _mm256_setzero_si256();
        for i in (0..end).step_by(4) {
            // SAFETY: four bytes and four u64 words remain in the slices.
            unsafe {
                let x = _mm256_cvtepu8_epi64(_mm_cvtsi32_si128(
                    a.as_ptr().add(i).cast::<i32>().read_unaligned(),
                ));
                let y = _mm256_loadu_si256(b.as_ptr().add(i).cast());
                sum = _mm256_add_epi64(sum, mul64(x, y));
            }
        }
        let mut words = [0u64; 4];
        // SAFETY: output contains exactly 32 writable bytes.
        unsafe {
            _mm256_storeu_si256(words.as_mut_ptr().cast(), sum);
        }
        let tail = a[end..].iter().zip(&b[end..]).fold(0u64, |s, (&a, &b)| {
            s.wrapping_add((a as u64).wrapping_mul(b))
        });
        words.into_iter().fold(tail, u64::wrapping_add)
    }
    #[target_feature(enable = "avx512f,avx512dq")]
    pub(super) unsafe fn i32_dot_512(a: &[i32], b: &[u64]) -> u64 {
        let end = a.len() / 32 * 32;
        let mut sums = [_mm512_setzero_si512(); 4];
        for i in (0..end).step_by(32) {
            for (j, sum) in sums.iter_mut().enumerate() {
                // SAFETY: i+32<=both lengths, and unaligned loads are allowed.
                unsafe {
                    let x =
                        _mm512_cvtepi32_epi64(_mm256_loadu_si256(a.as_ptr().add(i + j * 8).cast()));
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
        // SAFETY: output holds exactly one vector.
        unsafe {
            _mm512_storeu_si512(words.as_mut_ptr().cast(), sum);
        }
        let tail = a[end..].iter().zip(&b[end..]).fold(0u64, |s, (&x, &y)| {
            s.wrapping_add((x as i64 as u64).wrapping_mul(y))
        });
        words.into_iter().fold(tail, u64::wrapping_add)
    }
    #[target_feature(enable = "avx512f,avx512dq")]
    pub(super) unsafe fn u16_dot_512(a: &[u16], b: &[u64]) -> u64 {
        let end = a.len() / 32 * 32;
        let mut sums = [_mm512_setzero_si512(); 4];
        for i in (0..end).step_by(32) {
            for (j, sum) in sums.iter_mut().enumerate() {
                // SAFETY: i+32<=both lengths, and unaligned loads are allowed.
                unsafe {
                    let x =
                        _mm512_cvtepu16_epi64(_mm_loadu_si128(a.as_ptr().add(i + j * 8).cast()));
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
        // SAFETY: output holds exactly one vector.
        unsafe {
            _mm512_storeu_si512(words.as_mut_ptr().cast(), sum);
        }
        let tail = a[end..].iter().zip(&b[end..]).fold(0u64, |s, (&x, &y)| {
            s.wrapping_add((x as i64 as u64).wrapping_mul(y))
        });
        words.into_iter().fold(tail, u64::wrapping_add)
    }
    #[target_feature(enable = "avx2")]
    unsafe fn mul64(a: __m256i, b: __m256i) -> __m256i {
        let low = _mm256_mul_epu32(a, b);
        let cross = _mm256_add_epi64(
            _mm256_mul_epu32(_mm256_srli_epi64::<32>(a), b),
            _mm256_mul_epu32(a, _mm256_srli_epi64::<32>(b)),
        );
        _mm256_add_epi64(low, _mm256_slli_epi64::<32>(cross))
    }
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn i32_dot(a: &[i32], b: &[u64]) -> u64 {
        let end = a.len() / 4 * 4;
        let mut sum = _mm256_setzero_si256();
        for i in (0..end).step_by(4) {
            // SAFETY: i+4<=end<=both lengths; loads are unaligned.
            unsafe {
                let x = _mm256_cvtepi32_epi64(_mm_loadu_si128(a.as_ptr().add(i).cast()));
                let y = _mm256_loadu_si256(b.as_ptr().add(i).cast());
                sum = _mm256_add_epi64(sum, mul64(x, y));
            }
        }
        let mut words = [0u64; 4];
        // SAFETY: output contains exactly 32 writable bytes.
        unsafe {
            _mm256_storeu_si256(words.as_mut_ptr().cast(), sum);
        }
        words
            .into_iter()
            .fold(super::scalar_i32(&a[end..], &b[end..]), u64::wrapping_add)
    }
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn u16_dot(a: &[u16], b: &[u64]) -> u64 {
        let end = a.len() / 4 * 4;
        let mut sum = _mm256_setzero_si256();
        for i in (0..end).step_by(4) {
            // SAFETY: four u16 and four u64 words remain in the slices.
            unsafe {
                let x = _mm256_cvtepu16_epi64(_mm_loadl_epi64(a.as_ptr().add(i).cast()));
                let y = _mm256_loadu_si256(b.as_ptr().add(i).cast());
                sum = _mm256_add_epi64(sum, mul64(x, y));
            }
        }
        let mut words = [0u64; 4];
        // SAFETY: output contains exactly 32 writable bytes.
        unsafe {
            _mm256_storeu_si256(words.as_mut_ptr().cast(), sum);
        }
        let tail = a[end..].iter().zip(&b[end..]).fold(0u64, |s, (&a, &b)| {
            s.wrapping_add((a as u64).wrapping_mul(b))
        });
        words.into_iter().fold(tail, u64::wrapping_add)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prepared_byte_dot_is_exact_with_carries_full_u16_chunks_and_tails() {
        let mut state = 12345u64;
        for bits in [1, 8, 9, 16, 24, 32, 40, 48, 49, 54, 56] {
            let q = 1u64 << bits;
            for n in [0, 1, 63, 64, 65, 127, 128, 137, 65535, 65536, 65537] {
                let mut a = Vec::with_capacity(n);
                let mut b = Vec::with_capacity(n);
                for i in 0..n {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    a.push(if i % 3 == 0 { u16::MAX } else { state as u16 });
                    b.push(match i % 5 {
                        0 => q - 1,
                        1 => q / 2,
                        2 => 0x80808080808080 & (q - 1),
                        _ => state & (q - 1),
                    });
                }
                let expected = a.iter().zip(&b).fold(0u64, |s, (&x, &y)| {
                    s.wrapping_add((x as u64).wrapping_mul(y))
                }) & (q - 1);
                assert_eq!(
                    PreparedU16Query::new(&b, q).unwrap().dot(&a),
                    expected,
                    "bits={bits} n={n}"
                );
            }
        }
        assert!(PreparedU16Query::new(&[], 1).is_err());
        assert!(PreparedU16Query::new(&[], 3).is_err());
        assert!(PreparedU16Query::new(&[], 1 << 57).is_err());
        assert!(PreparedU16Query::new(&[256], 256).is_err());
    }
    #[test]
    fn interleaved_matrix_matches_independent_scalar_across_accumulator_windows() {
        for bits in [8, 16, 54, 56] {
            let q = 1u64 << bits;
            for rows in [4, 68, 2052, 65540] {
                let cols = 32;
                let query: Vec<_> = (0..rows)
                    .map(|i| [q - 1, 0x80808080808080 & (q - 1), 0, q / 2][i % 4])
                    .collect();
                let mut db: Vec<_> = (0..rows * cols)
                    .map(|i| {
                        if i % 3 == 0 {
                            u16::MAX
                        } else {
                            (i as u16).wrapping_mul(173)
                        }
                    })
                    .collect();
                let expected: Vec<_> = db
                    .chunks_exact(rows)
                    .map(|c| {
                        c.iter().zip(&query).fold(0u64, |s, (&a, &b)| {
                            s.wrapping_add((a as u64).wrapping_mul(b))
                        }) & (q - 1)
                    })
                    .collect();
                PreparedU16Query::interleave_columns(&mut db, rows);
                let mut out = vec![0; cols];
                PreparedU16Query::new(&query, q)
                    .unwrap()
                    .multiply_interleaved(&db, &mut out);
                assert_eq!(out, expected, "bits={bits}, rows={rows}");
            }
        }
    }
    fn scalar_dot<T: Copy + Into<u64>>(column: &[T], query: &[u64], q: u64) -> u64 {
        column
            .iter()
            .zip(query)
            .fold(0u64, |s, (&a, &b)| s.wrapping_add(a.into().wrapping_mul(b)))
            & (q - 1)
    }
    #[test]
    fn byte_digits_skip_zero_low_planes_and_reconstruct_exactly() {
        let mut state = 99u64;
        for bits in [8u32, 16, 54, 56] {
            let q = 1u64 << bits;
            let limbs = bits.div_ceil(8) as usize;
            for shift in [0u32, 5, 8, 11, 16, 26, 27, 40, 55] {
                for n in [0usize, 1, 7, 64, 65] {
                    let words: Vec<u64> = (0..n)
                        .map(|i| {
                            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                            let x = if i % 4 == 0 { q - 1 } else { state };
                            x.checked_shl(shift).unwrap_or(0) & (q - 1)
                        })
                        .collect();
                    let (digits, skip) = byte_digits(&words, q);
                    assert_eq!(digits.len() + skip, limbs);
                    assert!(skip < limbs);
                    if n > 0 && shift < bits {
                        assert!(
                            skip >= (shift as usize / 8).min(limbs - 1),
                            "bits={bits} shift={shift}"
                        );
                    }
                    for (i, &w) in words.iter().enumerate() {
                        let rebuilt = digits.iter().enumerate().fold(0u64, |s, (j, d)| {
                            s.wrapping_add((d[i] as i64 as u64).wrapping_shl(8 * (skip + j) as u32))
                        }) & (q - 1);
                        assert_eq!(rebuilt, w, "bits={bits} shift={shift} i={i}");
                    }
                }
            }
        }
    }
    #[test]
    fn lifted_queries_match_scalar_on_dispatched_and_portable_paths() {
        let mut state = 7u64;
        for bits in [16u32, 54, 56] {
            let q = 1u64 << bits;
            for shift in [0u32, 5, 8, 16, 27] {
                for rows in [4usize, 68, 2052] {
                    let query: Vec<u64> = (0..rows)
                        .map(|i| {
                            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                            (if i % 5 == 0 { q - 1 } else { state } << shift) & (q - 1)
                        })
                        .collect();
                    let cols = 32;
                    let col16: Vec<u16> = (0..rows * cols)
                        .map(|i| {
                            if i % 3 == 0 {
                                u16::MAX
                            } else {
                                (i as u16).wrapping_mul(173)
                            }
                        })
                        .collect();
                    let col8: Vec<u8> = col16.iter().map(|&x| x as u8).collect();
                    let expected16: Vec<_> = col16
                        .chunks_exact(rows)
                        .map(|c| scalar_dot(c, &query, q))
                        .collect();
                    let expected8: Vec<_> = col8
                        .chunks_exact(rows)
                        .map(|c| scalar_dot(c, &query, q))
                        .collect();
                    let mut tiles16 = col16.clone();
                    PreparedU16Query::interleave_columns(&mut tiles16, rows);
                    let mut tiles8 = col8.clone();
                    PreparedU16Query::interleave_u8_columns(&mut tiles8, rows);
                    for prepared in [
                        PreparedU16Query::new(&query, q).unwrap(),
                        PreparedU16Query::without_vnni(&query, q),
                    ] {
                        let columns16: Vec<_> =
                            col16.chunks_exact(rows).map(|c| prepared.dot(c)).collect();
                        assert_eq!(
                            columns16, expected16,
                            "bits={bits} shift={shift} rows={rows}"
                        );
                        let columns8: Vec<_> = col8
                            .chunks_exact(rows)
                            .map(|c| prepared.dot_u8(c))
                            .collect();
                        assert_eq!(columns8, expected8);
                        let mut out = vec![0; cols];
                        prepared.multiply_interleaved(&tiles16, &mut out);
                        assert_eq!(out, expected16, "u16 tiles bits={bits} shift={shift}");
                        prepared.multiply_interleaved_u8(&tiles8, &mut out);
                        assert_eq!(out, expected8, "u8 tiles bits={bits} shift={shift}");
                    }
                }
            }
        }
    }
    #[test]
    fn u8_tiles_match_scalar_across_accumulator_windows() {
        for bits in [8, 16, 54, 56] {
            let q = 1u64 << bits;
            for shift in [0u32, 27] {
                for rows in [4, 68, 2052, 65540] {
                    let cols = 32;
                    let query: Vec<_> = (0..rows)
                        .map(|i| {
                            ([q - 1, 0x80808080808080 & (q - 1), 0, q / 2][i % 4] << shift)
                                & (q - 1)
                        })
                        .collect();
                    let db: Vec<u8> = (0..rows * cols)
                        .map(|i| {
                            if i % 3 == 0 {
                                u8::MAX
                            } else {
                                (i as u8).wrapping_mul(173)
                            }
                        })
                        .collect();
                    let expected: Vec<_> = db
                        .chunks_exact(rows)
                        .map(|c| scalar_dot(c, &query, q))
                        .collect();
                    let mut tiles = db.clone();
                    PreparedU16Query::interleave_u8_columns(&mut tiles, rows);
                    for prepared in [
                        PreparedU16Query::new(&query, q).unwrap(),
                        PreparedU16Query::without_vnni(&query, q),
                    ] {
                        let mut out = vec![0; cols];
                        prepared.multiply_interleaved_u8(&tiles, &mut out);
                        assert_eq!(out, expected, "bits={bits} shift={shift} rows={rows}");
                    }
                }
            }
        }
    }
    #[test]
    fn u8_tiles_equal_the_u16_low_plane() {
        let rows = 68;
        let db16: Vec<u16> = (0..rows * 32).map(|i| (i * 37 % 256) as u16).collect();
        let mut tiles16 = db16.clone();
        PreparedU16Query::interleave_columns(&mut tiles16, rows);
        let mut tiles8: Vec<u8> = db16.iter().map(|&x| x as u8).collect();
        PreparedU16Query::interleave_u8_columns(&mut tiles8, rows);
        for (group, chunk) in tiles16.chunks_exact(64).enumerate() {
            let low: Vec<u8> = chunk[..32].iter().flat_map(|w| w.to_le_bytes()).collect();
            assert_eq!(low, tiles8[group * 64..(group + 1) * 64]);
            assert!(chunk[32..].iter().all(|&w| w == 0));
        }
    }
    #[test]
    fn interleaved_u16_forced_portable_matches_scalar() {
        let q = 1u64 << 54;
        let rows = 2052;
        let query: Vec<_> = (0..rows)
            .map(|i| [q - 1, 0x80808080808080 & (q - 1), 0, q / 2][i % 4])
            .collect();
        let db: Vec<u16> = (0..rows * 32)
            .map(|i| (i as u16).wrapping_mul(40503))
            .collect();
        let expected: Vec<_> = db
            .chunks_exact(rows)
            .map(|c| scalar_dot(c, &query, q))
            .collect();
        let mut tiles = db.clone();
        PreparedU16Query::interleave_columns(&mut tiles, rows);
        let mut out = vec![0; 32];
        PreparedU16Query::without_vnni(&query, q).multiply_interleaved(&tiles, &mut out);
        assert_eq!(out, expected);
    }
    #[test]
    fn packed_widths_match_scalar_at_signed_bounds_and_vector_tails() {
        fn check<const BITS: usize, const ROWS: usize, const GROUPS: usize>() {
            for n in (8..=160).step_by(8) {
                let stride = n / 8 * BITS;
                let mut bytes = vec![0u8; ROWS * stride + 8];
                let a: Vec<i32> = (0..ROWS * n)
                    .map(|i| {
                        [
                            -(1 << (BITS - 1)),
                            (1 << (BITS - 1)) - 1,
                            -1,
                            0,
                            1,
                            0x1234567,
                            -0x1234567,
                        ][i % 7]
                    })
                    .collect();
                for (i, &v) in a.iter().enumerate() {
                    for bit in 0..BITS {
                        bytes[(i * BITS + bit) / 8] |=
                            (((v as u32 >> bit) & 1) as u8) << ((i * BITS + bit) % 8);
                    }
                }
                for (i, &v) in a.iter().enumerate() {
                    assert_eq!(read_packed::<BITS>(&bytes, i), v);
                }
                let b: Vec<_> = (0..n)
                    .map(|i| [u64::MAX, 1 << 63, 0, 1, 0x123456789abcdef][i % 5])
                    .collect();
                let expected = std::array::from_fn(|r| scalar_i32(&a[r * n..(r + 1) * n], &b));
                assert_eq!(
                    dot_packed_rows::<BITS, ROWS, GROUPS>(&bytes, stride, &b),
                    expected,
                    "bits={BITS},n={n}"
                );
            }
        }
        check::<27, 4, 4>();
        check::<28, 4, 4>();
        check::<27, 8, 2>();
        check::<28, 8, 2>();
        check::<27, 16, 1>();
        check::<28, 16, 1>();
    }
    #[test]
    fn dispatched_kernels_match_scalar_with_signs_overflow_and_tails() {
        for n in 0..137 {
            let a: Vec<_> = (0..n)
                .map(|i| [i32::MIN, -1, 0, 1, i32::MAX][i % 5])
                .collect();
            let b: Vec<_> = (0..n)
                .map(|i| match i % 7 {
                    0 => u64::MAX,
                    1 => 1 << 31,
                    2 => (1 << 32) - 1,
                    3 => 1 << 63,
                    _ => (i as u64).wrapping_mul(0x9e3779b97f4a7c15),
                })
                .collect();
            assert_eq!(dot_i32(&a, &b), scalar_i32(&a, &b));
            let rows: Vec<_> = (0..4)
                .flat_map(|r| a.iter().map(move |&x| x.wrapping_add(r)))
                .collect();
            let expected_rows = std::array::from_fn(|r| scalar_i32(&rows[r * n..(r + 1) * n], &b));
            assert_eq!(dot_i32_rows4(&rows, &b), expected_rows);
            let c: Vec<_> = (0..n).map(|i| u16::MAX.wrapping_sub(i as u16)).collect();
            let expected = c.iter().zip(&b).fold(0u64, |s, (&a, &b)| {
                s.wrapping_add((a as u64).wrapping_mul(b))
            });
            assert_eq!(dot_u16(&c, &b), expected);
            let e: Vec<u8> = (0..n).map(|i| u8::MAX.wrapping_sub(i as u8)).collect();
            let expected8 = e.iter().zip(&b).fold(0u64, |s, (&a, &b)| {
                s.wrapping_add((a as u64).wrapping_mul(b))
            });
            assert_eq!(dot_u8(&e, &b), expected8);
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("avx2") {
                // SAFETY: features checked; test vectors have matching lengths.
                unsafe {
                    assert_eq!(x86::i32_dot(&a, &b), scalar_i32(&a, &b));
                    assert_eq!(x86::u16_dot(&c, &b), expected);
                    assert_eq!(x86::u8_dot(&e, &b), expected8);
                }
            }
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512dq")
            {
                // SAFETY: features checked; test vectors have matching lengths.
                unsafe {
                    assert_eq!(x86::u8_dot_512(&e, &b), expected8);
                }
            }
        }
    }
    #[test]
    fn packed40_kernels_match_i128_oracle_at_signed_bounds_and_tails() {
        let pack = |vals: &[i64]| -> Vec<u32> {
            assert_eq!(vals.len() % 4, 0);
            let mut out = Vec::with_capacity((vals.len() / 4) * 5);
            for grp in vals.chunks_exact(4) {
                let mut hi4 = 0u32;
                for (lane, &v) in grp.iter().enumerate() {
                    let u = v as u64;
                    out.push(u as u32);
                    hi4 |= (((u >> 32) as u8) as u32) << (lane * 8);
                }
                out.push(hi4);
            }
            out
        };
        let samples = [
            -(1i64 << 39),
            (1i64 << 39) - 1,
            -1i64,
            0i64,
            1i64,
            (0x7fi64 << 32) | 0xdead_beef,
            ((-0x80i64) << 32) | 0x1234_5678,
            (0x01i64 << 32) | 0xffff_ffff,
            ((-0x01i64) << 32),
        ];
        for n in [0usize, 4, 8, 12, 16, 20, 36, 68] {
            let stride = (n / 4) * 5;
            let mut rows_i64 = Vec::with_capacity(4 * n);
            let mut packed_rows = Vec::with_capacity(4 * stride);
            for r in 0..4 {
                let row: Vec<i64> = (0..n)
                    .map(|c| samples[(r * 5 + c * 3 + (c & 3)) % samples.len()])
                    .collect();
                let packed = pack(&row);
                for (i, &v) in row.iter().enumerate() {
                    assert_eq!(read_i40(&packed, i), v, "read_i40 n={n} r={r} i={i}");
                }
                rows_i64.extend_from_slice(&row);
                packed_rows.extend_from_slice(&packed);
            }
            let b: Vec<u64> = (0..n)
                .map(|i| match i % 5 {
                    0 => u64::MAX,
                    1 => 1u64 << 63,
                    2 => 0,
                    3 => 1,
                    _ => (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
                })
                .collect();
            let expected: [u64; 4] = std::array::from_fn(|r| {
                let sum: i128 = rows_i64[r * n..(r + 1) * n]
                    .iter()
                    .zip(&b)
                    .map(|(&x, &y)| (x as i128) * (y as i128))
                    .sum();
                sum as u64
            });
            for r in 0..4 {
                assert_eq!(
                    dot_i40(&packed_rows[r * stride..(r + 1) * stride], &b),
                    expected[r],
                    "dot_i40 n={n} r={r}"
                );
            }
            assert_eq!(dot_i40_rows4(&packed_rows, stride, &b), expected, "n={n}");
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512dq")
            {
                // SAFETY: features verified; four full packed40 rows and matching b.
                let got = unsafe { x86::i40_rows4_512(&packed_rows, stride, &b) };
                assert_eq!(got, expected, "i40_rows4_512 n={n}");
            }
        }
    }
}
