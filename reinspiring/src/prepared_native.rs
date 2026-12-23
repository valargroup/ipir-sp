//! Immutable file-backed native preprocessing for a separated packing service.
use crate::{
    lift_ntt::{LiftContext, PreparedLiftOperand},
    native::{NativeParams, NativePreprocessed, NativeSetup},
    native_matrix::{NativeMatrix, Words},
    ReinspiringError,
};
use bytemuck::Pod;
use memmap2::Mmap;
use std::{
    io::{self, Write},
    ops::Deref,
    sync::Arc,
};

pub(crate) enum Storage<T: Pod> {
    Owned(Vec<T>),
    Mapped {
        file: Arc<Mmap>,
        start: usize,
        end: usize,
        marker: std::marker::PhantomData<T>,
    },
}
impl<T: Pod> From<Vec<T>> for Storage<T> {
    fn from(x: Vec<T>) -> Self {
        Self::Owned(x)
    }
}
impl<T: Pod> Deref for Storage<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        match self {
            Self::Owned(x) => x,
            Self::Mapped {
                file, start, end, ..
            } => bytemuck::cast_slice(&file[*start..*end]),
        }
    }
}
impl<'a, T: Pod> IntoIterator for &'a Storage<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
fn bad() -> ReinspiringError {
    ReinspiringError::InvalidParams("invalid native prepared artifact".into())
}
fn word(w: &mut impl Write, n: u64) -> io::Result<()> {
    w.write_all(&n.to_le_bytes())
}

/// Choose the serialized byte width per entry (4 = i32, 5 = Packed40, 8 = i64)
/// without allocating a full-width compiled copy.
fn serialized_word_width(h: &NativeMatrix) -> u64 {
    match &h.words {
        Words::Packed { .. } | Words::Narrow(_) => 4,
        Words::Packed40(_) => {
            if h.cols % 4 == 0 && (h.rows * h.cols) % 8 == 0 {
                5
            } else {
                8
            }
        }
        Words::Wide(x) => {
            if x.iter().all(|&v| i32::try_from(v).is_ok()) {
                4
            } else if h.cols % 4 == 0
                && (h.rows * h.cols) % 8 == 0
                && x.iter()
                    .all(|&v| (-(1i64 << 39)..(1i64 << 39)).contains(&v))
            {
                5
            } else {
                8
            }
        }
    }
}

/// Write validated preprocessing in a CPU-independent, aligned format.
/// Matrices use signed 32-bit, 40-bit (four signed 40-bit entries in five
/// 4-byte-aligned `u32` words), or 64-bit words, so readers need no VBMI
/// capability and can memory-map directly.
///
/// Format magic versions preserve compatibility with older readers:
/// - `RNMAP001` / `RNMAP002`: one-mask / two-mask with 4- or 8-byte words only.
/// - `RNMAP003` / `RNMAP004`: one-mask / two-mask when any block uses 5-byte `Packed40`.
pub fn write(w: &mut impl Write, blocks: &[NativePreprocessed]) -> io::Result<()> {
    let two_mask = blocks.first().is_some_and(|b| b.a_other.is_some());
    if blocks.iter().any(|b| b.a_other.is_some() != two_mask) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mixed preprocessing modes",
        ));
    }
    let widths: Vec<u64> = blocks.iter().map(|b| serialized_word_width(&b.h)).collect();
    let has_packed40 = widths.contains(&5);
    let magic = match (two_mask, has_packed40) {
        (false, false) => b"RNMAP001",
        (true, false) => b"RNMAP002",
        (false, true) => b"RNMAP003",
        (true, true) => b"RNMAP004",
    };
    w.write_all(magic)?;
    word(w, blocks.len() as u64)?;
    for (block, width) in blocks.iter().zip(widths) {
        w.write_all(&block.id)?;
        for &x in &block.a {
            word(w, x)?;
        }
        if let Some(other) = &block.a_other {
            for &x in other {
                word(w, x)?;
            }
        }
        word(w, width)?;
        match (width, &block.h.words) {
            (4, Words::Narrow(x)) => {
                for &v in x.iter() {
                    w.write_all(&v.to_le_bytes())?;
                }
            }
            (5, Words::Packed40(x)) => {
                for &v in x.iter() {
                    w.write_all(&v.to_le_bytes())?;
                }
            }
            (8, Words::Wide(x)) => {
                for &v in x.iter() {
                    w.write_all(&v.to_le_bytes())?;
                }
            }
            (4, _) => {
                // A packed compiler result is converted offline, never on the router.
                let h = block.h.to_compiled();
                for x in h.data {
                    let v = crate::lift_ntt::centered(x, h.q) as i32;
                    w.write_all(&v.to_le_bytes())?;
                }
            }
            (5, _) => {
                let h = block.h.to_compiled();
                for group in h.data.chunks_exact(4) {
                    let mut hi4 = 0u32;
                    for (lane, &x) in group.iter().enumerate() {
                        let v = crate::lift_ntt::centered(x, h.q) as i64 as u64;
                        w.write_all(&(v as u32).to_le_bytes())?;
                        hi4 |= (((v >> 32) as u8) as u32) << (lane * 8);
                    }
                    w.write_all(&hi4.to_le_bytes())?;
                }
            }
            (8, _) => {
                let h = block.h.to_compiled();
                for x in h.data {
                    let v = crate::lift_ntt::centered(x, h.q) as i64;
                    w.write_all(&v.to_le_bytes())?;
                }
            }
            _ => unreachable!("validated serialized width"),
        }
        if let Some(leftover) = &block.leftover {
            word(w, leftover.transforms.len() as u64)?;
            word(w, u64::from(leftover.sum_fits_two))?;
            for limb in &leftover.transforms {
                word(w, limb.len() as u64)?;
                for prime in limb {
                    for &x in prime {
                        word(w, x)?;
                    }
                }
            }
        }
    }
    Ok(())
}

struct Reader {
    file: Arc<Mmap>,
    at: usize,
}
impl Reader {
    fn take(&mut self, n: usize) -> Result<&[u8], ReinspiringError> {
        let end = self.at.checked_add(n).ok_or_else(bad)?;
        let out = self.file.get(self.at..end).ok_or_else(bad)?;
        self.at = end;
        Ok(out)
    }
    fn word(&mut self) -> Result<u64, ReinspiringError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| bad())?,
        ))
    }
    fn storage<T: Pod>(&mut self, n: usize) -> Result<Storage<T>, ReinspiringError> {
        let start = self.at;
        let bytes = n.checked_mul(std::mem::size_of::<T>()).ok_or_else(bad)?;
        bytemuck::try_cast_slice::<u8, T>(self.take(bytes)?).map_err(|_| bad())?;
        Ok(Storage::Mapped {
            file: self.file.clone(),
            start,
            end: self.at,
            marker: std::marker::PhantomData,
        })
    }
}

/// Read an authenticated immutable mapping. The caller must never mutate its inode.
/// `offset` must be eight-byte aligned. The trusted setup fixes all large shapes.
pub fn read(
    file: Mmap,
    offset: usize,
    setup: &NativeSetup,
    count: usize,
) -> Result<Vec<NativePreprocessed>, ReinspiringError> {
    if !cfg!(target_endian = "little") || offset % 8 != 0 || count == 0 || count > 16 {
        return Err(bad());
    }
    let mut r = Reader {
        file: Arc::new(file),
        at: offset,
    };
    let (two_mask, allow_packed40) = match r.take(8)? {
        b"RNMAP001" => (false, false),
        b"RNMAP002" => (true, false),
        b"RNMAP003" => (false, true),
        b"RNMAP004" => (true, true),
        _ => return Err(bad()),
    };
    if r.word()? != count as u64 {
        return Err(bad());
    }
    let p: NativeParams = setup.params().clone();
    let d = p.d();
    let q = p.q();
    let ell = p.ell();
    let primes = [4398046568449u64, 4398046666753, 4398046781441];
    let mut result = Vec::with_capacity(count);
    for _ in 0..count {
        let id: [u8; 32] = r.take(32)?.try_into().map_err(|_| bad())?;
        if id != setup.id() {
            return Err(bad());
        }
        let a = (0..d).map(|_| r.word()).collect::<Result<Vec<_>, _>>()?;
        if a.iter().any(|&x| x >= q) {
            return Err(bad());
        }
        let a_other = if two_mask {
            let other = (0..d).map(|_| r.word()).collect::<Result<Vec<_>, _>>()?;
            if other.iter().any(|&x| x >= q) {
                return Err(bad());
            }
            Some(other)
        } else {
            None
        };
        let words = match r.word()? {
            4 => Words::Narrow(r.storage::<i32>(d * d * ell)?),
            5 if allow_packed40 => {
                let count = d * d * ell;
                if (d * ell) % 4 != 0 || count % 8 != 0 {
                    return Err(bad());
                }
                let x = r.storage::<u32>((count / 4) * 5)?;
                // Every signed 40-bit integer has |val| <= 2^39. Skip faulting
                // mapped pages on load when q / 2 >= 2^39 makes overflow impossible.
                if (q / 2) < (1u64 << 39) {
                    for blk in x.chunks_exact(5) {
                        for val in crate::native_kernel::decode_i40_block(blk.try_into().unwrap()) {
                            if (val as i128).abs() > q as i128 / 2 {
                                return Err(bad());
                            }
                        }
                    }
                }
                Words::Packed40(x)
            }
            8 => {
                let x = r.storage::<i64>(d * d * ell)?;
                if x.iter().any(|&x| (x as i128).abs() > q as i128 / 2) {
                    return Err(bad());
                }
                Words::Wide(x)
            }
            _ => return Err(bad()),
        };
        let leftover = if two_mask {
            None
        } else {
            if r.word()? != ell as u64 {
                return Err(bad());
            }
            let sum_fits_two = match r.word()? {
                0 => false,
                1 => true,
                _ => return Err(bad()),
            };
            let mut transforms = Vec::with_capacity(ell);
            for _ in 0..ell {
                let n = r.word()? as usize;
                if !(2..=3).contains(&n) {
                    return Err(bad());
                }
                let mut limb = Vec::with_capacity(n);
                for &prime in &primes[..n] {
                    let values = (0..d).map(|_| r.word()).collect::<Result<Vec<_>, _>>()?;
                    if values.iter().any(|&x| x >= prime) {
                        return Err(bad());
                    }
                    limb.push(values);
                }
                transforms.push(limb);
            }
            Some(PreparedLiftOperand {
                d,
                q,
                transforms,
                sum_fits_two,
            })
        };
        result.push(NativePreprocessed {
            params: p.clone(),
            id,
            a,
            a_other,
            h: NativeMatrix {
                rows: d,
                cols: d * ell,
                q,
                words,
            },
            leftover,
            lift: LiftContext::new(d, q)?,
        });
    }
    if r.at != r.file.len() {
        return Err(bad());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        native::{NativeKeys, SecretDistribution},
        native_matrix::NativeMatrixStorage,
    };
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
    fn mapping(bytes: &[u8]) -> Mmap {
        let mut out = memmap2::MmapMut::map_anon(bytes.len()).unwrap();
        out.copy_from_slice(bytes);
        out.make_read_only().unwrap()
    }
    #[test]
    fn mapped_native_matches_owned_and_rejects_corruption() {
        let params = NativeParams::new(8, 54, 16, 19, 2, SecretDistribution::Gaussian).unwrap();
        let setup = NativeSetup::new(params.clone(), [42; 32]);
        let masks = (0..8)
            .map(|r| {
                (0..8)
                    .map(|c| ((r * 29 + c * 41 + 1) as u64 * 123456789) % params.q())
                    .collect()
            })
            .collect::<Vec<Vec<_>>>();
        let pre = NativePreprocessed::build(&setup, &masks).unwrap();
        let mut bytes = Vec::new();
        write(&mut bytes, std::slice::from_ref(&pre)).unwrap();
        assert_eq!(&bytes[..8], b"RNMAP001");
        let mapped = read(mapping(&bytes), 0, &setup, 1).unwrap();
        let mut rng = ChaCha20Rng::from_seed([3; 32]);
        let secret = crate::native::NativeSecret::sample(&params, &mut rng);
        let keys = NativeKeys::generate(&setup, &secret, &mut rng).unwrap();
        for bits in [54, 48, 46] {
            let mut words = keys.words();
            let step = 1u64 << (54 - bits);
            for x in &mut words[params.ell() * params.d()..] {
                *x = ((*x + step / 2) / step * step) & (params.q() - 1);
            }
            let keys = NativeKeys::from_words(&setup, &words).unwrap();
            for value in [0, params.q() - 1, 123456789] {
                let input = vec![value; 8];
                let a = pre.pack(&input, &keys).unwrap();
                let b = mapped[0].pack(&input, &keys).unwrap();
                assert_eq!(a.rows(), b.rows());
                let prepared = mapped[0].prepare_keys(&keys).unwrap();
                let split = mapped[0]
                    .prepare_pack(&prepared)
                    .unwrap()
                    .finish(&input)
                    .unwrap();
                assert_eq!(a.rows(), split.rows());
            }
        }
        assert!(read(mapping(&bytes), 0, &NativeSetup::new(params, [1; 32]), 1).is_err());
        assert!(read(mapping(&bytes[..bytes.len() - 1]), 0, &setup, 1).is_err());
        bytes.push(0);
        assert!(read(mapping(&bytes), 0, &setup, 1).is_err());
        bytes.pop();
        bytes[0] ^= 1;
        assert!(read(mapping(&bytes), 0, &setup, 1).is_err());
    }
    #[test]
    fn mapped_two_mask_matches_owned_and_rejects_legacy_mode() {
        let params = NativeParams::new(8, 54, 16, 19, 2, SecretDistribution::Gaussian).unwrap();
        let setup = NativeSetup::new(params.clone(), [52; 32]);
        let masks = (0..8)
            .map(|r| {
                (0..8)
                    .map(|c| ((r * 29 + c * 41 + 1) as u64 * 123456789) % params.q())
                    .collect()
            })
            .collect::<Vec<Vec<_>>>();
        let pre = NativePreprocessed::build_two_mask(&setup, &masks).unwrap();
        let mut bytes = Vec::new();
        write(&mut bytes, std::slice::from_ref(&pre)).unwrap();
        assert_eq!(&bytes[..8], b"RNMAP002");
        let mapped = read(mapping(&bytes), 0, &setup, 1).unwrap();
        let mut rng = ChaCha20Rng::from_seed([83; 32]);
        let secret = crate::native::NativeSecret::sample(&params, &mut rng);
        let keys = NativeKeys::generate_one_key(&setup, &secret, &mut rng).unwrap();
        let input = vec![123456789; 8];
        assert_eq!(
            pre.pack_two_mask(&input, &keys).unwrap().rows(),
            mapped[0].pack_two_mask(&input, &keys).unwrap().rows()
        );
        assert_eq!(
            mapped[0]
                .prepare_pack(&mapped[0].prepare_keys(&keys).unwrap())
                .unwrap()
                .finish_two_mask(&input)
                .unwrap()
                .rows(),
            pre.pack_two_mask(&input, &keys).unwrap().rows()
        );
        assert!(read(mapping(&bytes[..bytes.len() - 1]), 0, &setup, 1).is_err());
        let mut wrong = bytes.clone();
        wrong[..8].copy_from_slice(b"RNMAP001");
        assert!(read(mapping(&wrong), 0, &setup, 1).is_err());
    }
    #[test]
    fn mapped_packed40_roundtrips_versioned_magic_mixed_blocks_and_bounds() {
        let params = NativeParams::new(8, 54, 8, 27, 1, SecretDistribution::Gaussian).unwrap();
        let setup = NativeSetup::new(params.clone(), [77; 32]);
        let masks = (0..8)
            .map(|r| {
                (0..8)
                    .map(|c| ((r * 29 + c * 41 + 1) as u64 * 98765432101) % params.q())
                    .collect()
            })
            .collect::<Vec<Vec<_>>>();

        let make_block = |two_mask: bool, peak: u64| {
            let mut b = if two_mask {
                NativePreprocessed::build_two_mask(&setup, &masks).unwrap()
            } else {
                NativePreprocessed::build(&setup, &masks).unwrap()
            };
            let mut compiled = b.h.to_compiled();
            for v in &mut compiled.data {
                *v = 1;
            }
            compiled.data[0] = peak;
            compiled.data[1] = params.q() - peak;
            b.h = NativeMatrix::from_compiled(compiled).unwrap();
            b
        };

        // Check both one-mask (RNMAP003) and two-mask (RNMAP004) with mixed
        // widths [I32, Packed40, I64] and a nonzero 8-byte-aligned offset.
        for two_mask in [false, true] {
            let b_i32 = make_block(two_mask, 1u64 << 20);
            let b_p40 = make_block(two_mask, 1u64 << 35);
            let b_i64 = make_block(two_mask, 1u64 << 45);
            assert_eq!(b_p40.matrix_storage(), NativeMatrixStorage::Packed40);
            assert_eq!(b_p40.h.storage_bytes(), 8 * 8 * 5);
            assert_eq!(b_i64.matrix_storage(), NativeMatrixStorage::I64);
            assert_eq!(b_i64.h.storage_bytes(), 8 * 8 * 8);

            // Verify serialized width-5 payload is exactly 37.5% smaller than width-8.
            let mut bytes_p40 = Vec::new();
            let mut bytes_i64 = Vec::new();
            write(&mut bytes_p40, std::slice::from_ref(&b_p40)).unwrap();
            write(&mut bytes_i64, std::slice::from_ref(&b_i64)).unwrap();
            let expected_magic: &[u8; 8] = if two_mask { b"RNMAP004" } else { b"RNMAP003" };
            assert_eq!(&bytes_p40[..8], expected_magic);
            assert_eq!(
                bytes_i64.len() - bytes_p40.len(),
                (8 * 8 * 8) - (8 * 8 * 5),
                "width-5 must save 3 bytes per entry (37.5% of i64 matrix)"
            );

            // Legacy RNMAP001/RNMAP002 headers must reject width-5 blocks.
            let mut legacy = bytes_p40.clone();
            legacy[..8].copy_from_slice(if two_mask { b"RNMAP002" } else { b"RNMAP001" });
            assert!(read(mapping(&legacy), 0, &setup, 1).is_err());
            // Truncation must fail.
            assert!(read(mapping(&bytes_p40[..bytes_p40.len() - 4]), 0, &setup, 1).is_err());

            // Mixed-width multi-block payload at nonzero aligned offset = 16.
            let blocks = vec![b_i32, b_p40, b_i64];
            let mut payload = vec![0xAAu8; 16];
            write(&mut payload, &blocks).unwrap();
            assert_eq!(&payload[16..24], expected_magic);
            let mapped = read(mapping(&payload), 16, &setup, 3).unwrap();
            assert_eq!(mapped[0].matrix_storage(), NativeMatrixStorage::I32);
            assert_eq!(mapped[1].matrix_storage(), NativeMatrixStorage::Packed40);
            assert_eq!(mapped[2].matrix_storage(), NativeMatrixStorage::I64);

            let mut rng = ChaCha20Rng::from_seed([99; 32]);
            let secret = crate::native::NativeSecret::sample(&params, &mut rng);
            let input = vec![42424242; 8];
            if two_mask {
                let keys = NativeKeys::generate_one_key(&setup, &secret, &mut rng).unwrap();
                for (owned, mm) in blocks.iter().zip(&mapped) {
                    assert_eq!(
                        owned.pack_two_mask(&input, &keys).unwrap().rows(),
                        mm.pack_two_mask(&input, &keys).unwrap().rows()
                    );
                }
            } else {
                let keys = NativeKeys::generate(&setup, &secret, &mut rng).unwrap();
                for (owned, mm) in blocks.iter().zip(&mapped) {
                    assert_eq!(
                        owned.pack(&input, &keys).unwrap().rows(),
                        mm.pack(&input, &keys).unwrap().rows()
                    );
                }
            }
        }

        // Small-q bound check: when q / 2 < 2^39, an out-of-range signed 40-bit
        // entry in the file must be rejected on read.
        let small_params =
            NativeParams::new(8, 34, 8, 17, 2, SecretDistribution::Gaussian).unwrap();
        let small_setup = NativeSetup::new(small_params.clone(), [88; 32]);
        let small_masks: Vec<Vec<u64>> = (0..8)
            .map(|r| {
                (0..8)
                    .map(|c| ((r * 17 + c * 31 + 1) as u64 * 12345) % small_params.q())
                    .collect()
            })
            .collect();
        let mut small_pre = NativePreprocessed::build_two_mask(&small_setup, &small_masks).unwrap();
        let mut compiled = small_pre.h.to_compiled();
        compiled.data[0] = (1u64 << 32) + 5; // Fits in 34-bit q (> i32::MAX), picks Packed40.
        small_pre.h = NativeMatrix::from_compiled(compiled).unwrap();
        assert_eq!(small_pre.matrix_storage(), NativeMatrixStorage::Packed40);
        let mut small_bytes = Vec::new();
        write(&mut small_bytes, std::slice::from_ref(&small_pre)).unwrap();
        assert!(read(mapping(&small_bytes), 0, &small_setup, 1).is_ok());

        // Corrupt high byte of entry 0 to 0x40 (value >= 2^38 > q/2 = 2^33).
        let header_and_masks = 8 + 8 + 32 + 2 * 8 * 8 + 8; // magic + count + id + a + a_other + width
        small_bytes[header_and_masks + 16] = 0x40;
        assert!(read(mapping(&small_bytes), 0, &small_setup, 1).is_err());
    }
}
