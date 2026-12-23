use simplepir_kernel::{ChunkedSplitKernel, FirstDimKernel, ScalarKernel, ToU64, U16Avx512Kernel};

fn u128_oracle<T: Copy + ToU64>(db: &[T], rows: usize, query: &[u64], q: u64) -> Vec<u64> {
    db.chunks_exact(rows)
        .map(|col| {
            (col.iter()
                .zip(query)
                .map(|(&a, &b)| u128::from(a.to_u64()) * u128::from(b))
                .sum::<u128>()
                % u128::from(q)) as u64
        })
        .collect()
}

fn check_u16(kernel: &mut impl FirstDimKernel<u16>) {
    for (rows, cols) in [(1, 1), (63, 2), (64, 4), (4097, 3)] {
        let db: Vec<u16> = (0..rows * cols)
            .map(|i| {
                let col = i / rows;
                let row = i % rows;
                ((row * 171 + col * 257 + 65535) ^ (row * 13)) as u16
            })
            .collect();
        kernel.try_prepare(&db, rows, cols).unwrap();
        for q in [
            2,
            4,
            256,
            1u64 << 32,
            1u64 << 33,
            1u64 << 54,
            1u64 << 56,
            1u64 << 63,
        ] {
            for case in 0..7 {
                let query: Vec<u64> = (0..rows)
                    .map(|i| match case {
                        0 => 0,
                        1 => q - 1,
                        // 44-bit dithered Enhance-style shifted query when q >= 2^54.
                        2 if q >= (1u64 << 54) => {
                            (((i as u64).wrapping_mul(98765432101) & ((1u64 << 44) - 1)) << 10)
                                & (q - 1)
                        }
                        // 28-bit dithered P8-style shifted query when q >= 2^54.
                        3 if q >= (1u64 << 54) => {
                            (((i as u64).wrapping_mul(192837465) & ((1u64 << 28) - 1)) << 26)
                                & (q - 1)
                        }
                        // Exact 32-bit active crossover (shift = 22 at q = 2^54 -> u32 path).
                        4 if q >= (1u64 << 54) => {
                            (((i as u64).wrapping_mul(0x9e37_79b9) | 1) << 22) & (q - 1)
                        }
                        // Exact 33-bit active crossover (shift = 21 at q = 2^54 -> u64 path).
                        5 if q >= (1u64 << 54) => {
                            (((i as u64).wrapping_mul(0x9e37_79b9) | 1) << 21) & (q - 1)
                        }
                        _ => (i as u64).wrapping_mul(1234567891011) & (q - 1),
                    })
                    .collect();
                let mut out = vec![q - 1; cols];
                kernel
                    .try_multiply_power_of_two(q, &db, rows, cols, &query, &mut out)
                    .unwrap();
                let expected = u128_oracle(&db, rows, &query, q);
                assert_eq!(out, expected, "rows={rows} cols={cols} q={q} case={case}");
            }
        }
    }
    for (q, rows, cols, db, query, mut out) in [
        (8, 0, 1, vec![], vec![], vec![0]),
        (8, 1, 0, vec![], vec![0], vec![]),
        (7, 1, 1, vec![1], vec![0], vec![0]),
        (8, 1, 1, vec![1], vec![8], vec![0]),
        (8, 2, 1, vec![1], vec![0], vec![0]),
    ] {
        assert!(kernel
            .try_multiply_power_of_two(q, &db, rows, cols, &query, &mut out)
            .is_err());
    }
}

fn check_generic<T: Copy + ToU64>(
    kernel: &mut impl FirstDimKernel<T>,
    rows: usize,
    cols: usize,
    db: Vec<T>,
) {
    kernel.try_prepare(&db, rows, cols).unwrap();
    let q = 1u64 << 54;
    // Zero-query short-circuit works for every element type, including u64.
    let zero_query = vec![0u64; rows];
    let mut out = vec![q - 1; cols];
    kernel
        .try_multiply_power_of_two(q, &db, rows, cols, &zero_query, &mut out)
        .unwrap();
    assert_eq!(out, vec![0u64; cols]);

    for shift in [0u32, 10, 21, 22, 26, 53] {
        let query: Vec<u64> = (0..rows)
            .map(|i| (((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1) << shift) & (q - 1))
            .collect();
        let mut out = vec![q - 1; cols];
        kernel
            .try_multiply_power_of_two(q, &db, rows, cols, &query, &mut out)
            .unwrap();
        let expected = u128_oracle(&db, rows, &query, q);
        assert_eq!(out, expected, "shift={shift}");
    }
}

#[test]
fn cpu_native_modulus_matches_integer_oracle() {
    check_u16(&mut ScalarKernel);
    check_u16(&mut ChunkedSplitKernel::default());
    // U16Avx512Kernel must always succeed, using AVX-512 when supported and
    // delegating to the portable chunked kernel otherwise.
    check_u16(&mut U16Avx512Kernel::default());

    check_generic::<u8>(
        &mut ChunkedSplitKernel::default(),
        4097,
        5,
        (0..4097 * 5).map(|i| (i * 37 + 11) as u8).collect(),
    );
    check_generic::<u32>(
        &mut ChunkedSplitKernel::default(),
        1029,
        4,
        (0..1029 * 4)
            .map(|i| (i as u32).wrapping_mul(0x9e37_79b9).wrapping_add(17))
            .collect(),
    );
    check_generic::<u64>(
        &mut ChunkedSplitKernel::default(),
        131,
        3,
        (0..131 * 3)
            .map(|i| (i as u64).wrapping_mul(0x1234_5678_9abc_def1))
            .collect(),
    );
}

#[test]
fn multi_window_vnni_boundary_matches_integer_oracle() {
    // Exercise 65,535 / 65,536 / 65,537 / 70,003 rows with worst-case signed
    // radix-256 digit magnitude (128, i.e., -128 in signed byte representation)
    // and maximum u16 database entries so each 65,536-row VNNI accumulator
    // window hits its tightest theoretical bound (65536 * 255 * 128 < i32::MAX).
    let cols = 2;
    let cases: &[(u64, u64)] = &[
        // Digit 0 = -128 (magnitude 128), skip = 0.
        (1u64 << 54, 128),
        // Digit 2 = -128 with two trailing zero bytes (skip = 2).
        (1u64 << 54, 128u64 << 16),
        // Alternating carry chain hitting -128 across all 7 bytes at q = 2^56.
        (1u64 << 56, 0x7F_7F7F_7F7F_7F80),
    ];

    for &rows in &[65_535usize, 65_536, 65_537, 70_003] {
        let db: Vec<u16> = vec![u16::MAX; rows * cols];
        for &(q, val) in cases {
            let query = vec![val; rows];
            let expected = u128_oracle(&db, rows, &query, q);

            let mut out = vec![0; cols];
            ChunkedSplitKernel::default()
                .try_multiply_power_of_two(q, &db, rows, cols, &query, &mut out)
                .unwrap();
            assert_eq!(out, expected, "chunked rows={rows} q={q} val={val:#x}");

            let mut out = vec![0; cols];
            U16Avx512Kernel::default()
                .try_multiply_power_of_two(q, &db, rows, cols, &query, &mut out)
                .unwrap();
            assert_eq!(out, expected, "avx512 rows={rows} q={q} val={val:#x}");
        }
    }
}

#[cfg(feature = "cuda")]
#[test]
#[ignore = "requires NVIDIA GPU and NVRTC"]
fn cuda_native_modulus_matches_integer_oracle() {
    check_u16(&mut simplepir_kernel::cuda::CudaKernel::new(0).unwrap());
}
