# Benchmark results

These benchmarks ran on an AWS `r7i.8xlarge` with an Intel Xeon Platinum 8488C processor (16 cores, 32 vCPUs). Linux reported 247.7 GiB of usable RAM. The runs used revision `8a8a40f`, Rust 1.93.0, default features, and 32 Rayon threads.

## Certificate circuit

Each quorum was tested three times with 3,000 registered signers in a depth-12 Merkle tree and ten lotteries per quorum vote. Timings and peak resident memory (RSS) are medians. VK + PK measures verifying-key and proving-key generation together. Used circuit rows exclude lookup table rows.

| Quorum | Runs | k | Used circuit rows | VK + PK Gen (s) | Prove (s) | Verify (ms) | Proof (bytes) | Peak RSS (GiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 | 3 | 19 | 519,259 | 33.41 | 41.92 | 4.53 | 3,600 | 5.57 |
| 512 | 3 | 20 | 1,038,171 | 72.60 | 87.35 | 4.34 | 3,600 | 10.47 |
| 1,024 | 3 | 21 | 2,075,995 | 152.44 | 174.55 | 4.78 | 3,600 | 20.94 |
| 1,944 | 3 | 22 | 3,940,835 | 301.91 | 328.67 | 4.65 | 3,600 | 41.25 |

## IVC circuit

Each chain used the same outer circuit (`k = 19`) for genesis and two recursive steps, with quorum-3 inner certificates (`k = 13`). The table gives per-step medians. The genesis and recursive accumulators serialize to the same size. They use the same fixed-base labels and the same number of fixed-width points and scalars. The fixture measured the size directly at step 2.

| Step | Transcript | k | Used circuit rows | IVC proving (s) | Proof-only verification (ms) | Proof (bytes) | Accumulator (bytes) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 · Genesis | Poseidon | 19 | 379,192 | 43.97 | 18.59 | 7,616 | 5,932 |
| 1 · Recursive | Poseidon | 19 | 379,192 | 44.30 | 18.58 | 7,616 | 5,932 |
| 2 · Recursive | Blake2b | 19 | 379,192 | 44.37 | 7.01 | 7,616 | 5,932 |

Verifying the step-2 proof **together with its carried accumulator** took **10.22 ms**. Each run averaged 100 checks of its own proof and accumulator. The reported time is the median of those three averages.

| Whole-chain measurement | Median |
| --- | ---: |
| IVC verifying and proving key generation | 24.06 s |
| End-to-end test wall time | 166.75 s |
| Peak resident memory | 10.19 GiB |

Whole-chain wall time includes fixture creation, key generation, two inner proofs, three outer proofs, accumulator operations, and repeated verification.

## Native BLS signatures

Criterion collected 100 samples per operation. Batch verification includes deriving the weights, aggregating both the signatures and public keys, and verifying the resulting signature. The fixture signs the same message with repeated key material. Total signature size counts the compressed input signatures at 48 bytes each.

| Operation | Signatures | Time | Total signature size (bytes) |
| --- | ---: | ---: | ---: |
| Sign | 1 | 156.394 µs | 0 |
| Verify | 1 | 872.260 µs | 48 |
| Aggregate and verify | 64 | 2.541 ms | 3,072 |
| Aggregate and verify | 128 | 3.163 ms | 6,144 |
| Aggregate and verify | 256 | 3.999 ms | 12,288 |
| Aggregate and verify | 512 | 5.306 ms | 24,576 |
| Aggregate and verify | 1,024 | 7.877 ms | 49,152 |
| Aggregate and verify | 2,048 | 9.992 ms | 98,304 |

The 2,048-signature result came from a separate run on the same instance using `8a8a40f` with the new batch size added to `benches/bls.rs`.
