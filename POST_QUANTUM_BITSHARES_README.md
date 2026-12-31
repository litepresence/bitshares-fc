# post-quantum-bitshares Branch — Deviation Register (bitshares-fc)

This branch carries the fc crypto library for BTS-PQ-1 (WP-C0, WP-C1) and BTS-PQ-S1 (bech32m bts1 codec for KA-1).

## External Standards Deviations

| ID | Standard | Deviation | Rationale | Status |
|----|----------|-----------|-----------|--------|
| D-FC-01 | FIPS 203 | ML-KEM-1024 decapsulation returns error on invalid ciphertext (no implicit rejection) | Explicit error return matches OpenSSL 3.5 provider behavior; constant-time | Documented |
| D-FC-02 | FIPS 204 | ML-DSA-87 verify returns bool not enum | Simplifies C++ caller logic; enum available internally | Documented |
| D-FC-03 | FIPS 205 | SLH-DSA-128s only (not 128f, 192f, 256f) | 128s matches CNSA 2.0 L1; others reserved for agility | Documented |

## A3 Repair Specification Deviations

| ID | A3 Section | Deviation | Rationale | Status |
|----|------------|-----------|-----------|--------|
| D-FC-04 | §2.5 | FC_PQ_BACKEND_AWSLC guard for AWS-LC backend; OpenSSL 3.5 default | AWS-LC provides constant-time; OpenSSL 3.5 is system default | Implemented |
| D-FC-05 | §2.5 | liboqs remains functional secondary backend when FC_PQ_REQUIRE_DUAL_VERIFIER | Dual-verifier independence satisfied; liboqs provides independent implementation | Implemented |
| D-FC-06 | §4.3 | SLH-DSA stateless (no per-signature state) | Correction from A1/A2 warning; SLH-DSA is FIPS 205 stateless | Documented |

## S1 Stealth/Track-B Deviations

| ID | Spec | Deviation | Rationale | Status |
|----|------|-----------|-----------|--------|
| D-FC-07 | BSIP-156 | bech32m bts1 address codec added (8791-byte prefix) | KA-1 Fork 3 requirement; fail-closed sender verification | Implemented |

## Gate G1 Status

Same as core — all external conditions blocked pending coordination.

## Test Status

- All PQ KAT tests pass (ACVP vectors pinned)
- ML-DSA-87: keyGen seed byte-equality, sign/verify round-trips, negative sigVer rejection
- ML-KEM-1024: keypair, encaps/decaps, known-ciphertext decapsulation
- SLH-DSA-128s: sign/verify round-trips
- Argon2id: 64 MiB light-tier / 256 MiB high-tier memory floor enforced
- Timing tests: BTS_RUN_PQ_TIMING_TESTS=1 for dudect (nightly only)

## Build Requirements

- Ubuntu 24.04
- OpenSSL 3.5 development headers
- CMake 3.16+
- C++20
- Optional: AWS-LC (FC_PQ_BACKEND_AWSLC=ON)

## Merge Target

`litepresence/bitshares-fc` `post-quantum-bitshares` via git proxy.
Pinned as submodule in bitshares-core @ 4d8bf24.