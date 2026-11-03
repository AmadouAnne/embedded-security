# Pre-registration — timing study v2 (ML-KEM decapsulation on Cortex-M4)

Written on 2026-10-28, **before any v2 measurement campaign**. Only smoke tests (≤ 600 trials per binary, used to check the toolchain and to estimate run times) were run before this document; they are excluded from all analyses (`smoke_test: true`).

## 1. Platform and software (fixed)
- Board: NUCLEO-F411RE (STM32F411RE, Cortex-M4F), clocked at 84 MHz from the internal HSI oscillator through the PLL (PQM4 fork `AmadouAnne/pqm4`, branch `nucleo-f411re-sca`, base commit `d2eceac`).
- Compiler: `arm-none-eabi-gcc` 16.2.0 (Arch Linux), PQM4 default flags (`-O3`), except the positive control (`-Os`, see §2).
- Measurement: `DWT->CYCCNT` read immediately before and after one `crypto_kem_dec` call, interrupts disabled around the call (`common/dudect_v2.c`); 38,400-baud UART output after each trial.
- xorshift32 seed `0x2026C0DE` (class choice and corrupted-byte position/value); `randombytes()` is PQM4's deterministic fallback on the F411 (no hardware RNG).

## 2. Configurations
- **9 implementations under test:** ML-KEM-512/768/1024 × `clean` (PQClean), `m4fspeed`, `m4fstack` (PQM4).
- **Positive control:** `ml-kem-512/m4fspeedks` = `m4fspeed` with the pre-KyberSlash division formulas restored in `poly_compress`, `cmp_poly_compress`, `poly_tomsg` and `polyvec_compress`, compiled with `-Os`.
- **Static analysis (done before measurement):** in the 9 linked harnesses, `udiv`/`sdiv` instructions appear only in `main` (decimal formatting of the output, outside the measured window) and in `usart_set_baudrate` (UART set-up). In the control they also appear in the 4 functions above. At `-O1`, `-O2` and `-O3`, the pre-fix formulas compile without any division; only `-Os` keeps them as `udiv`.
- **Three class-1 inputs** (class 0 is always one fixed valid ciphertext):
  - C1: a fresh random byte string;
  - C2: the fixed ciphertext with one byte replaced by a different value;
  - C3: a fresh valid ciphertext from `crypto_kem_enc`.
- 10 binaries × 3 classes = **30 campaigns of N = 100,000 trials** each (classes chosen at random per trial).

## 3. Validity (decided before measuring)
A campaign is valid only if all of the following hold:
- the configuration line was received;
- trial indices are exactly 0…N−1, so no UART line was lost;
- every per-trial correctness check passed: classes 0 and 3 return the encapsulated shared secret, classes 1 and 2 do not return the fixed ciphertext's secret;
- the END line reports N trials and 0 failed checks.

An invalid campaign is kept on disk and rerun once (`run_campaign_v2.sh`). It is never edited or discarded.

## 4. Statistic and decision rule
- Welch's t-test between the cycle counts of class 0 and class 1 (`timing/analyze_v2.py`). **Leakage detected iff |t| > 4.5** (dudect/TVLA convention).
- Degenerate cases are reported explicitly:
  - both classes with zero variance and equal values: t = 0;
  - both classes with zero variance and different values: t = ∞.
- Every result is reported together with the per-class minimum, maximum and number of distinct values.

## 5. Hypotheses
- **H1 (positive control).** For the control `m4fspeedks`, leakage is detected (|t| > 4.5) in C3 at N = 100,000.
- **H2 (implementations under test).** For each of the 9 implementations and each of the 3 classes (27 campaigns), no leakage is detected (|t| ≤ 4.5).
- **H3 (stronger, for the PQM4 assembly implementations).** For `m4fspeed` and `m4fstack` (18 campaigns), every trial of both classes has the same cycle count (zero variance).
- **H4 (integrity).** All 30 campaigns are valid at the first or second attempt.

Exploratory, not pre-registered:
- whether the control also leaks in C1 and C2;
- the distribution of the control's cycle counts;
- `clean` implementations' variance;
- differences in absolute cycle counts between harness versions (code placement).

## 6. Reporting
- Every hypothesis is reported as confirmed or refuted, whatever the outcome.
- All 30 campaigns are reported (table: scheme, class, n per class, min / max / distinct per class, means, variances, t).
- Raw CSV files, meta files with firmware SHA-256, binaries, sources and this document are archived together.
