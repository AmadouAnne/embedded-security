# Pre-registration v2 — amendment 2 (A/A test, class C5)

Written on 2026-11-03, **after** the second wave (`traces/timing/v2/night2_dell/`, 25 campaigns, all valid) and **before any measurement of class C5**. The rules of `PREREGISTRATION_v2.md` (validity, Welch t, |t| > 4.5, reporting) apply unchanged.

## 1. Observation that motivates C5

In the matched control C4, H5(a) holds for 7 of the 9 implementations. It is refuted for two:

| Implementation | Class 0 (fixed ciphertext) | Class 1 (fresh ciphertexts) | t |
|---|---|---|---|
| ML-KEM-768 `m4fspeed` | 672,929 cycles (50,150 trials); 672,932 cycles (20 trials) | 672,932 cycles (49,830 trials) | −11,216 |
| ML-KEM-1024 `m4fspeed` | 1,046,489 cycles (50,160 trials); 1,046,490 cycles (10 trials) | 1,046,490 cycles (49,830 trials) | −15,863 |

The class-1 count is the same for 49,830 different fresh ciphertexts. Two explanations remain:

- **(i)** the decapsulation time depends on the ciphertext, and the fixed ciphertext happens to be a special case;
- **(ii)** the difference comes from the harness: the branch taken and the source address of the copy before the measured call differ between the classes, and the resulting flash prefetch / ART cache state changes the measured time by a few cycles.

## 2. Class C5 (A/A test)

C5 is identical to C4 (both classes run `crypto_kem_enc` before the measured call), except for one thing. Class 1 copies `ct_fixed2`, a byte-for-byte copy of the fixed ciphertext made once at start-up and stored in another buffer, instead of the fresh ciphertext.

- Both classes therefore decapsulate **the same bytes**.
- Only the branch and the source address of the copy differ, exactly as in C4.

Binaries `bin/<scheme>_dudectv2c5.hex`; SHA-256 values in `prereg_v2_amendment2_2026-11-03/firmware_sha256.txt`. The C1–C4 binaries were rebuilt after the change and are byte-identical to those of amendment 1.

## 3. Campaigns (N = 100,000, seed 0x2026C0DE)

- ML-KEM-768 `m4fspeed` and ML-KEM-1024 `m4fspeed`: the two implementations with a C4 difference;
- ML-KEM-512 `m4fspeed` and ML-KEM-768 `m4fstack`: witnesses with no C4 difference.

They run in this order on the same board and server (`run_campaign_v2.sh`).

## 4. Decision rule (fixed now)

**H6.** For ML-KEM-768 and ML-KEM-1024 `m4fspeed`, C5 shows a difference (|t| > 4.5) with the same sign as in C4 (class 0 faster).

- **H6 confirmed:** the C4 difference is attributed to the harness, explanation (ii). It is reported as a measurement artefact, together with the C5 evidence.
- **H6 refuted** (|t| ≤ 4.5 in C5): the C4 difference depends on the ciphertext, explanation (i). It is reported as **detected leakage** of these two implementations under the v2 rule.
- **Mixed outcome** (the difference persists with the opposite sign, or in only one of the two): reported as such, with no attribution.

**H6′ (witnesses).** For ML-KEM-512 `m4fspeed` and ML-KEM-768 `m4fstack`, |t| ≤ 4.5 in C5.
