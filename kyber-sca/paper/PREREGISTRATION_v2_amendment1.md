# Pre-registration v2 — amendment 1 (second wave)

Written on 2026-11-02, **after** the first wave (`traces/timing/v2/night1_dell/`, 30 campaigns, 2026-10-28/29) and **before any measurement of the second wave**. It records two deviations found while checking the first wave, and one new hypothesis. `PREREGISTRATION_v2.md` stays unchanged; its rules (validity, Welch t, |t| > 4.5, reporting) apply to the second wave as written.

## 1. Deviation A — modified shared source in 12 binaries (our error)

- When the positive control `ml-kem-512/m4fspeedks` was created (2026-10-28), its `polyvec.c` was a symbolic link to `ml-kem-768/m4fspeed/polyvec.c`. The pre-KyberSlash formula was written through that link, so it **also changed the shared file**.
- Scope: the `KYBER_K*320` branch of `polyvec_compress`, used by ML-KEM-512 and ML-KEM-768. The upstream hand-written Barrett multiplication was replaced by `((t<<10)+KYBER_Q/2)/KYBER_Q`.
- Affected binaries: the first-wave `m4fspeed` and `m4fstack` binaries for ML-KEM-512 and ML-KEM-768 (4 implementations × 3 classes = 12).
  - At `-O3`, GCC compiles this division into a multiplication. The static analysis is therefore unchanged: no `udiv` outside `main` and `usart_set_baudrate`.
  - The machine code nevertheless differs from upstream.
- Check: the control now has its own copy of the modified file, and the shared file was restored with `git checkout`. All 30 first-wave binaries were then rebuilt and compared by SHA-256 with the hashes recorded in the first-wave meta files:
  - **18 identical**: all `clean`, all of ML-KEM-1024, and the control;
  - **12 different**: exactly the affected set.
  The build is therefore bit-for-bit reproducible, and the contamination is limited to these 12 binaries.
- Handling:
  - the 12 first-wave campaigns are kept on disk and reported as measurements of a modified build;
  - they are **not** used to decide H2/H3 for these 4 implementations;
  - these 4 implementations are measured again (second wave, part A).

## 2. Deviation B — upstream correctness bug in ML-KEM-1024 `m4fstack`

- First wave, `ml-kem-1024_m4fstack`, class C3:
  - both attempts are invalid, with 220 failed checks each, all in class 1: 220 of 49,830 fresh valid ciphertexts gave a wrong shared secret;
  - the two attempts are identical line by line, so the failure is deterministic.
- Cause: in the PQM4 base commit, `crypto_kem/ml-kem-1024/m4fstack/fastinvntt.S` is a link to the `m4fspeed` inverse NTT, which assumes smaller input bounds. This was fixed upstream in mupq/pqm4 PR #407 ("ML-KEM bugfix: Fix symlink to fastinvntt.S", merged 2026-10-17), which reports the same symptom.
- Handling:
  - H4 is reported as **refuted for the first wave**;
  - the upstream fix (link to `ml-kem-768/m4fstack/fastinvntt.S`) is applied;
  - ML-KEM-1024 `m4fstack` is measured again in C1, C2 and C3 (second wave, part A).
  - ML-KEM-512 `m4fstack` still links to the `m4fspeed` inverse NTT, as upstream does; it had no failed check.

## 3. New observation and hypothesis H5 (formulated after seeing the first wave)

**Observation.** In C3, all 9 implementations show a small deterministic difference between the classes (5 to 15 cycles; for example `ml-kem-512_m4fspeed`: class 0 = 408,577, class 1 = 408,570, each with one distinct value).

For `m4fspeed`, the class-1 count is the same for all ~49,800 different fresh ciphertexts. This points to the code executed **before** the measured call rather than to the ciphertext value:

- class 1 runs `crypto_kem_enc` just before `crypto_kem_dec`;
- class 0 only copies the fixed ciphertext;
- the flash accelerator (ART instruction/data cache) and prefetch state at entry therefore differ.

In C1 and C2, where both classes run short copy loops, the two classes have exactly equal counts.

**Class C4 (matched control, new).** As C3, except that both classes run `crypto_kem_enc` (into a scratch buffer) right before the measured call. Class 0 then copies the fixed ciphertext, class 1 the fresh one. The code executed before the call is the same; only the copied bytes differ.

**H5 (tested on new data only).**
- (a) For each of the 9 implementations under test, no leakage is detected in C4 (|t| ≤ 4.5).
- (b) For `m4fspeed` and `m4fstack`, both classes have the same single cycle count in C4.

If H5 is refuted, the C3 difference is a dependence on the ciphertext. It will be reported as detected leakage, with no reinterpretation.

**H1′ (control).** For `m4fspeedks`, leakage is detected in C4 (|t| > 4.5).

## 4. Second wave (all N = 100,000, seed 0x2026C0DE, same rules as v2)

- **A (15 campaigns):** ML-KEM-512/768 `m4fspeed`, `m4fstack` and ML-KEM-1024 `m4fstack` (fixed), in C1, C2 and C3. H2, H3 and H4 are decided for these implementations on these campaigns.
- **B (10 campaigns):** the 10 binaries (9 implementations under test and the control) in C4. H5 and H1′.
- The order is A, then B, sequential on the same board and server (`run_campaign_v2.sh`). The firmware SHA-256 of every binary is in `prereg_v2_amendment1_2026-11-02/firmware_sha256.txt`.
