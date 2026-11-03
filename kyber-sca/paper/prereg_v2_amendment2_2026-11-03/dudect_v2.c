// SPDX-License-Identifier: Apache-2.0 or CC0-1.0
//
// Timing side-channel harness for crypto_kem_dec, version 2 of common/dudect.c (which is kept
// unchanged: it produced the first campaign). Same measurement (DWT->CYCCNT around one
// crypto_kem_dec call, interrupts disabled), plus:
//   - the class-1 input is selected at compile time (DUDECT_CLASS):
//       1: fresh random byte string            (almost certainly invalid: implicit rejection)
//       2: the fixed valid ciphertext with ONE byte replaced by a different random value
//          (invalid in a single position: implicit rejection)
//       3: a fresh VALID ciphertext from crypto_kem_enc (accept path, different message)
//       4: as 3, but class 0 also runs crypto_kem_enc before the measured call (added on
//          2026-11-02 after the first campaign, see paper/PREREGISTRATION_v2_amendment1.md)
//       5: as 4, but class 1 copies an identical copy of the fixed ciphertext (A/A test,
//          added on 2026-11-03, see paper/PREREGISTRATION_v2_amendment2.md)
//     class 0 is always the same fixed valid ciphertext;
//   - every output line carries the trial index, so lost UART lines are detected host-side;
//   - every trial is checked: class 0 and class 3 must return the encapsulated shared secret,
//     classes 1 and 2 must NOT return the fixed ciphertext's shared secret (rejection happened);
//   - the xorshift32 seed is a compile-time constant printed in the header (rerunnable campaign).
// Output:  CFG,<scheme>,class=<k>,n=<N>,seed=<hex>   then   <idx>,<cls>,<cycles>,<ok>
//          per trial, then END,<n_trials>,<n_failed_checks>.
#include "api.h"
#include "hal.h"
#include "randombytes.h"

#include <stdint.h>
#include <string.h>

#define PASTER(x, y) x##y
#define EVALUATOR(x, y) PASTER(x, y)
#define NAMESPACE(fun) EVALUATOR(MUPQ_NAMESPACE, fun)
#define STR2(x) #x
#define STR(x) STR2(x)

#define MUPQ_CRYPTO_BYTES           NAMESPACE(CRYPTO_BYTES)
#define MUPQ_CRYPTO_PUBLICKEYBYTES  NAMESPACE(CRYPTO_PUBLICKEYBYTES)
#define MUPQ_CRYPTO_SECRETKEYBYTES  NAMESPACE(CRYPTO_SECRETKEYBYTES)
#define MUPQ_CRYPTO_CIPHERTEXTBYTES NAMESPACE(CRYPTO_CIPHERTEXTBYTES)

#define MUPQ_crypto_kem_keypair NAMESPACE(crypto_kem_keypair)
#define MUPQ_crypto_kem_enc     NAMESPACE(crypto_kem_enc)
#define MUPQ_crypto_kem_dec     NAMESPACE(crypto_kem_dec)

#ifndef DUDECT_CLASS
#error "DUDECT_CLASS must be 1 (random bytes), 2 (one corrupted byte), 3 (fresh valid ciphertext) 4 (class 3 with matched code before the call) or 5 (A/A test)"
#endif
#ifndef DUDECT_NUM_TRACES
#define DUDECT_NUM_TRACES 100000L
#endif
#ifndef DUDECT_SEED
#define DUDECT_SEED 0x2026C0DEu
#endif

#define DEMCR              (*(volatile uint32_t *)0xE000EDFCu)
#define DWT_CTRL           (*(volatile uint32_t *)0xE0001000u)
#define DWT_CYCCNT         (*(volatile uint32_t *)0xE0001004u)
#define DEMCR_TRCENA       (1u << 24)
#define DWT_CTRL_CYCCNTENA (1u << 0)

static void dwt_init(void) {
  DEMCR |= DEMCR_TRCENA;
  DWT_CYCCNT = 0;
  DWT_CTRL |= DWT_CTRL_CYCCNTENA;
}

/* xorshift32: class choice and corrupted-byte position/value only (no security role). */
static uint32_t xrand_state = DUDECT_SEED;
static uint32_t xrand(void) {
  uint32_t x = xrand_state;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  xrand_state = x;
  return x;
}

static int put_u32(char *buf, uint32_t v) {
  char tmp[10];
  int n = 0, pos = 0;
  do {
    tmp[n++] = (char)('0' + (v % 10u));
    v /= 10u;
  } while (v > 0);
  while (n > 0) buf[pos++] = tmp[--n];
  return pos;
}

/* One hal_send_str() per trial ("<idx>,<cls>,<cycles>,<ok>"; hal_send_str appends '\n'). */
static void send_trial(uint32_t idx, int cls, uint32_t cycles, int ok) {
  char buf[40];
  int pos = put_u32(buf, idx);
  buf[pos++] = ',';
  buf[pos++] = (char)('0' + cls);
  buf[pos++] = ',';
  pos += put_u32(buf + pos, cycles);
  buf[pos++] = ',';
  buf[pos++] = (char)('0' + ok);
  buf[pos] = '\0';
  hal_send_str(buf);
}

int main(void) {
  unsigned char pk[MUPQ_CRYPTO_PUBLICKEYBYTES];
  unsigned char sk[MUPQ_CRYPTO_SECRETKEYBYTES];
  unsigned char ss[MUPQ_CRYPTO_BYTES];
  unsigned char ss_fixed[MUPQ_CRYPTO_BYTES];
  unsigned char ss_expected[MUPQ_CRYPTO_BYTES];
  unsigned char ct_fixed[MUPQ_CRYPTO_CIPHERTEXTBYTES];
  unsigned char ct[MUPQ_CRYPTO_CIPHERTEXTBYTES];
#if DUDECT_CLASS == 4 || DUDECT_CLASS == 5
  unsigned char ct_fresh[MUPQ_CRYPTO_CIPHERTEXTBYTES];
  unsigned char ss_fresh[MUPQ_CRYPTO_BYTES];
#endif
#if DUDECT_CLASS == 5
  unsigned char ct_fixed2[MUPQ_CRYPTO_CIPHERTEXTBYTES];
  unsigned char ss_fixed2[MUPQ_CRYPTO_BYTES];
#endif
  char line[96];
  uint32_t i, failed = 0;
  int pos;

  hal_setup(CLOCK_BENCHMARK);
  hal_send_str("==========================");
  dwt_init();

  /* Fixed keypair and fixed valid ciphertext for the whole campaign. */
  MUPQ_crypto_kem_keypair(pk, sk);
  MUPQ_crypto_kem_enc(ct_fixed, ss_fixed, pk);
  MUPQ_crypto_kem_dec(ss, ct_fixed, sk);
  if (memcmp(ss, ss_fixed, sizeof ss) != 0) {
    hal_send_str("ERROR,fixed ciphertext does not decapsulate correctly");
    hal_send_str("#");
    return 1;
  }
#if DUDECT_CLASS == 5
  memcpy(ct_fixed2, ct_fixed, sizeof ct_fixed2);
  memcpy(ss_fixed2, ss_fixed, sizeof ss_fixed2);
#endif

  pos = 0;
  memcpy(line + pos, "CFG,", 4); pos += 4;
#ifndef DUDECT_SCHEME_NAME
#define DUDECT_SCHEME_NAME "unknown"
#endif
  memcpy(line + pos, DUDECT_SCHEME_NAME, sizeof(DUDECT_SCHEME_NAME) - 1); pos += (int)sizeof(DUDECT_SCHEME_NAME) - 1;
  memcpy(line + pos, ",class=", 7); pos += 7;
  line[pos++] = (char)('0' + DUDECT_CLASS);
  memcpy(line + pos, ",n=", 3); pos += 3;
  pos += put_u32(line + pos, (uint32_t)DUDECT_NUM_TRACES);
  memcpy(line + pos, ",seed=", 6); pos += 6;
  pos += put_u32(line + pos, (uint32_t)DUDECT_SEED);
  line[pos] = '\0';
  hal_send_str(line);
  hal_send_str("BEGIN");

  for (i = 0; i < (uint32_t)DUDECT_NUM_TRACES; i++) {
    int cls = (int)(xrand() & 1u);
    int ok;
    uint32_t t0, t1;

#if DUDECT_CLASS == 4 || DUDECT_CLASS == 5
    /* Matched control for class 3: BOTH classes run crypto_kem_enc right before the measured
     * call, then copy either the fixed ciphertext (class 0) or the fresh one (class 1).
     * The code executed before crypto_kem_dec is the same in both classes; only the copied
     * ciphertext differs. */
    MUPQ_crypto_kem_enc(ct_fresh, ss_fresh, pk);
    if (cls == 0) {
      memcpy(ct, ct_fixed, sizeof ct);
      memcpy(ss_expected, ss_fixed, sizeof ss_expected);
    } else {
#if DUDECT_CLASS == 4
      memcpy(ct, ct_fresh, sizeof ct);
      memcpy(ss_expected, ss_fresh, sizeof ss_expected);
#else
      /* class 5 (A/A test): same code path as class 4, but class 1 copies an identical copy
       * of the fixed ciphertext stored in another buffer: both classes decapsulate the same
       * bytes, only the branch and the source address of the copy differ. */
      memcpy(ct, ct_fixed2, sizeof ct);
      memcpy(ss_expected, ss_fixed2, sizeof ss_expected);
#endif
    }
#else
    if (cls == 0) {
      memcpy(ct, ct_fixed, sizeof ct);
      memcpy(ss_expected, ss_fixed, sizeof ss_expected);
    } else {
#if DUDECT_CLASS == 1
      size_t j = 0;
      while (j < sizeof ct) {
        uint32_t r = xrand();
        size_t chunk = (sizeof ct - j < 4) ? (sizeof ct - j) : 4;
        memcpy(ct + j, &r, chunk);
        j += chunk;
      }
#elif DUDECT_CLASS == 2
      uint32_t r = xrand();
      size_t p = (size_t)(r % (uint32_t)sizeof ct);
      uint8_t delta = (uint8_t)(1u + ((r >> 16) % 255u)); /* 1..255: the byte always changes */
      memcpy(ct, ct_fixed, sizeof ct);
      ct[p] ^= delta;
#elif DUDECT_CLASS == 3
      MUPQ_crypto_kem_enc(ct, ss_expected, pk);
#else
#error "unknown DUDECT_CLASS"
#endif
    }
#endif

    __asm__ volatile("cpsid i" ::: "memory");
    t0 = DWT_CYCCNT;
    MUPQ_crypto_kem_dec(ss, ct, sk);
    t1 = DWT_CYCCNT;
    __asm__ volatile("cpsie i" ::: "memory");

#if DUDECT_CLASS == 3 || DUDECT_CLASS == 4 || DUDECT_CLASS == 5
    ok = (memcmp(ss, ss_expected, sizeof ss) == 0);
#else
    ok = (cls == 0) ? (memcmp(ss, ss_fixed, sizeof ss) == 0) : (memcmp(ss, ss_fixed, sizeof ss) != 0);
#endif
    if (!ok) failed++;
    send_trial(i, cls, t1 - t0, ok);
  }

  pos = 0;
  memcpy(line + pos, "END,", 4); pos += 4;
  pos += put_u32(line + pos, i);
  line[pos++] = ',';
  pos += put_u32(line + pos, failed);
  line[pos] = '\0';
  hal_send_str(line);
  hal_send_str("#");
  return 0;
}
