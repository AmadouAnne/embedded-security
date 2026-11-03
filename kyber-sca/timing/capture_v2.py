#!/usr/bin/env python3
"""Flash one dudect_v2 binary, capture its whole output and check its integrity.

Writes <out>.csv (idx,class,cycles,ok — exactly the trial lines received, in order) and
<out>.meta.json (firmware hash, configuration line, timing, integrity verdict).
A campaign is VALID only if: the CFG line was received, trial indices are exactly
0..n-1 (no lost or duplicated UART line), every per-trial check passed, and the END line
reports the same number of trials and zero failed checks.

Usage: python3 capture_v2.py --hex <file.hex> --out <prefix> [--port /dev/ttyACM0]
"""
import argparse
import hashlib
import json
import subprocess
import sys
import threading
import time

import serial

BAUD = 38400  # common/hal-opencm3.c SERIAL_BAUD
OPENOCD_CFG = "../firmware/openocd/nucleo-f411re.cfg"


def flash_and_reset(hexfile: str) -> None:
    subprocess.run(["openocd", "-f", OPENOCD_CFG, "-c", f"program {hexfile} verify reset exit"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hex", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", default="/dev/ttyACM0")
    ap.add_argument("--timeout-s", type=float, default=6 * 3600)
    ap.add_argument("--max-trials", type=int, default=0, help="stop early after this many trials (smoke test only)")
    a = ap.parse_args()

    fw_hash = hashlib.sha256(open(a.hex, "rb").read()).hexdigest()
    ser = serial.Serial(a.port, BAUD, timeout=2)
    ser.reset_input_buffer()
    t0 = time.time()
    flasher = threading.Thread(target=flash_and_reset, args=(a.hex,))
    flasher.start()

    cfg, end, began = None, None, False
    trials, other = [], []
    buf = b""
    while time.time() - t0 < a.timeout_s:
        buf += ser.read(4096)
        *lines, buf = buf.split(b"\n")
        for raw in lines:
            line = raw.decode("ascii", errors="replace").strip()
            if not line:
                continue
            if line.startswith("CFG,"):
                cfg, began, trials = line, False, []   # a reset restarts the campaign
            elif line == "BEGIN":
                began = True
            elif line.startswith("END,"):
                end = line
            elif began and line[0].isdigit():
                trials.append(line)
            elif line.startswith("ERROR"):
                other.append(line)
        if end or (a.max_trials and len(trials) >= a.max_trials):
            break
    flasher.join()
    ser.close()
    wall = time.time() - t0

    parsed, bad_lines = [], 0
    for t in trials:
        p = t.split(",")
        if len(p) != 4 or not all(x.isdigit() for x in p):
            bad_lines += 1
            continue
        parsed.append(tuple(int(x) for x in p))
    idx = [p[0] for p in parsed]
    n = len(parsed)
    contiguous = idx == list(range(n))
    failed_checks = sum(1 for p in parsed if p[3] != 1)
    end_ok = False
    if end:
        _, n_end, f_end = end.split(",")
        end_ok = int(n_end) == n and int(f_end) == 0
    valid = bool(cfg) and contiguous and bad_lines == 0 and failed_checks == 0 and end_ok and not other

    with open(a.out + ".csv", "w") as f:
        f.write("idx,class,cycles,ok\n")
        for p in parsed:
            f.write(f"{p[0]},{p[1]},{p[2]},{p[3]}\n")
    meta = {"hex": a.hex, "hex_sha256": fw_hash, "cfg": cfg, "end": end, "errors": other,
            "trials_received": n, "indices_contiguous": contiguous, "malformed_lines": bad_lines,
            "failed_checks": failed_checks, "end_consistent": end_ok, "valid": valid,
            "smoke_test": bool(a.max_trials), "wall_s": round(wall, 1),
            "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with open(a.out + ".meta.json", "w") as f:
        json.dump(meta, f, indent=1)
    print(f"{a.out}: {n} trials, contiguous={contiguous}, failed_checks={failed_checks}, "
          f"end_consistent={end_ok}, VALID={valid}, {wall:.0f} s")
    return 0 if valid or a.max_trials else 1


if __name__ == "__main__":
    sys.exit(main())
