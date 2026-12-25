#!/usr/bin/env python3
"""Read the frozen RAM journal (firmware/include/jlog.h) over the ST-LINK, after a run
and before the next reset, and decode it.

  python3 jlog_readout.py read <out.bin>      read g_jlog (address from the ELF)
  python3 jlog_readout.py show <file.bin>     decode a saved journal
"""
from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

ELF = Path(__file__).resolve().parents[1] / "firmware/build/sare_fw.elf"
TASKS = ["sensor", "control", "nav", "health", "security", "logging", "attack", "idle"]
PERIOD_MS = {"sensor": 5, "control": 10, "nav": 20, "health": 50, "security": 100, "logging": 500, "attack": 10}
HEAD, TASK = "<8I", "<4IQ"
SIZE = struct.calcsize(HEAD) + 2 * len(TASKS) * struct.calcsize(TASK)
NONE, CPU_HZ = 0xFFFFFFFF, 100_000_000


def symbol(elf: Path = ELF) -> tuple[int, int]:
    for line in subprocess.check_output(["arm-none-eabi-nm", "-S", str(elf)], text=True).splitlines():
        f = line.split()
        if len(f) == 4 and f[3] == "g_jlog":
            return int(f[0], 16), int(f[1], 16)
    raise RuntimeError("g_jlog not found")


def read(out: Path) -> None:
    addr, size = symbol()
    assert size == SIZE, (size, SIZE)
    subprocess.run(["st-flash", "read", str(out), hex(addr), str(size)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def decode(raw: bytes) -> dict:
    magic, ver, epoch, end, frz, cmin, cmax, n = struct.unpack_from(HEAD, raw)
    if magic != 0x4A4C4F47 or ver != 1 or n != len(TASKS):
        raise ValueError("not a journal (wrong firmware, or read after a reset)")
    out = {"epoch_tick": epoch, "end_tick": end, "freeze_tick": frz, "cost_min": cmin, "cost_max": cmax}
    off, step = struct.calcsize(HEAD), struct.calcsize(TASK)
    window_ms = frz - epoch if frz else None
    for part in ("live", "frozen"):
        out[part] = {}
        for i, t in enumerate(TASKS):
            c, m, f, rs, r = struct.unpack_from(TASK, raw, off)
            off += step
            if t == "idle":
                continue
            d = {"completed": c, "misses": m, "first_miss_seq": None if f == NONE else f,
                 "rmax_us": r / (CPU_HZ / 1e6), "rmax_seq": rs if c else None}
            if part == "frozen" and window_ms is not None:
                # released strictly before the freeze; the oldest unfinished job is censored
                d["released"] = (window_ms + PERIOD_MS[t] - 1) // PERIOD_MS[t]
                pend = d["released"] - c
                d["pending"] = pend
                d["oldest_pending_age_ms"] = window_ms - c * PERIOD_MS[t] if pend > 0 else 0
            out[part][t] = d
    return out


if __name__ == "__main__":
    if sys.argv[1] == "read":
        read(Path(sys.argv[2]))
    import pprint
    pprint.pprint(decode(Path(sys.argv[2]).read_bytes()), width=150, sort_dicts=False)
