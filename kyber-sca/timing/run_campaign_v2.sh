#!/bin/sh
# Runs every dudect_v2 binary once, sequentially, into <out_dir> (pre-registered campaign).
# An invalid campaign (lost UART line, failed check, inconsistent END) is kept, renamed
# *_invalid1, and rerun once; both attempts stay on disk. Never edits or drops data.
# Usage: ./run_campaign_v2.sh <out_dir> [scheme ...]   (default: the 30 binaries of mk/dudect_v2.mk)
set -u
OUT=$1; shift
mkdir -p "$OUT"
BIN=../firmware/pqm4/bin
if [ $# -eq 0 ]; then
  set -- $(ls $BIN | sed -n 's/^\(.*_dudectv2c[123]\)\.hex$/\1/p' | sort)
fi
echo "start $(date -u +%FT%TZ), $# campaigns" | tee -a "$OUT/campaign.log"
for b in "$@"; do
  python3 capture_v2.py --hex "$BIN/$b.hex" --out "$OUT/$b" 2>&1 | tee -a "$OUT/campaign.log"
  if ! grep -q '"valid": true' "$OUT/$b.meta.json"; then
    mv "$OUT/$b.csv" "$OUT/${b}_invalid1.csv"; mv "$OUT/$b.meta.json" "$OUT/${b}_invalid1.meta.json"
    echo "rerun $b" | tee -a "$OUT/campaign.log"
    python3 capture_v2.py --hex "$BIN/$b.hex" --out "$OUT/$b" 2>&1 | tee -a "$OUT/campaign.log"
  fi
done
echo "end $(date -u +%FT%TZ)" | tee -a "$OUT/campaign.log"
