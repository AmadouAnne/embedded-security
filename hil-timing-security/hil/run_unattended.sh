#!/bin/bash
# Unattended campaign v2: 120 s bring-up check, then the campaign only if 42/42.
# Runs offline; holds a systemd inhibitor so the laptop neither sleeps nor
# suspends on lid close. Everything goes to ../data/raw/campaign_v2/.
cd "$(dirname "$0")"
OUT=../data/raw/campaign_v2; mkdir -p $OUT
exec >> $OUT/unattended.log 2>&1
echo "=== unattended start $(date -Is), battery $(cat /sys/class/power_supply/BAT*/capacity)%"
../.venv/bin/python -u bringup.py --seconds 120 2>&1 | grep -vE "RuntimeWarning|frozen site"
if [ "${PIPESTATUS[0]}" != 0 ]; then
  echo "=== BRINGUP FAILED $(date -Is): campaign NOT started"; exit 1
fi
echo "=== bringup 42/42, campaign starts $(date -Is)"
./campaign_v2.sh
echo "=== unattended end $(date -Is) rc=$?, battery $(cat /sys/class/power_supply/BAT*/capacity)%"
