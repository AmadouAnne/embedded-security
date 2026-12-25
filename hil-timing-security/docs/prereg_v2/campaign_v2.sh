#!/bin/bash
# Campaign v2: 10 rounds x 5 scenarios, seeded random order per round, journal
# read over the ST-LINK after every run (before the next reset). No automatic
# re-run: validity is decided afterwards by the pre-registered rules.
set -u
cd "$(dirname "$0")"
PY=../.venv/bin/python
OUT=../data/raw/campaign_v2
mkdir -p $OUT
echo "start $(date -Is) build=$($PY -c 'from provenance import firmware_build_id as f; print(f())')" | tee -a $OUT/campaign.log
for R in $(seq 0 9); do
  RD=$OUT/round$R; mkdir -p $RD
  sed "s/^seed = 2030$/seed = $((2030 + R))/" campaign_v2.toml > $RD/campaign_v2_round.toml
  ORDER=$($PY -c "import random; s=['V2_p13_l000','V2_p13_l500','V2_p13_l600','V2_p13_l700','V2_p13_l800']; random.Random(20261203+$R).shuffle(s); print(' '.join(s))")
  echo "round $R order: $ORDER" | tee -a $OUT/campaign.log
  for SC in $ORDER; do
    $PY -u orchestrator.py $RD/campaign_v2_round.toml --out $RD --only $SC 2>&1 | grep -vE "RuntimeWarning|frozen site" | tee -a $OUT/campaign.log
    rc=${PIPESTATUS[0]}
    $PY jlog_readout.py read $RD/campaign_v2/${SC}_r00_jlog.bin > /dev/null 2>&1 \
      && echo "$SC round $R: journal read" | tee -a $OUT/campaign.log \
      || echo "$SC round $R: JOURNAL READ FAILED" | tee -a $OUT/campaign.log
    date -Is > $RD/campaign_v2/${SC}_r00_jlog.time
    [ "$rc" = 2 ] && { echo "battery low: stopped" | tee -a $OUT/campaign.log; exit 2; }
  done
done
echo "end $(date -Is)" | tee -a $OUT/campaign.log
