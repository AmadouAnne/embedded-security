# Pre-registration: campaign v2 (overload with a frozen RAM journal)

Written on 2026-12-03, before any run of this campaign. It answers reviewer 1, point 1, of IEEE-ESL-Oct-26-0839. The quantitative overload claims need a channel independent of the UART trace.

## Setup (fixed)

- **Board and firmware.** NUCLEO-F411RE at 100 MHz. Firmware build `a89eee1190eed6e8` (FW_VERSION 0x0110), which is campaign build `3f31aafddd356da1` plus:
  - the job journal `firmware/src/jlog.c`;
  - 64-bit responses for the deadline-miss flag.
- **Host.** The laptop, on battery, with the ESP32-S3 bridge and the NUCLEO plugged directly into it (no hub). No browser during the campaign.
- **Pre-campaign check.** The `bringup.py` 120 s test must pass 42/42 checks immediately before the first run. Otherwise the campaign is not started.
- **Scenarios.** `hil/campaign_v2.toml`: attacker at priority 13, T = 10 ms, load 0, 500, 600, 700 and 800 per mille. `monitor_mode = 1` with all tasks monitored, as in X2.
- **Runs.** 60 s each, 10 rounds. In each round, the five scenarios run once, in a seeded random order (`hil/campaign_v2.sh`, seed 20261203 + round). There are no automatic re-runs.
- **Journal readout.** After every run and before the next reset, `g_jlog` (416 B) is read over the ST-LINK (`hil/jlog_readout.py`).

## Prospective predictions (recorded before measurement)

RTA with release jitter, Eq. (1) of the revised letter. Inputs are frozen from the E1_ref runs of campaign v1 (MOET per task; J = 9.95 µs) and the attacker's own execution time. They are copied unchanged from `data/processed/rta_predictions_preregistered.json` (October 2026) into `prereg_v2/predictions.json`.

- **60 %:** Control schedulable, R/D bound 0.896. Navigation and all lower tasks are not schedulable.
- **70 %:** Control schedulable, R/D bound 0.996. Navigation and all lower tasks are not schedulable.
- **80 %:** only Sensor schedulable.

## Hypotheses and decision rules

**H1. The journal agrees with the trace.**
- In every 0 % and 500 ‰ run whose UART trace passes all validation checks, the frozen journal equals the trace, for every task: completed jobs, deadline misses, maximum response (to the cycle) and the job at which it occurs.
- If any run disagrees, the journal is not used for any result. The disagreement is reported.

**H2. Prospective RTA.**
- At 600 and 700 ‰: in every valid run, Control has no deadline miss in the frozen journal, and its journal R_max/D is at most the predicted bound.
- At 600, 700 and 800 ‰: Navigation, Health, Security and Logging each have at least one miss or pending job past its deadline at the freeze.
- At 800 ‰: Control has at least one miss or pending job past its deadline.
- Each statement is reported as confirmed or refuted, per load, with the count of runs.

**H3. Miss counter at the transition.** At 500 ‰, no task misses a deadline in any valid run (journal).

**Exploratory, not tested:**
- how much of the run the UART trace covers at each load, and which tasks never appear in it;
- the age of the oldest pending job at the freeze;
- the journal cost (`cost_min`, `cost_max`).

## Validity of a run

A run is valid if all of the following hold:
- the journal was read;
- its magic and version are correct;
- `freeze_tick` equals `end_tick`;
- the firmware build_id and binary SHA-256 match the values above.

UART trace checks are reported for every run, but used only for H1 (0 % and 500 ‰). An invalid run is kept, reported and not re-run, except if fewer than 8 valid runs remain for a load; then the missing runs are added at the end and reported as such.

## Reporting

- All 50 runs are reported, per run, with no exclusion beyond the validity rule above.
- No pooled significance test: per-load results are given as counts and min/median/max over runs.
- Any deviation from this plan is written in `docs/analysis_plan.md` with its date and reason.
