"""Non-regression of the per-priority-level extension of Cheddar's fixed-priority
feasibility test: run the upstream and the extended response_time (-f) on every
xmlv3 model shipped with Cheddar and compare their feasibility output."""
import os
import subprocess
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
CH = ROOT / "external/cheddar"
NEW = Path(os.environ.get("CHEDDAR_BIN", CH / "src/response_time"))
UP = Path(os.environ.get("CHEDDAR_UPSTREAM", ROOT / "external/response_time_upstream_29e73f5"))
OUT = Path(os.environ.get("SARE_PROC", ROOT / "data/processed")) / "cheddar"


def feas(binary, model):
    try:
        out = subprocess.run([str(binary), "-f", "-i", str(model)], capture_output=True, text=True,
                             cwd=CH / "src", timeout=60).stdout
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    i = out.find("Scheduling feasibility")
    return out[i:] if i >= 0 else out[-2000:]


rows = []
for m in sorted(list((CH / "project_examples").rglob("*.xmlv3")) + list((CH / "regression_tests").rglob("*.xmlv3"))):
    a, b = feas(UP, m), feas(NEW, m)
    rows.append({"model": str(m.relative_to(CH)), "identical": a == b,
                 "upstream_refused": "utilization exceeded" in a})
df = pd.DataFrame(rows)
df.to_csv(OUT / "nonregression.csv", index=False)
n, same = len(df), int(df.identical.sum())
changed_refused = int((~df.identical & df.upstream_refused).sum())
other = int((~df.identical & ~df.upstream_refused).sum())
print(f"{n} models: {same} identical, {changed_refused} changed where upstream refused, {other} other differences")
