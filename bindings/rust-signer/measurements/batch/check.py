"""Check report equality, arithmetic and altered-data refusal."""
import csv
import json
import subprocess
import sys
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

if not __debug__:
    raise SystemExit("Keep assertions enabled")

base = Path(__file__).resolve().parent
report = json.loads((base/"results.json").read_text())
fresh = subprocess.check_output([sys.executable, "-I", base/"replay.py"])
assert json.loads(fresh) == report
with (base/"recorded"/"raw.csv").open() as f:
    rows = list(csv.DictReader(f))
    by_pair = {(int(r["seed"]), int(r["arm"])): r for r in rows}
    assert len(by_pair) == len(rows) == 150
    seeds = sorted(set(k[0] for k in by_pair))
    assert len(seeds) == 30
gains = [100*(int(by_pair[k,0]["wall_ns"])/int(by_pair[k,1]["wall_ns"]) - 1) for k in seeds]
cpu = [100*(1 - int(by_pair[k,1]["cpu_ticks"])/int(by_pair[k,0]["cpu_ticks"])) for k in seeds]
p = report["comparisons"]["batch_4x2_over_batch_1x8"]
assert abs(median(gains)-p["throughput_gain_pct"]["median"]) <= 0.00051
assert abs(median(cpu)-p["cpu_savings_pct"]["median"]) <= 0.00051
assert sum(int(r["checked"]) for r in rows) == 76800
with TemporaryDirectory(dir=base) as folder:
    temp=Path(folder)
    for name in ["source.sha","upstream.sha","artifacts.sha","hz"]:
        (temp/name).write_bytes((base/"recorded"/name).read_bytes())
    for key in ("seed","checked","lanes"):
        bad=[r.copy() for r in rows]
        bad[-1][key]=str(int(bad[-1][key])+1)
        with (temp/"raw.csv").open("w",newline="") as f:
            writer = csv.DictWriter(f,fieldnames=bad[0])
            writer.writeheader()
            writer.writerows(bad)
        t=subprocess.run([sys.executable,"-I",base/"replay.py",temp],capture_output=True)
        assert t.returncode and b"AssertionError" in t.stderr
print("PASS 150 paired-arm observations, 38,400 timed and 38,400 warmup signature checks, 3 altered-data refusals.")
