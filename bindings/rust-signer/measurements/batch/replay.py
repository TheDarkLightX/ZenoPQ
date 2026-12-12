"""Check the design and recompute the registered paired comparisons."""
from pathlib import Path
from statistics import median
from fractions import Fraction
from hashlib import sha256
import argparse, csv, json, random

ARMS = ["batch_1x8", "batch_4x2", "direct_rust_1x8", "c_1x8", "c_4x2"]
N = 256
HERE = Path(__file__).resolve().parent


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def check_files(directory, manifest, omit=()):
    for line in manifest.read_text().splitlines():
        expected, name = line.split("  ", 1)
        if name not in omit:
            assert digest(directory / name) == expected, name


def read(path):
    with path.open(newline="") as csvfile:
        reader = csv.DictReader(csvfile)
        assert reader.fieldnames == "block round order seed arm lanes threads calls wall_ns cpu_ticks bytes checked".split()
        data = [{k: int(v) for k, v in row.items()} for row in reader]
    assert len(data) == 150
    groups = [[] for _ in range(5)]
    for index, row in enumerate(data):
        block, rem = divmod(index, 75)
        case, order = divmod(rem, 5)
        assert [row[k] for k in ["block", "round", "order"]] == [block, case, order]
        assert row["seed"] == 1_661_000_117 + block * 1_000_000 + case * 779
        sequence = [0, 1, 4, 2, 3] if block == 0 else [3, 2, 4, 1, 0]
        arm = (case + sequence[order]) % 5
        assert row["arm"] == arm
        lanes = (1, 4, 1, 1, 4)[arm]
        assert row["lanes"] == lanes and row["threads"] * lanes == 8
        assert row["calls"] == N and row["checked"] == 2 * N
        assert row["bytes"] == (34_887 if arm < 3 else 21_696) * lanes
        assert row["wall_ns"] > 0 and row["cpu_ticks"] > 0
        groups[arm].append(row)
    for group in groups:
        assert len(group) == len({r["seed"] for r in group}) == 30
        for block in (group[:15], group[15:]):
            assert sorted(r["order"] for r in block) == sorted([0, 1, 2, 3, 4] * 3)
    return groups


def percent(x):
    return round(100*float(x), 3)


def estimate(xs):
    # Exact original median. Float resampling matches the public pointwise bootstrap.
    rng = random.Random(701173)
    values = [float(x) for x in xs]
    draws = sorted(median(rng.choices(values, k=len(xs))) for _ in range(10_000))
    blocks = [median(xs[:15]), median(xs[15:])]
    return {"median": percent(median(xs)), "ci95": [percent(draws[250]), percent(draws[9749])],
            "blocks": [percent(x) for x in blocks],
            "positive_pairs": sum(x > 0 for x in xs),
            "both_blocks_and_lower_positive": min(blocks) > 0 and draws[250] > 0,
            "median_nonnegative": median(xs) >= 0}


def comparison(before, after):
    pairs = list(zip(before, after, strict=True))
    assert all(x["seed"] == y["seed"] for x, y in pairs)
    through = [Fraction(a["wall_ns"], b["wall_ns"]) - 1 for a, b in pairs]
    wall = [1 - Fraction(b["wall_ns"], a["wall_ns"]) for a, b in pairs]
    cpu = [1 - Fraction(b["cpu_ticks"], a["cpu_ticks"]) for a, b in pairs]
    return {"throughput_gain_pct": estimate(through), "wall_savings_pct": estimate(wall),
            "cpu_savings_pct": estimate(cpu)}


def run(base, source=None):
    hz = int((base/"hz").read_text())
    assert hz > 0
    if base == (HERE/"recorded").resolve():
        check_files(HERE, HERE/"frozen.sha")
        if (HERE/"results.sha").exists():
            check_files(HERE, HERE/"results.sha")
    check_files(base, base/"artifacts.sha", () if (base/"integrated").exists() else ("integrated",))
    if source is not None:
        check_files(source/"bindings/rust-signer", base/"source.sha")
        check_files(source, base/"upstream.sha")
    groups = read(base/"raw.csv")
    summary = {}
    for name, group in zip(ARMS, groups, strict=True):
        summary[name] = {
            "signatures_per_sec": round(median(N*1e9/x["wall_ns"] for x in group), 2),
            "batch_ms": round(median(x["wall_ns"]/1e6 for x in group), 3),
            "cpu_ms_per_signature": round(median(1000*x["cpu_ticks"]/hz/N for x in group), 3),
            "signer_bytes": group[0]["bytes"],
        }
    ratios = {}
    for a,b in [(0,1),(2,1),(2,0),(3,0),(4,1),(3,4)]:
        ratios[ARMS[b]+"_over_"+ARMS[a]] = comparison(groups[a], groups[b])
    primary = ratios["batch_4x2_over_batch_1x8"]
    gain = primary["throughput_gain_pct"]
    passed = gain["both_blocks_and_lower_positive"] and primary["cpu_savings_pct"]["median_nonnegative"]
    count = sum(x["calls"] for group in groups for x in group)
    return {"counts":{"keys":30,"timed":count,"warmup":count,"verified":2*count},
            "medians":summary,"comparisons":ratios,"primary_rule_passed":passed}


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use Python with assertions enabled")
    p = argparse.ArgumentParser()
    p.add_argument("directory", type=Path, nargs="?", default=HERE/"recorded")
    p.add_argument("--repo", type=Path, help="Optional source checkout for exact hash comparison")
    args = p.parse_args()
    print(json.dumps(run(args.directory.resolve(), args.repo), indent=2))
