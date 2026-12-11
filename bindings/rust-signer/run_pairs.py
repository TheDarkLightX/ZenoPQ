import argparse
import csv
from pathlib import Path
import random
from statistics import median
import subprocess


CASES = {
    "controls": [
        ("fast-1t", 2, 1, 0, 12, 11358201),
        ("shake-4t-cache", 8, 4, 2, 12, 12073137),
    ],
    "fresh-a": [
        ("fast-8t", 2, 8, 0, 16, 13013923),
        ("small-8t-L0", 1, 8, 0, 16, 14055113),
        ("small-8t-L1", 1, 8, 1, 16, 15023623),
    ],
    "fresh-b": [
        ("small-8t-L1", 1, 8, 1, 16, 21097369),
        ("small-8t-L0", 1, 8, 0, 16, 22038749),
        ("fast-8t", 2, 8, 0, 16, 23018971),
    ],
}


TEAM_CASES = {
    **CASES,
    "wide-a": [
        ("192f-8t", 4, 8, 0, 16, 31029831),
        ("256f-8t", 6, 8, 0, 16, 32046201),
    ],
    "wide-b": [
        ("256f-8t", 6, 8, 0, 16, 41032871),
        ("192f-8t", 4, 8, 0, 16, 42012559),
    ],
    "scaling": [
        ("fast-2t", 2, 2, 0, 12, 51064103),
        ("fast-4t", 2, 4, 0, 12, 52023723),
        ("fast-8t-L2", 2, 8, 2, 12, 53073221),
    ],
}


def paired_stats(rows, cost):
    before = [cost(pair[0]) for pair in rows]
    after = [cost(pair[1]) for pair in rows]
    savings = [1 - b / a for a, b in zip(before, after, strict=True)]
    generator = random.Random(701173)
    samples = sorted(median(generator.choices(savings, k=len(savings))) for _ in range(10000))
    return median(before) / 1e6, median(after) / 1e6, median(savings), samples[250], samples[9749]


def summarize(name, data, rounds, reference="C"):
    pairs = [{int(row["arm"]): row for row in data if row["round"] == r} for r in range(rounds)]
    assert all(set(pair) == {0, 1} for pair in pairs)
    assert all(pair[0]["order"] == i % 2 and pair[1]["order"] == 1 - i % 2
               for i, pair in enumerate(pairs))
    assert len({pair[0]["seed"] for pair in pairs}) == rounds
    assert all(pair[0][k] == pair[1][k] for pair in pairs for k in ("seed", "threads", "set", "layers"))
    metrics = {
        "setup": lambda row: row["setup_ns"],
        "setup + first": lambda row: row["setup_ns"] + row["first_ns"],
        "warm": lambda row: median(row[key] for key in ("warm1_ns", "warm2_ns", "warm3_ns")),
        "teardown": lambda row: row["teardown_ns"],
    }
    print(f"{name}: {rounds} complete pairs; tracked bytes {reference}={pairs[0][0]['heap']} Rust={pairs[0][1]['heap']}", flush=True)
    for key, cost in metrics.items():
        base, rust, gain, low, high = paired_stats(pairs, cost)
        print(f"  {key:13s}  {base:8.3f} -> {rust:8.3f} ms  paired savings {gain:7.2%} "
              f"[{low:7.2%}, {high:7.2%}]", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("stage", choices=TEAM_CASES)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--reference", choices=["C", "previous"], default="C")
    options = parser.parse_args()
    with options.destination.open("x", newline="") as stream:
        writer = None
        for name, setting, threads, cached, rounds, seed in TEAM_CASES[options.stage]:
            seed += options.offset
            cores = "0" if threads == 1 else f"0-{threads - 1}"
            args = [str(options.binary.resolve()), *map(str, (setting, threads, cached, rounds, seed))]
            response = subprocess.run(["taskset", "-c", cores, *args], check=True,
                                      capture_output=True, text=True, timeout=180)
            raw = list(csv.DictReader(response.stdout.splitlines()))
            rows = [{key: int(value) for key, value in row.items()} for row in raw]
            assert len(rows) == 2 * rounds
            assert all((r["set"], r["threads"], r["layers"], r["seed"]) ==
                       (setting, threads, cached, seed + r["round"] * 779) for r in rows)
            if writer is None:
                writer = csv.DictWriter(stream, ("workload", *rows[0]), lineterminator="\n")
                writer.writeheader()
            writer.writerows(dict(workload=name, **row) for row in rows)
            stream.flush()
            summarize(name, rows, rounds, options.reference)


if __name__ == "__main__":
    main()
