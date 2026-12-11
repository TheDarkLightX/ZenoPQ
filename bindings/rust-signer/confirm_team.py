"""Confirm the selected SHA2-128f configuration, or replay the saved pairs."""
import argparse
import csv
from pathlib import Path
from statistics import median
import subprocess

from run_pairs import paired_stats

HERE = Path(__file__).parent
TRIALS = 128
RUNS = (
    ("previous", "a", 511012693),
    ("C", "a", 611371341),
    ("C", "b", 621491293),
    ("previous", "b", 521432569),
)


def collect(directory, binaries):
    directory.mkdir()
    for ref, block, start in RUNS:
        driver = "bench" if ref == "C" else "compare-previous"
        dest = directory / f"{ref}-{block}.csv"
        with dest.open("x") as out:
            subprocess.run(["taskset", "-c", "0-7", str((binaries / driver).resolve()),
                            "2", "8", "0", str(TRIALS), str(start)], stdout=out, check=True)


def check(directory):
    observed = set()
    groups = {}
    for ref, block, start in RUNS:
        with (directory / f"{ref}-{block}.csv").open() as stream:
            rows = [{k: int(v) for k, v in row.items()} for row in csv.DictReader(stream)]
        assert len(rows) == 2 * TRIALS
        pairs = []
        for i in range(TRIALS):
            pair = {}
            for order in (0, 1):
                r = rows[2*i + order]
                assert (r["round"], r["order"], r["arm"]) == (i, order, (i + order) % 2)
                assert (r["set"], r["threads"], r["layers"]) == (2, 8, 0)
                assert r["seed"] == start + i * 779
                assert all(v > 0 for k, v in r.items() if k.endswith("_ns") or k == "heap")
                pair[r["arm"]] = r
            assert pair[0]["seed"] not in observed
            observed.add(pair[0]["seed"])
            if ref == "previous":
                assert pair[0]["heap"] == pair[1]["heap"]
            pairs.append(pair)
        groups[ref, block] = pairs
    assert len(observed) == 512
    metrics = {
        "setup": lambda r: r["setup_ns"],
        "first": lambda r: r["setup_ns"] + r["first_ns"],
        "warm": lambda r: median(r[f"warm{i}_ns"] for i in range(1, 4)),
        "teardown": lambda r: r["teardown_ns"],
    }
    results = {}
    for ref in ("previous", "C"):
        for block in ("a", "b", "pooled"):
            pairs = (groups[ref, "a"] + groups[ref, "b"] if block == "pooled"
                     else groups[ref, block])
            for name, cost in metrics.items():
                a, b, gain, low, high = paired_stats(pairs, cost)
                results[ref, block, name] = gain, low
                print(f"{ref} {block} {name} {a:.3f} -> {b:.3f} ms  "
                      f"paired savings {gain:.2%} [{low:.2%}, {high:.2%}]")
    passed = (all(results["previous", block, "warm"][0] > 0 for block in ("a", "b"))
              and results["previous", "pooled", "warm"][1] > 0)
    print(f"{len(observed)} pairs. Rust confirmation {passed}.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", nargs="?", type=Path)
    parser.add_argument("--collect", type=Path, metavar="BINARY_DIR")
    args = parser.parse_args()
    if args.collect:
        if not args.directory:
            parser.error("choose a fresh directory for collection")
        collect(args.directory, args.collect)
    check(args.directory or HERE / "measurements/confirmation")
