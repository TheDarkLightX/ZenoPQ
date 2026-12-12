"""Collect or replay staged WOTS and scratch comparisons. Use a fresh output directory."""
import argparse
import csv
from hashlib import sha256
import os
from pathlib import Path
from statistics import median
import subprocess

from run_pairs import paired_stats

HERE = Path(__file__).parent
DRIVERS = {"team": "against-team", "C": "bench", "compact": "against-compact"}


def schedule(scratch):
    for block, names in (("a", list(DRIVERS)), ("b", list(reversed(DRIVERS)))):
        for ref in names:
            for kind, count in (("short", 64), ("batch", 16)):
                start = (1_100_000_129 + 100_000_000 * scratch + 20_000_000 * list(DRIVERS).index(ref)
                         + 2_000_000 * (block == "b") + 500_000 * (kind == "batch"))
                yield ref, block, kind, count, start


def collect(dest, binaries, scratch):
    def identities():
        return {name: sha256((binaries / name).read_bytes()).hexdigest()
                for name in DRIVERS.values()}

    hashes = identities()
    if len(set(hashes.values())) != len(DRIVERS):
        raise ValueError("paired drivers must be distinct")
    dest.mkdir()
    (dest / "hz").write_text(f"{os.sysconf('SC_CLK_TCK')}\n")
    (dest / "binaries.sha").write_text("".join(f"{h}  {s}\n" for s, h in hashes.items()))
    for ref, block, kind, count, seed in schedule(scratch):
        path = dest / f"{ref}-{block}-{kind}.csv"
        args = ["taskset", "-c", "0-7", str((binaries / DRIVERS[ref]).resolve()),
                "2", "8", "0", str(count), str(seed)]
        if kind == "batch":
            args.append("--batch")
        with path.open("x") as out:
            subprocess.run(args, stdout=out, check=True, timeout=240)
        print(path.name, flush=True)
    if hashes != identities():
        raise RuntimeError("benchmark driver changed during collection")


def check(dest, scratch):
    groups = {}
    seen = set()
    hz = int((dest / "hz").read_text())
    assert hz > 0
    for ref, block, kind, count, seed in schedule(scratch):
        with (dest / f"{ref}-{block}-{kind}.csv").open() as stream:
            data = [{k: int(v) for k, v in row.items()} for row in csv.DictReader(stream)]
        assert len(data) == count * 2
        pairs = []
        for j in range(count):
            key = seed + j * 779
            assert key not in seen
            seen.add(key)
            pair = {}
            for order in range(2):
                r = data[j * 2 + order]
                assert (r["round"], r["order"], r["arm"]) == (j, order, (j + order) % 2)
                assert r["seed"] == key
                if kind == "batch":
                    assert r["calls"] == 256 and r["cpu_ticks"] > 0 and r["elapsed_ns"] > 0
                else:
                    assert (r["set"], r["threads"], r["layers"]) == (2, 8, 0)
                    assert all(x > 0 for name, x in r.items() if name.endswith("_ns"))
                    assert r["heap"] == (21696 if r["arm"] == 0 and ref == "C" else 34887)
                pair[r["arm"]] = r
            pairs.append(pair)
        groups[ref, block, kind] = pairs
    assert len(seen) == 480
    costs = {
        "short": {
            "setup": lambda r: r["setup_ns"],
            "first": lambda r: r["setup_ns"] + r["first_ns"],
            "warm": lambda r: median(r[f"warm{i}_ns"] for i in range(1, 4)),
            "drop": lambda r: r["teardown_ns"],
        },
        "batch": {
            "wall": lambda r: r["elapsed_ns"] / r["calls"],
            "cpu": lambda r: 1e9 * r["cpu_ticks"] / hz / r["calls"],
        },
    }
    scores = {}
    for ref in DRIVERS:
        for block in ("a", "b", "pooled"):
            for kind, metrics in costs.items():
                pairs = (groups[ref, "a", kind] + groups[ref, "b", kind]
                         if block == "pooled" else groups[ref, block, kind])
                for label, cost in metrics.items():
                    a, b, gain, low, high = paired_stats(pairs, cost)
                    scores[ref, block, label] = gain, low
                    print(f"{ref} {block} {label}  {a:.3f} -> {b:.3f} ms  "
                          f"{gain:.2%} [{low:.2%}, {high:.2%}]")
    passed = (all(scores["team", block, "wall"][0] >= .05 for block in ("a", "b"))
              and scores["team", "pooled", "wall"][1] > 0
              and scores["team", "pooled", "cpu"][0] >= -.03
              and scores["team", "pooled", "warm"][0] >= -.05)
    if scratch:
        # Runtime guard only. team_private_array_budget checks declared bytes.
        passed = not any(all(scores["team", block, label][0] < -.05 for block in ("a", "b"))
                         for label in ("wall", "cpu"))
        print(f"{len(seen)} pairs. Scratch regression guard passed: {passed}")
    else:
        print(f"{len(seen)} pairs. Promotion criteria met: {passed}")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", nargs="?", type=Path)
    parser.add_argument("--collect", type=Path, metavar="BINARY_DIR")
    parser.add_argument("--scratch", action="store_true",
                        help="use the disjoint keys for the temporary-buffer comparison")
    args = parser.parse_args()
    if args.collect:
        if not args.directory:
            parser.error("choose a fresh directory")
        collect(args.directory, args.collect, args.scratch)
    data = "scratch" if args.scratch else "staged"
    check(args.directory or HERE / "measurements" / data, args.scratch)
