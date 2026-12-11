"""Replay the single-scope comparisons and both independent speed gates."""
import argparse
from csv import DictReader
from fractions import Fraction
from itertools import product
from pathlib import Path
from statistics import median

from run_pairs import TEAM_CASES, paired_stats
from verify_measurements import read

HERE = Path(__file__).parent


def batches(directory, ref, offset, seen, count=12):
    hz = int((directory / "hz").read_text())
    assert hz > 0
    with (directory / f"{ref}-batch.csv").open() as stream:
        rows = [{k: int(v) for k, v in row.items()} for row in DictReader(stream)]
    keyed = {(r["round"], r["arm"]): r for r in rows}
    assert len(rows) == len(keyed) == 2 * count
    assert set(keyed) == set(product(range(count), (0, 1)))
    for (j, arm), row in keyed.items():
        assert row["seed"] == offset + 61030413 + 779 * j
        assert row["order"] == (j + arm) % 2
        assert row["calls"] == 256 and row["elapsed_ns"] > 0 and row["cpu_ticks"] > 0
        if arm == 0:
            assert row["seed"] not in seen
            seen.add(row["seed"])
    pairs = [(keyed[j, 0], keyed[j, 1]) for j in range(count)]
    for name, cost in (
        ("wall", lambda r: r["elapsed_ns"] / r["calls"]),
        ("CPU", lambda r: 1e9 * r["cpu_ticks"] / hz / r["calls"]),
    ):
        a, b, gain, low, high = paired_stats(pairs, cost)
        print(f"{ref} batch {name} {a:.3f} -> {b:.3f} ms per call  "
              f"paired savings {gain:.2%} [{low:.2%}, {high:.2%}]")


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", nargs="?", type=Path,
                        default=HERE / "measurements/team")
    directory = parser.parse_args().directory
    scores = {}
    seen = set()
    for ref, offset in (("previous", 400000000), ("C", 300000000)):
        for block in TEAM_CASES:
            print(ref, block)
            scores.update(read(block, ref, offset, seen, directory, TEAM_CASES))
            if ref == "previous":
                with (directory / f"{ref}-{block}.csv").open() as stream:
                    payload = {}
                    for r in DictReader(stream):
                        assert payload.setdefault(r["workload"], r["heap"]) == r["heap"]
        batches(directory, ref, offset, seen)
    assert len(seen) == 464
    blocks = ("fresh-a", "fresh-b")
    primary = [row[0] for row in TEAM_CASES["fresh-a"]]

    def regression(ref, names, metrics):
        return any(all(scores[ref, b, w, k] < Fraction(-1, 10) for b in blocks)
                   for w in names for k in metrics)

    # All tracked payloads were compared above, for every key in every case.
    faster = all(scores["previous", b, "fast-8t", "warm"] >= Fraction(1, 10)
                 for b in blocks)
    faster &= not regression("previous", primary[1:], ["warm"])
    speed = any(all(scores["C", b, w, k] >= Fraction(1, 5) for b in blocks)
                and not regression("C", [v for v in primary if v != w], ["first", "warm"])
                for w in primary for k in ("first", "warm"))
    print(f"{len(seen)} pairs. Compact Rust gate {faster}. Upstream C gate {speed}.")


if __name__ == "__main__":
    main()
