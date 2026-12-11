"""Replay the paired medians from the compact workspace study."""
from csv import DictReader
from fractions import Fraction
from itertools import product
from pathlib import Path
from statistics import median

from run_pairs import CASES, summarize

SOURCE = Path(__file__).parent / "measurements/compact"


def read(block, ref, offset, seen, source=SOURCE, cases=CASES):
    expected = cases[block]
    with (source / f"{ref}-{block}.csv").open() as stream:
        parsed = list(DictReader(stream))
    assert len(parsed) == 2 * sum(n for _, _, _, _, n, _ in expected)
    for name, setting, threads, depth, count, seed in expected:
        rows = [{k: int(v) for k, v in r.items() if k != "workload"}
                for r in parsed if r["workload"] == name]
        keyed = {(r["round"], r["arm"]): r for r in rows}
        assert len(rows) == len(keyed) == 2 * count
        assert set(keyed) == set(product(range(count), (0, 1)))
        for (j, arm), r in keyed.items():
            assert r["order"] == (arm + j) % 2
            assert r["seed"] == offset + seed + 779 * j
            assert (r["set"], r["threads"], r["layers"]) == (setting, threads, depth)
            assert all(v > 0 for k, v in r.items() if k.endswith("_ns") or k == "heap")
            if arm == 0:
                assert r["seed"] not in seen
                seen.add(r["seed"])
        summarize(name, rows, count, ref)
        metrics = {
            "tracked": lambda r: r["heap"],
            "first": lambda r: r["setup_ns"] + r["first_ns"],
            "warm": lambda r: median(r[f"warm{i}_ns"] for i in range(1, 4)),
        }
        for kind, metric in metrics.items():
            yield (ref, block, name, kind), median(
                1 - Fraction(metric(keyed[j, 1]), metric(keyed[j, 0])) for j in range(count)
            )


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    scores = {}
    seen = set()
    for ref, offset in (("previous", 200000000), ("C", 100000000)):
        for block in CASES:
            print(ref, block)
            scores.update(read(block, ref, offset, seen))
    assert len(seen) == 240
    blocks = ("fresh-a", "fresh-b")
    primary = [row[0] for row in CASES["fresh-a"]]

    def repeated_loss(ref, names, metrics):
        return any(all(scores[ref, b, w, k] < Fraction(-1, 10) for b in blocks)
                   for w in names for k in metrics)

    memory = all(scores["previous", b, w, "tracked"] >= Fraction(1, 5)
                 for w in ("fast-8t", "small-8t-L0") for b in blocks)
    memory &= not repeated_loss("previous", primary, ["warm"])
    speed = any(all(scores["C", b, w, k] >= Fraction(1, 5) for b in blocks)
                and not repeated_loss("C", [v for v in primary if v != w], ["first", "warm"])
                for w in primary for k in ("first", "warm"))
    print(f"{len(seen)} pairs. Memory criterion {memory}. Speed criterion {speed}.")


if __name__ == "__main__":
    main()
