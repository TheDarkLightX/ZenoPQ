"""Linux wall and process CPU costs of the final opt-in scheduler."""
import argparse
import os
from pathlib import Path
import subprocess

from verify_team import batches

RUNS = (("previous", "compare-previous", 700000000), ("C", "bench", 800000000))
KEYS = 24


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", nargs="?", type=Path)
    parser.add_argument("--collect", type=Path, metavar="BINARY_DIR")
    opts = parser.parse_args()
    if opts.collect:
        if not opts.directory:
            parser.error("choose a fresh directory for collection")
        opts.directory.mkdir()
        (opts.directory / "hz").write_text(f"{os.sysconf('SC_CLK_TCK')}\n")
        for ref, driver, delta in RUNS:
            with (opts.directory / f"{ref}-batch.csv").open("x") as out:
                subprocess.run(["taskset", "-c", "0-7", str((opts.collect / driver).resolve()),
                                "2", "8", "0", str(KEYS), str(delta + 61030413), "--batch"],
                               stdout=out, check=True)
    directory = opts.directory or Path(__file__).parent / "measurements/sustained"
    seen = set()
    for ref, _, delta in RUNS:
        batches(directory, ref, delta, seen, KEYS)
    assert len(seen) == 2 * KEYS


if __name__ == "__main__":
    main()
