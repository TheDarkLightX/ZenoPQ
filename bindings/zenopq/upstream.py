"""Run the unmodified upstream Rust integration tests against the portable rlib."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent
tests = here.parent / "rust/tests"
vectors = here.parents[1] / "tests/vectors"
settings = argparse.ArgumentParser(description=__doc__)
settings.add_argument("--full", action="store_true", help="use every SLH-DSA signing vector")
settings.add_argument("--threads", type=int, default=3)
settings.add_argument("--build-only", action="store_true")
args = settings.parse_args()
if not __debug__:
    raise SystemExit("Keep Python assertions enabled")
slh = Path(os.environ.get("PQ_VECTORS", vectors / "slhdsa")).resolve()
for alg in ("sha2", "shake"):
    for shape in ("128s", "128f", "192s", "192f", "256s", "256f"):
        for op in ("keygen", "siggen", "sigver"):
            path = slh / f"{alg}_{shape}_{op}.vec"
            if not path.is_file():
                raise SystemExit(f"Missing {path}. Set PQ_VECTORS to the imported vector directory.")

build = subprocess.check_output(
    ["cargo", "build", "--release", "--lib", "--locked", "--message-format=json"],
    cwd=here, text=True,
)
artifact, = [Path(name) for x in map(json.loads, build.splitlines())
             if x.get("target", {}).get("name") == "zenopq"
             for name in x.get("filenames", []) if name.endswith(".rlib")]
deps = sorted({Path(name).parent for x in map(json.loads, build.splitlines())
               for name in x.get("filenames", []) if name.endswith(".rlib")})
cfg = ['feature="os-rng"', "cpq_mlkem", "cpq_mldsa", "cpq_slhdsa",
       "cpq_mlkem_prepared", "cpq_mldsa_prepared"]
with TemporaryDirectory() as tmp:
    layout = Path(tmp) / "bindings/rust"
    layout.mkdir(parents=True)
    data = Path(tmp) / "tests/vectors"
    data.mkdir(parents=True)
    for vector in vectors.glob("*.vec"):
        (data / vector.name).symlink_to(vector.resolve())
    (data / "slhdsa").symlink_to(slh, target_is_directory=True)
    env = dict(os.environ, CARGO_MANIFEST_DIR=str(layout),
               CLEVER_PQ_ACVP_FULL="1" if args.full else "0")
    for suite, count in (("ml", 7), ("slhdsa", 25)):
        test = Path(tmp) / suite
        subprocess.run(["rustc", "--edition=2021", "-O", "--test", str(tests / (suite + ".rs")),
                        *(a for d in deps for a in ("-L", "dependency=" + str(d))),
                        "--extern", f"clever_pq={artifact}", "-o", str(test),
                        *(arg for name in cfg for arg in ("--cfg", name))],
                       env=env, check=True)
        listing = subprocess.check_output([test, "--list"], text=True)
        assert listing.count(": test") == count, listing
        if not args.build_only:
            subprocess.run([test, "--test-threads", str(args.threads), "--nocapture"],
                           env=env, check=True)
