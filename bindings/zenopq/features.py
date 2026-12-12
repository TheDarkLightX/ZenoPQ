"""Check all portable feature masks and each native dispatch policy."""
from itertools import combinations
from pathlib import Path
import subprocess

here=Path(__file__).resolve().parent
def check(features, tests):
    print("Checking",features or "empty",flush=True)
    args = ["cargo","test" if tests else "check","--locked","--release","--lib","--no-default-features"]
    if features:
        args.extend(["--features",",".join(features)])
    subprocess.run(args,cwd=here,check=True)

families=("ml-kem","ml-dsa","slh-dsa","os-rng")
for n in range(5):
    for features in combinations(families,n):
        check(features,features in [families[:3],families])
for feature in ["clever-scheduler","single-scope","all-scopes","staged-wots"]:
    check([feature],False)
subprocess.run(["cargo","test","--release","--locked","--all-features"],cwd=here,check=True)
