"""Build a paired driver for the preceding Rust signer and ZenoPQ.

Both arms use one copy of the unchanged native ABI and the same control
library. Only the previous scheduler sources are read from Git history.
"""
from pathlib import Path
import argparse
import json
import os
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
EARLY = "fb3faa6ba60f4a7a4bccf91639d8f8fdd79a6e6d"
COMPACT = "3a3017ea7ca292deda9eb080ef34e2ea7fefa119"
TEAM = "5a35280686af7def7ab3bf75edd4414399b25e9f"
CRATE = "clever-pq-rust-scheduler"


def previous(base, path):
    return subprocess.check_output(
        ["git", "show", f"{base}:bindings/rust-signer/{path}"], cwd=HERE, text=True
    )


def swap(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected a single occurrence of {old!r}")
    return text.replace(old, new)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compact", action="store_true", help="use 3a3017e instead of fb3faa6")
    parser.add_argument("--single-scope", action="store_true",
                        help="enable the experimental path and compare with 3a3017e")
    experiment = parser.add_mutually_exclusive_group()
    experiment.add_argument("--staged-wots", choices=("team", "compact"),
                            help="compare staged WOTS to a selected Rust scheduler")
    experiment.add_argument("--scratch", choices=("team", "compact"),
                            help="compare the smaller temporary arrays to a selected scheduler")
    options = parser.parse_args()
    comparison = options.staged_wots or options.scratch
    if comparison and (options.compact or options.single_scope):
        parser.error("specify only one comparison")
    base = COMPACT if options.compact or options.single_scope else EARLY
    features = ["--features", f"{CRATE}/single-scope"] if options.single_scope else []
    if comparison:
        base = TEAM if comparison == "team" else COMPACT
        feature = "single-scope" if options.scratch else "staged-wots"
        features = ["--features", f"{CRATE}/{feature}"]
        if base == TEAM:
            features += ["--features", "previous/single-scope"]
    target = Path(os.environ.get("CARGO_TARGET_DIR", HERE / "target")).resolve()
    with tempfile.TemporaryDirectory(prefix="zenopq-compare-") as tmp:
        project = Path(tmp)
        old = project / "previous"
        (old / "src").mkdir(parents=True)
        for name in ("lib", "layout", "pool", "workspace"):
            (old / f"src/{name}.rs").write_text(previous(base, f"src/{name}.rs"))
        if base == TEAM:
            (old / "src/workspace").mkdir()
            file = "src/workspace/team.rs"
            (old / file).write_text(previous(base, file))
        manifest = swap(previous(base, "Cargo.toml"), CRATE, "previous")
        for name in ("native", "control"):
            manifest = swap(manifest, f'path = "{name}"', f'path = {json.dumps(str(HERE / name))}')
        (old / "Cargo.toml").write_text(manifest)
        (project / "Cargo.toml").write_text(
            '[package]\nname="compare-previous"\nversion="0.1.0"\nedition="2024"\npublish=false\n'
            '[dependencies]\nprevious={path="previous"}\n'
            f'{CRATE}={{path={json.dumps(str(HERE))}}}\n'
            f'pq-native={{path={json.dumps(str(HERE / "native"))}}}\n'
        )
        lock = (HERE / "Cargo.lock").read_text()
        record, = [row for row in lock.split("[[package]]") if f'name = "{CRATE}"' in row]
        lock += "[[package]]" + record.replace(CRATE, "previous")
        lock += ('[[package]]\nname = "compare-previous"\nversion = "0.1.0"\n'
                 f'dependencies = ["{CRATE}", "pq-native", "previous"]\n')
        (project / "Cargo.lock").write_text(lock)
        driver = (HERE / "src/bin/bench.rs").read_text()
        for before, after in (
            ("{Upstream, keygen,", "{keygen,"),
            ("Upstream(Upstream),", "Upstream(previous::Signer),"),
            ("Upstream::new(params, key, threads as u32, layers)", "previous::Signer::new(params, key, threads, layers)"),
            ("fn bytes(&self, params: Parameters, layers: u8)", "fn bytes(&self, _params: Parameters, _layers: u8)"),
            ("Self::Upstream(_) => Upstream::bytes(params, layers)", "Self::Upstream(signer) => signer.tracked_bytes()"),
        ):
            driver = swap(driver, before, after)
        (project / "src").mkdir()
        (project / "src/main.rs").write_text(driver)
        subprocess.run(["cargo", "build", "--release", "--locked", "--offline",
                        "--target-dir", str(target), *features], cwd=project, check=True)
        exe = target / "release/compare-previous"
        if comparison:
            exe = Path(shutil.copy2(exe, exe.with_name(f"against-{comparison}")))
        print(exe)


if __name__ == "__main__":
    main()
