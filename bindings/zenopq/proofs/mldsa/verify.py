"""Verify the production coefficient helpers. Requires Verus on PATH or VERUS."""
import hashlib
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().parents[2] / "src/ml_dsa/digits.rs"
PRELUDE = """
use vstd::prelude::*;
verus! {
#[verifier::inline]
pub open spec fn digit(a:int, h:int, l:int, g:int, m:int) -> bool {
    &&& 0 <= h < m
    &&& -g <= l <= g
    &&& (l == -g ==> h == 0)
    &&& (a == 2*g*h+l || (h == 0 && l < 0 && a == 8380417+l))
}

#[verifier::inline]
pub open spec fn base(short:bool) -> int { if short { 44 } else { 16 } }

// The congruence, range and wrap rule select one decomposition.
pub proof fn unique(a:int, short:bool, h:int, l:int, other_h:int, other_l:int)
    requires
        0 <= a < 8380417,
        short ==> digit(a,h,l,95232,44),
        !short ==> digit(a,h,l,261888,16),
        short ==> digit(a,other_h,other_l,95232,44),
        !short ==> digit(a,other_h,other_l,261888,16),
    ensures h == other_h && l == other_l,
{
    if short {} else {}
}
"""
CONTRACTS = [
    ("decompose(a: u32, short: bool)", "(i32, i32)", """
    requires a < 8380417,
    ensures
        short ==> digit(a as int,r.0 as int,r.1 as int,95232,44),
        !short ==> digit(a as int,r.0 as int,r.1 as int,261888,16),
"""),
    ("power2(a: u32)", "(i32, i32)", """
    requires a < 8380417,
    ensures 0 <= r.0 < 1024, -4096 < r.1 <= 4096, a == 8192*r.0+r.1,
"""),
    ("adjust(hi: i32, lo: i32, h: i32, short: bool)", "i32", """
    requires 0 <= hi < base(short), 0 <= h <= 1,
    ensures
        0 <= r < base(short),
        h == 0 ==> r == hi,
        h == 1 && lo > 0 ==> r == (if hi+1 == base(short) { 0 } else { hi+1 }),
        h == 1 && lo <= 0 ==> r == (if hi == 0 { base(short)-1 } else { hi-1 }),
"""),
]


def change(text, original, replacement):
    if text.count(original) != 1:
        raise ValueError("Expected exactly one occurrence of " + original)
    return text.replace(original, replacement)


def checked_unit(source):
    # Keep the entire Rust source, modifying only visibility, return
    # bindings and contracts. Module docs go outside the Verus macro.
    docs, separator, body = source.partition("\n\n")
    if not separator or not all(line.startswith("//!") for line in docs.splitlines()):
        raise ValueError("Unexpected header")
    for signature, result, contract in CONTRACTS:
        old = f"pub(super) fn {signature} -> {result} {{"
        new = f"pub fn {signature} -> (r: {result}){contract}{{"
        body = change(body, old, new)
    return docs + "\n" + PRELUDE + body + "\n}\n"


def verify():
    verifier = os.environ.get("VERUS", "verus")
    subprocess.run([verifier, "--version"], check=True)
    source = SOURCE.read_text()
    print("digits.rs SHA256", hashlib.sha256(source.encode()).hexdigest(), flush=True)
    mutations = [
        ("wrap correction", "hi * 190464 - carry", "hi * 190464"),
        ("halfway rounding", "a + 4095", "a + 4096"),
        ("zero low digit", "if lo > 0", "if lo >= 0"),
    ]
    with TemporaryDirectory() as folder:
        path = Path(folder) / "digits.rs"
        args = [verifier, "--crate-type=lib", "--no-cheating", str(path)]
        path.write_text(checked_unit(source))
        result = subprocess.run(args, capture_output=True, text=True)
        report = result.stdout + result.stderr
        print(report, end="")
        if result.returncode or "4 verified, 0 errors" not in report:
            raise SystemExit("Verus did not establish all four obligations")
        for label, old, new in mutations:
            path.write_text(checked_unit(change(source, old, new)))
            result = subprocess.run(args, capture_output=True, text=True)
            report = result.stdout + result.stderr
            if not result.returncode or "postcondition not satisfied" not in report:
                raise SystemExit("Expected a failed postcondition for " + label + "\n" + report)
            print("PASS Verus rejected altered", label)


if __name__ == "__main__":
    verify()
