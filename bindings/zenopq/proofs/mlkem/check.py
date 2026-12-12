"""Verify ML-KEM coefficient operations by inserting contracts and proof blocks.

No Rust files in the checkout are generated or modified. Run directly with
Python 3.10+, with VERUS or a verus executable on PATH.
"""

from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import tempfile
from textwrap import indent


SOURCE = Path(__file__).resolve().parents[2] / "src/ml_kem/arith.rs"
CHECKER = os.environ.get("VERUS", "verus")

contracts = {
    "div_q": "ensures v == a as int / 3329,",
    "reduce": "ensures v == a as int % 3329, v < 3329,",
    "fold": "requires a < 6658, ensures v == a as int % 3329, v < 3329,",
    "add": "requires a < 3329, b < 3329, ensures v == (a as int + b as int) % 3329, v < 3329,",
    "sub": "requires a < 3329, b < 3329, ensures v == (a as int - b as int) % 3329, v < 3329,",
    "mul": "requires a < 3329, b < 3329, ensures v == (a as int * b as int) % 3329, v < 3329,",
    "unpack_pair": """requires bytes.len() == 3,
    ensures
        v[0] == bytes[0] as int + 256*(bytes[1] as int % 16),
        v[1] == bytes[1] as int / 16 + 16*bytes[2] as int,
        v[0] < 4096, v[1] < 4096,
        v[0] as int + 4096 * v[1] as int == bytes[0] as int + 256 * bytes[1] as int + 65536 * bytes[2] as int,"""
}

proofs = {
    "div_q": {
        "    let approx": """    assert((1u64 << 32) / Q as u64 == 1290167) by (compute);
    assert(RECIPROCAL == 1290167);
    let ghost product = (a as u64 * RECIPROCAL) as u64;
    assert((product >> 32) == product / 4294967296u64) by (bit_vector);
""",
        "    let r =": """    assert(approx as int == a as int * 1290167 / 4294967296);
    assert(approx * 3329 <= a < (approx+2)*3329);
""",
        "    approx +": """    let ghost x = (Q-1) as u32;
    let ghost delta = x.wrapping_sub(r);
    assert((delta >> 31) == (if delta >= 2147483648u32 { 1u32 } else { 0u32 })) by (bit_vector);
    assert((delta >> 31) == (if r < Q { 0u32 } else { 1u32 }));
"""
    },
    "mul": {
        "    reduce(": """    assert(a*b <= 3328 * 3328) by (nonlinear_arith)
        requires a < 3329, b < 3329;
"""
    },
    "fold": {
        "    x.wrapping_add": """    assert((x >> 31) == (if x >= 2147483648u32 { 1u32 } else { 0u32 })) by (bit_vector);
    assert((x >> 31) == (if a < Q { 1u32 } else { 0u32 }));
"""
    },
    "unpack_pair": {
        "    [": """    let ghost x = bytes[0] as u16;
    let ghost z = bytes[2] as u16;
    assert((x | (y & 15u16) << 8) == (x + 256u16 * (y % 16u16))) by (bit_vector)
        requires x < 256, y < 256;
    assert((y >> 4 | z << 4) == (y / 16u16 + 16u16 * z)) by (bit_vector)
        requires z < 256, y < 256;
"""
    },
}

# These are the exact bit widths used by both ranks, including message bits.
widths = [1, 4, 5, 10, 11]
contracts["quantize"] = (
    "requires x < 3329, " + " || ".join(f"width == {w}" for w in widths)
    + ",\n    ensures\n"
    + "".join(
        f"        width == {w} ==> v == ((x as int * {1<<w} + 1664) / 3329) % {1<<w},\n"
        for w in widths
    )
)
contracts["expand"] = (
    "requires " + " || ".join(f"(width == {w} && x < {1<<w})" for w in widths)
    + ",\n    ensures v < 3329,\n"
    + "".join(
        f"        width == {w} ==> v == (x as int * 3329 + {1<<(w-1)}) / {1<<w},\n"
        for w in widths
    )
)
proofs["quantize"] = {"    div_q(": """    let ghost y = x as u32;
    let ghost shifted = (y << width);
    let ghost quotient = ((shifted + 1664) / 3329) as u32;
""" + "".join(f"""    if width == {w} {{
        assert((y << width) == y * {1<<w}) by (bit_vector)
            requires width == {w}, y < 3329;
        assert((1u32 << width) == {1<<w}) by (bit_vector)
            requires width == {w};
        assert((quotient & {((1<<w)-1)}u32) == quotient % {1<<w}u32) by (bit_vector);
    }}
""" for w in widths)}
proofs["expand"] = {"    ((x * Q": """    let ghost y = (x * Q + (1u32 << ((width - 1) as usize))) as u32;
""" + "".join(f"""    if width == {w} {{
        assert((1u32 << ((width - 1) as usize)) == {1<<(w-1)}) by (bit_vector)
            requires width == {w};
        assert((y >> width) == y / {1<<w}u32) by (bit_vector)
            requires width == {w};
    }}
""" for w in widths)}


def unique(pattern, text):
    matches = re.findall(pattern, text, re.M | re.S)
    if len(matches) != 1:
        raise ValueError(f"expected one match for {pattern!r}")
    return matches[0]


def instrument(src):
    """Add specification syntax and proof-only statements to real bodies."""
    modulus = unique(r"^pub\(super\) const Q: u32 = [0-9]+;$", src)
    pieces = ["#![forbid(unsafe_code)]", "mod arith {", "use vstd::prelude::*;",
              "verus! {", modulus]
    for name, contract in contracts.items():
        source = unique(rf"^(?:pub\(super\) )?fn {name}\(.*?\n\}}$", src)
        signature, ret = source.split(" -> ", 1)
        ty, body = ret.split("{", 1)
        body = body[:-1]
        original = body
        inserted = []
        for anchor, proof in proofs.get(name, {}).items():
            if body.count(anchor) != 1:
                raise ValueError(f"missing or ambiguous proof location in {name}")
            block = "    proof {\n" + indent(proof, "    ") + "    }\n"
            body = body.replace(anchor, block + anchor)
            inserted.append(block)
        # Erasing just the inserted blocks must return the original source body.
        erased = body
        for block in inserted:
            if erased.count(block) != 1:
                raise ValueError(f"ambiguous proof body in {name}")
            erased = erased.replace(block, "")
        if erased != original:
            raise ValueError(f"changed executable body in {name}")
        pieces.append(f"{signature} -> (v: {ty.strip()})\n    {contract}\n{{{body}}}")
    return "\n".join(pieces + ["}", "}", ""])


def check():
    src = SOURCE.read_text(encoding="utf8")
    program = instrument(src)
    print("ML-KEM source SHA256", sha256(src.encode()).hexdigest(), flush=True)
    print("Verus input SHA256", sha256(program.encode()).hexdigest(), flush=True)
    print("Checked functions", ", ".join(contracts), flush=True)
    subprocess.run([CHECKER, "--version"], check=True)
    args = [CHECKER, "--crate-type=lib", "--no-cheating"]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "kem_arith.rs"
        path.write_text(program)
        subprocess.run([*args, str(path)], check=True)
        # Require proof failures for well-typed variants. A compiler error,
        # timeout or verifier crash is not a successful negative control.
        mutations = [
            ("quotient correction", ".wrapping_sub(r) >> 31", ".wrapping_sub(r) >> 30",
             "v == a as int / 3329"),
            ("nibble alignment", "y >> 4 |", "y >> 5 |", "v[1] == bytes[1] as int / 16"),
            ("rounding", "width) + Q / 2", "width) + Q / 3", "v == ((x as int"),
        ]
        for name, old, new, goal in mutations:
            if src.count(old) != 1:
                raise ValueError(f"mutation location for {name} changed")
            changed = instrument(src.replace(old, new))
            if changed == program:
                raise ValueError(f"ineffective mutation of {name}")
            path.write_text(changed)
            result = subprocess.run([*args, str(path)], text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if (not result.returncode or "postcondition not satisfied" not in result.stdout
                    or goal not in result.stdout):
                raise RuntimeError(f"unexpected {name} result\n{result.stdout}")
            print("PASS Verus rejected altered", name, flush=True)


if __name__ == "__main__":
    check()
