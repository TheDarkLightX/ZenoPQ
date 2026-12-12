"""Check the actual Rust permutation against the coordinate model, then replay Lean."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent.parent / "src" / "sponge.rs"
SPEC = HERE / "Keccak.rs"
LEAN = HERE / "Keccak.lean"


def once(text, target, replacement):
    if text.count(target) != 1:
        raise ValueError(f"expected one occurrence of {target!r}")
    return text.replace(target, replacement)


def iota():
    # FIPS 202 section 3.2.5. Advance the 8-bit LFSR seven times per round.
    state = 1
    for _ in range(24):
        value = 0
        for j in range(7):
            value |= (state & 1) << (2 ** j - 1)
            state = ((state << 1) & 255) ^ (0x71 if state & 128 else 0)
        yield value


def offsets(text, marker):
    # Require an equal literal table in Lean and Verus.
    if text.count(marker) != 1:
        raise ValueError(f"expected one offset table at {marker!r}")
    raw = text.split(marker)[1].split("]", 1)[0]
    return [int(n) for n in raw.split(",")]


def annotate(rust):
    # Only add type contracts, the loop invariant, and ghost proof statements.
    # Remove these additions in reverse order and require the original text.
    source = rust
    edits = []

    def add(old, new):
        nonlocal rust
        rust = once(rust, old, new)
        edits.append((old, new))

    add("-> [u64; 5] {", """-> (r: [u64; 5])
    ensures
        r[0] == a ^ (!b & c), r[1] == b ^ (!c & d),
        r[2] == c ^ (!d & e), r[3] == d ^ (!e & a), r[4] == e ^ (!a & b),
    {""")
    add("i: usize) -> u64 {", """i: usize) -> (r:u64)
    requires i < 5,
    ensures r == col(a,i as int),
    {""")
    post = "\n".join(f"    r[{i}] == next(a,rc,{i % 5},{i // 5})," for i in range(25))
    add("rc: u64) -> [u64; 25] {", """rc: u64) -> (r:[u64;25])
    ensures
""" + post + """
    { reveal(next);""")
    add("fn permute(a: &mut [u64; 25]) {", """fn permute(a: &mut [u64; 25])
    ensures *final(a) == rounds(*old(a),24),
    {""")
    add("while i < 24 {", """while i < 24
        invariant i <= 24, *a == rounds(*old(a),i as int),
        decreases 24-i,
    {""")
    step = "*a = round(a, ROUND_CONSTANTS[i]);"
    add(step, "let ghost before = *a;\n        " + step +
        "\n        proof { agrees(&before, ROUND_CONSTANTS[i as int], *a); }")
    restored = rust
    for old, new in reversed(edits):
        restored = once(restored, new, old)
    if source != restored:
        raise ValueError("Verus input does not preserve the production code")
    return """
verus! {
proof fn agrees(a:&[u64;25], rc:u64, r:[u64;25])
requires
""" + post + """
ensures r==model(a,rc),
{
    reveal(model);
    assert(r =~= model(a,rc));
}
}

verus! {
""" + rust + "\n}\n"


def main():
    model = SPEC.read_text()
    verus_table = offsets(model, "let offsets: [u32;25] = [")
    if len(verus_table) != 25 or verus_table != offsets(LEAN.read_text(), "def offsets : List Nat := ["):
        raise ValueError("Verus and Lean rotation tables disagree")
    constants = ", ".join(f"{x}u64" for x in iota())
    model = once(model, "spec fn rounds", f"const IOTA: [u64;24] = [{constants}];\n\nspec fn rounds")
    source = SOURCE.read_text()
    start, end = "const ROUND_CONSTANTS:", "#[derive(Clone)]"
    if source.count(start) != 1 or source.count(end) != 1:
        raise ValueError("permutation section changed")
    rust = source[source.index(start):source.index(end)]
    if re.findall(r"\bfn (\w+)", rust) != ["chi", "parity", "round", "permute"]:
        raise ValueError("unexpected permutation functions")
    for path in (SOURCE, SPEC, LEAN):
        print(path.name, hashlib.sha256(path.read_bytes()).hexdigest(), flush=True)
    with TemporaryDirectory() as tmp:
        file = Path(tmp) / "check.rs"
        verify = [os.environ.get("VERUS", "verus"), "--crate-type=lib", "--no-cheating", str(file)]
        file.write_text(model + annotate(rust))
        subprocess.run(verify, check=True)
        wrong = once(rust, "(a[6] ^ d1).rotate_left(44)", "(a[6] ^ d1).rotate_left(45)")
        file.write_text(model + annotate(wrong))
        result = subprocess.run(verify, capture_output=True, text=True)
        message = result.stdout + result.stderr
        if (result.returncode == 0 or "postcondition not satisfied" not in message
                or "next(a,rc," not in message):
            raise RuntimeError("expected failure of a round postcondition\n" + message)
        print("PASS Verus rejected changing rho(1,1) from 44 to 45", flush=True)
    subprocess.run([os.environ.get("LEAN", "lean"), str(LEAN)], check=True)
    print("PASS Lean checked both pi inverses, lane coverage and the rho walk")


if __name__ == "__main__":
    main()
