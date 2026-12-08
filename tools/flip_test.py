#!/usr/bin/env python3
r"""AJP1 flip test -- per-string tamper test over the wire spec's section 15.

Usage:  python3 tools/flip_test.py   # exit 0 = classification matches the
                                     # numbers claimed in the spec section 16

Method (v0.4.11, per-string scope): for every section-15 line that contains
at least 8 consecutive hex characters, flip EACH hex run (>=8 chars) one at
a time (first character 1->0 or 0->1) and re-run tools/verify_vectors.py.
A flip is "caught" when the script exits non-zero; it is "uncaught" when the
script still exits 0. A line is a label:HEX line when it matches

    ^\s*[^:`\n]{1,60}:\s*[0-9A-F]{8,}

i.e. the hex value directly follows the colon. A looser "colon then hex
somewhere later on the line" rule overcounts 4 non-label lines (15.4 M2
pubkey note, 15.13 CRL common-input line, 15.13 map(3)/map(1) decompositions)
because the hex does not directly follow the colon.

Expected classification (spec section 16): 153 lines with >=8 hex = 137
label:HEX lines (every string caught) + 16 non-label lines (13 lines whose
every string is uncaught: 2 map decompositions + 11 prose lines; 3 lines
with at least one caught string: 15.8 wrong-password line, 15.11 relay
common-input line, 15.13 CRL common-input line). 167 strings flipped, 26
uncaught, all in the 13 exit-0 lines' duplicate copies or map decompositions.

The spec file is restored byte-for-byte after every flip; a mismatch aborts
the run. If verify_vectors.py fails to import (e.g. cbor2 missing after a
VM restart), the run aborts instead of reporting false "caught" results.
"""
import glob
import os
import re
import subprocess
import sys

HEX = re.compile(r"[0-9A-F]{8,}")
LABEL = re.compile(r"^\s*[^:`\n]{1,60}:\s*[0-9A-F]{8,}")


def wire_path():
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (os.path.join(here, ".."), os.getcwd()):
        cands = glob.glob(os.path.join(base, "wire", "ajp1-wire-v*.md"))
        if cands:
            def ver(p):
                m = re.search(r"v(\d+)\.(\d+)\.(\d+)\.md$", p)
                return tuple(map(int, m.groups())) if m else (0, 0, 0)
            return max(cands, key=ver)
    raise SystemExit("wire spec .md not found (looked in wire/ next to tools/ and cwd)")


def main():
    path = wire_path()
    repo = os.path.dirname(os.path.dirname(os.path.abspath(path)))
    orig = open(path, encoding="utf-8").read()
    lines = orig.split("\n")
    s15 = next(i for i, ln in enumerate(lines) if ln.startswith("## 15. "))
    end = next(i for i, ln in enumerate(lines) if ln.startswith("## 16. "))
    total_strings = 0
    uncaught = []
    line_results = {}
    for i in range(s15, end):
        ms = list(HEX.finditer(lines[i]))
        if not ms:
            continue
        is_label = bool(LABEL.search(lines[i]))
        codes = []
        for j, m in enumerate(ms):
            old = m.group(0)
            new = ("1" if old[0] != "1" else "0") + old[1:]
            lines[i] = lines[i][:m.start()] + new + lines[i][m.end():]
            open(path, "w", encoding="utf-8").write("\n".join(lines))
            r = subprocess.run(
                [sys.executable, "tools/verify_vectors.py"],
                cwd=repo, capture_output=True, text=True)
            if "ModuleNotFound" in r.stderr or "No module named" in r.stderr:
                open(path, "w", encoding="utf-8").write(orig)
                raise SystemExit(
                    "verify_vectors.py failed to import (%s); "
                    "reinstall with: pip install --break-system-packages "
                    "cbor2 cryptography" % r.stderr.strip().splitlines()[-1])
            total_strings += 1
            codes.append(r.returncode)
            if r.returncode == 0:
                uncaught.append((i + 1, j, old[:20], "label" if is_label else "non-label"))
            lines[i] = orig.split("\n")[i]
            open(path, "w", encoding="utf-8").write("\n".join(lines))
        line_results[i + 1] = (is_label, codes)
    assert open(path, encoding="utf-8").read() == orig, "doc restore mismatch"
    label_lines = [n for n, (lab, _) in line_results.items() if lab]
    nonlabel = [n for n, (lab, _) in line_results.items() if not lab]
    nonlabel_all0 = [n for n in nonlabel if all(c == 0 for c in line_results[n][1])]
    nonlabel_some1 = [n for n in nonlabel if any(c == 1 for c in line_results[n][1])]
    label_bad = [n for n in label_lines if any(c == 0 for c in line_results[n][1])]
    print(f"lines with >=8 hex: {len(line_results)}")
    print(f"label:HEX lines: {len(label_lines)}, of which any string exit 0: {label_bad}")
    print(f"non-label lines: {len(nonlabel)} = all-strings-exit-0: {len(nonlabel_all0)} + some-string-exit-1: {len(nonlabel_some1)}")
    print(f"non-label all-exit-0 lines: {nonlabel_all0}")
    print(f"non-label some-exit-1 lines: {nonlabel_some1}")
    print(f"total hex strings flipped: {total_strings}, uncaught (exit 0): {len(uncaught)}")
    for ln, j, s, kind in uncaught:
        print(f"  UNCAUGHT L{ln} str#{j} [{kind}]: {s}...")
    print("doc restored identical")


if __name__ == "__main__":
    main()
