#!/usr/bin/env python3
r"""AJP1 flip test -- per-string tamper test over the wire spec's section 15.

Usage:  python3 tools/flip_test.py   # exit 0 = the measured classification
                                     # matches the numbers claimed in the spec
                                     # section 16 AND every label:HEX string
                                     # is caught (exit 1 otherwise)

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

Expected classification (spec section 16, v0.4.15): 155 lines with >=8 hex
= 139 label:HEX lines (every string caught) + 16 non-label lines (13 lines
whose every string is uncaught: 2 map decompositions + 11 prose lines; 3
lines with at least one caught string: 15.8 wrong-password line, 15.11 relay
common-input line, 15.13 CRL common-input line). 170 strings flipped, 27
uncaught, all in the 13 exit-0 lines' duplicate copies or map decompositions
(the V13 common-input line's rekey_nonce is a repeat of the V7 published
value). No vector or execution-logic change in v0.4.15, so the classification
is unchanged from v0.4.14.

The spec file is read and written as BYTES (v0.4.12, DeepSeek P1-2): the
old text-mode read/write silently converted CRLF to LF on Linux while the
"restored identical" check (which compared newline-normalised text) still
passed. The restore is now verified byte-for-byte against the original
bytes. If verify_vectors.py fails to import (e.g. cbor2 missing after a
VM restart), the run aborts instead of reporting false "caught" results.

Baseline check (v0.4.13, ChatGPT P1-2 + DeepSeek FLAG): before flipping
anything, the unmodified script is run once and must exit 0. Without this,
a script that was already broken would make every flip "fail" and the tool
would report all label lines as caught (the section 16 count check would
eventually catch a global failure, but only after 170 wasted runs and
without saying the script was broken from the start).
"""
import glob
import os
import re
import subprocess
import sys

HEX = re.compile(r"[0-9A-F]{8,}")
LABEL = re.compile(r"^\s*[^:`\n]{1,60}:\s*[0-9A-F]{8,}")
# section 16 claim, parsed from the wire doc itself (so a stale claim fails
# loudly instead of passing silently)
CLAIM = {
    "total": re.compile(r"含 ≥8 hex 的行共 (\d+) 行"),
    "label": re.compile(r"= (\d+) 个标签行"),
    "nonlabel": re.compile(r"\+ (\d+) 个非标签行"),
    "all0": re.compile(r"(\d+) 行逐串全 exit 0"),
    "some1": re.compile(r"(\d+) 行有串 exit 1"),
    "strings": re.compile(r"逐串翻转共 (\d+) 串、(\d+) 串未捕获"),
}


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
    orig_bytes = open(path, "rb").read()
    orig = orig_bytes.decode("utf-8")
    # baseline check (v0.4.13): the unmodified script must exit 0 before any
    # flip, so a pre-existing breakage is not misread as "every flip caught".
    base = subprocess.run(
        [sys.executable, "tools/verify_vectors.py"],
        cwd=repo, capture_output=True, text=True)
    if "ModuleNotFound" in base.stderr or "No module named" in base.stderr:
        raise SystemExit(
            "baseline verify_vectors.py failed to import (%s); "
            "reinstall with: pip install --break-system-packages "
            "cbor2 cryptography" % base.stderr.strip().splitlines()[-1])
    if base.returncode != 0:
        print("FAIL: baseline verify_vectors.py exits %d on the unmodified doc; "
              "fix it before flipping" % base.returncode)
        tail = base.stderr.strip().splitlines()
        if tail:
            print("  last stderr line: %s" % tail[-1])
        sys.exit(1)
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
            open(path, "wb").write("\n".join(lines).encode("utf-8"))
            r = subprocess.run(
                [sys.executable, "tools/verify_vectors.py"],
                cwd=repo, capture_output=True, text=True)
            if "ModuleNotFound" in r.stderr or "No module named" in r.stderr:
                open(path, "wb").write(orig_bytes)
                raise SystemExit(
                    "verify_vectors.py failed to import (%s); "
                    "reinstall with: pip install --break-system-packages "
                    "cbor2 cryptography" % r.stderr.strip().splitlines()[-1])
            total_strings += 1
            codes.append(r.returncode)
            if r.returncode == 0:
                uncaught.append((i + 1, j, old[:20], "label" if is_label else "non-label"))
            lines[i] = orig.split("\n")[i]
            open(path, "wb").write("\n".join(lines).encode("utf-8"))
        line_results[i + 1] = (is_label, codes)
    # byte-for-byte restore check (not newline-normalised text)
    open(path, "wb").write(orig_bytes)
    if open(path, "rb").read() != orig_bytes:
        print("FAIL: doc restore mismatch (bytes differ)")
        sys.exit(1)
    label_lines = [n for n, (lab, _) in line_results.items() if lab]
    nonlabel = [n for n, (lab, _) in line_results.items() if not lab]
    nonlabel_all0 = [n for n in nonlabel if all(c == 0 for c in line_results[n][1])]
    nonlabel_some1 = [n for n in nonlabel if any(c == 1 for c in line_results[n][1])]
    label_bad = [n for n in label_lines if any(c == 0 for c in line_results[n][1])]
    measured = {
        "total": len(line_results),
        "label": len(label_lines),
        "nonlabel": len(nonlabel),
        "all0": len(nonlabel_all0),
        "some1": len(nonlabel_some1),
        "strings": total_strings,
        "uncaught": len(uncaught),
    }
    print(f"lines with >=8 hex: {measured['total']}")
    print(f"label:HEX lines: {measured['label']}, of which any string exit 0: {label_bad}")
    print(f"non-label lines: {measured['nonlabel']} = all-strings-exit-0: {measured['all0']} + some-string-exit-1: {measured['some1']}")
    print(f"non-label all-exit-0 lines: {nonlabel_all0}")
    print(f"non-label some-exit-1 lines: {nonlabel_some1}")
    print(f"total hex strings flipped: {measured['strings']}, uncaught (exit 0): {measured['uncaught']}")
    for ln, j, s, kind in uncaught:
        print(f"  UNCAUGHT L{ln} str#{j} [{kind}]: {s}...")
    print("doc restored identical (bytes)")
    # exit contract (v0.4.12, DeepSeek P1-2): a label line whose string is
    # uncaught, or any measured count differing from the section 16 claim,
    # is a failure -- the tool must not exit 0 on a broken classification.
    sec16 = orig[orig.find("## 16. "):]
    claimed = {}
    for k, pat in CLAIM.items():
        m = pat.search(sec16)
        if not m:
            print(f"FAIL: section 16 claim not parseable for {k}")
            sys.exit(1)
        if k == "strings":
            claimed["strings"] = int(m.group(1))
            claimed["uncaught"] = int(m.group(2))
        else:
            claimed[k] = int(m.group(1))
    bad = []
    if label_bad:
        bad.append(f"label lines with an uncaught string: {label_bad}")
    for k in ("total", "label", "nonlabel", "all0", "some1", "strings", "uncaught"):
        if measured[k] != claimed[k]:
            bad.append(f"{k}: measured {measured[k]} != section 16 claim {claimed[k]}")
    if bad:
        print("FAIL: classification does not match section 16:")
        for b in bad:
            print(f"  {b}")
        sys.exit(1)
    print("classification matches section 16")


if __name__ == "__main__":
    main()
