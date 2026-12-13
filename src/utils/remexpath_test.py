#!/usr/bin/env python3
"""Check the firmware's Remex path decoder (remexpath.c) against the shared
vectors in utils/remex_paths.json. Build the driver first:

    make -C src/utils remexpath_test && python3 src/utils/remexpath_test.py
"""
import json
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
vectors = json.load(open(os.path.join(here, "..", "..", "utils", "remex_paths.json"), encoding="utf-8"))["vectors"]
lines, want = [], []
for v in vectors:
    raw = bytes.fromhex(v["hex"]) if "hex" in v else v["path"].encode()
    lines.append(f"{v.get('max_path', 255)} {raw.hex()}\n")
    want.append(v["path"].encode("cp1252").hex() if v["valid"] else None)
out = subprocess.run([os.path.join(here, "remexpath_test")], input="".join(lines), capture_output=True,
                     text=True, check=True).stdout.splitlines()
failed = 0
for v, w, got in zip(vectors, want, out):
    ok = got == "bad" if w is None else got == "ok " + w
    if not ok:
        failed += 1
        print(f"FAIL {v.get('why', '')!r} {v.get('path', v.get('hex'))[:60]!r}: got {got[:40]}, want {w}")
print(f"{len(vectors) - failed} of {len(vectors)} vectors pass")
sys.exit(1 if failed or len(out) != len(vectors) else 0)
