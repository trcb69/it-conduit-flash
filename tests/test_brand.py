"""AC17: no SmartPack / Standard Holdings / SH- brand strings in ui/, build_win/ or README."""
import os, re
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
BAD = re.compile(r"SmartPack|Standard[ -]Holdings|\bSH-", re.I)
hits = []
for base in ("ui", "build_win", "README.md"):
    p = os.path.join(ROOT, base)
    files = [p] if os.path.isfile(p) else [os.path.join(d, f) for d, _, fs in os.walk(p) for f in fs]
    for f in files:
        if f.lower().endswith((".ttf", ".woff", ".woff2", ".ico", ".bmp", ".png", ".exe")):
            continue
        for n, line in enumerate(open(f, encoding="utf-8", errors="ignore"), 1):
            if BAD.search(line):
                hits.append(f"{os.path.relpath(f, ROOT)}:{n}")
assert not hits, hits
print("ALL BRAND TESTS PASSED")
