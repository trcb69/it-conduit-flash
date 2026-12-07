"""MediaTek failure paths (v0.5.0 hardening), offline with a fake `mtk`.
Rule under test: whenever the backup, identity or a write is not provably good, no `w` line runs / flash is False."""
import json, os, sys, tempfile, textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
T = tempfile.mkdtemp()
DATA = os.path.join(T, "data"); os.makedirs(DATA)
os.environ["CONDUIT_DATA"] = DATA
FAKE = os.path.join(T, "fake_mtk.py"); CALLS = os.path.join(T, "calls.jsonl"); MODE = os.path.join(T, "mode")
LAYOUT = [("nvram", 0x1000000, 0x100000, "EMMC_USER", "NONE"), ("persist", 0x2000000, 0x100000, "EMMC_USER", "NONE"),
          ("boot", 0x3000000, 0x100000, "EMMC_USER", "boot.img"), ("super", 0x4000000, 0x200000, "EMMC_USER", "super.img")]

open(FAKE, "w").write(textwrap.dedent(f"""
import sys, json, time
args = sys.argv[1:]; mode = open({MODE!r}).read().strip()
LAYOUT = {LAYOUT!r}
def rec(x): open({CALLS!r}, "a").write(json.dumps(x) + "\\n")
rec(args)
print("Preloader - \\tCPU:\\t\\t\\tMT6765/MT8768t(Helio P35/G35)")
print("Preloader - HW code:\\t\\t\\t0x766")
if mode != "no_meid":
    print("Preloader - ME_ID:\\t\\t\\tA1B2C3D4E5F60718293A4B5C6D7E8F90", flush=True)
if args[0] == "printgpt":
    print("\\nGPT Table:\\n-------------")
    for n, st, sz, reg, fn in LAYOUT:
        print(f"{{n+':':20}} Offset 0x{{st:016x}}, Length 0x{{sz:016x}}, Flags 0x0, UUID x, Type x")
elif args[0] == "script":
    for line in open(args[1]).read().splitlines():
        rec(["SCRIPT", line]); p = line.split(" ")
        if p[0] == "r":
            if mode == "backup_fail":
                print("Failed to dump sector 0 with sector count 1."); continue
            for n, f in zip(p[1].split(","), p[2].split(",")):
                open(f, "wb").truncate(512 if mode == "backup_short" else dict((x[0], x[2]) for x in LAYOUT)[n])
        elif p[0] == "w" and mode != "noconnect":
            for f in p[2].split(","): print(f"Wrote {{f}} to sector 0 with sector count 1.")
"""))
os.environ["CONDUIT_MTK"] = f"{sys.executable} {FAKE}"
sys.path.insert(0, os.path.join(HERE, ".."))
import core, core_mtk  # noqa: E402


def scatter_text(layout, platform="MT6765", storage="EMMC", region_fix=None):
    rows = [f"- general: MTK_PLATFORM_CFG\n  info:\n    - config_version: V1.1.2\n      platform: {platform}\n"
            f"      project: p\n      storage: {storage}\n"]
    for i, (n, st, sz, reg, fn) in enumerate(layout):
        rows.append(f"- partition_index: SYS{i}\n  partition_name: {n}\n  file_name: {fn}\n"
                    f"  is_download: {'true' if fn != 'NONE' else 'false'}\n  linear_start_addr: {hex(st)}\n"
                    f"  partition_size: {hex(sz)}\n  region: {reg}\n")
    return "\n".join(rows)

def firmware(name, layout=LAYOUT, files=True, **kw):
    fw = os.path.join(T, name); os.makedirs(fw)
    for n, st, sz, reg, fn in layout:
        if fn != "NONE" and files:
            open(os.path.join(fw, fn), "wb").write(b"\0" * 16)
    path = os.path.join(fw, "MT6765_Android_scatter.txt")
    open(path, "w").write(scatter_text(layout, **kw))
    return path

def session(mode, path):
    open(MODE, "w").write("good"); open(CALLS, "w").close()
    s = core_mtk.MtkSession(log=lambda m: None); s.load(path); ok = s.verify()
    open(MODE, "w").write(mode); open(CALLS, "w").close()
    return s, ok

def writes():
    return [l for l in open(CALLS) if '"SCRIPT"' in l and '"w ' in l]

SC = firmware("fw_ok")
s, ok = session("good", SC); assert ok, s.checks
assert s.flash(set())  # empty skip: protected partitions are still skipped by the engine
w = [json.loads(l)[1] for l in open(CALLS) if '"SCRIPT"' in l and '"w ' in l]
assert w and w[0].split()[1].split(",") == ["boot", "super"], w
print("PASS good flash, protected forced into skip")

# M1: failed / short backup -> no write, False
for m in ("backup_fail", "backup_short"):
    s, ok = session(m, SC); assert ok
    assert s.flash(set()) is False and not writes(), m
print("PASS M1 failed/short backup stops before any write")

# M3: ME_ID never reported -> verify itself fails; a flash run that loses it never writes
s, _ = session("no_meid", SC); ok = s.verify()
assert ok is False and any("ME_ID" in m for g, m in s.checks if not g)
s, _ = session("good", SC); open(MODE, "w").write("no_meid")
assert s.flash(set()) is False and not writes()
print("PASS M3 no ME_ID -> blocked")

# M2: connect/write silently does nothing (rc 0, no 'Wrote') -> not success
s, ok = session("noconnect", SC); assert ok
assert s.flash(set()) is False
print("PASS M2 no write confirmation -> False")

# M2/M13: restore with empty labels is False
b = core.os.path.join(core.DATA, "backups", "x"); os.makedirs(b)
s, ok = session("good", SC); assert s.restore(b, ["persist"]) is False
print("PASS M13 empty restore")

# M6: missing / oversized firmware file -> verify red and flash refuses
SC2 = firmware("fw_missing", files=False)
s, ok = session("good", SC2); assert ok is False and any("missing" in m for g, m in s.checks if not g)
try:
    s.flash(set()); raise SystemExit("flashed with missing files")
except RuntimeError:
    pass
assert not writes()
SC3 = firmware("fw_big"); open(os.path.join(os.path.dirname(SC3), "boot.img"), "wb").write(b"\0" * 0x200000)
s, ok = session("good", SC3); assert ok is False and any("larger than partition" in m for g, m in s.checks if not g)
print("PASS M6 missing/oversize firmware")

# M4: UFS user region is compared (not skipped); zero compared = red
ufs = [(n, st, sz, "UFS_LU2" if reg == "EMMC_USER" else reg, fn) for n, st, sz, reg, fn in LAYOUT]
sc = core_mtk.parse_scatter(firmware("fw_ufs", ufs, storage="UFS"))
phone = {(0, n): sz for n, st, sz, r, f in LAYOUT}
bad = [dict(e, size=e["size"] * 2) for e in sc["entries"]]
assert any(not ok for ok, _ in core_mtk.check_gpt_mtk(bad, phone, {})), "UFS size mismatch went unnoticed"
other = [dict(e, region="UFS_LU0") for e in sc["entries"]]
assert any(not ok for ok, _ in core_mtk.check_gpt_mtk(other, phone, {}))
print("PASS M4 UFS layout checked")

# M9: legacy/empty scatter raises, missing platform is red, odd number does not crash raw
p = os.path.join(T, "v1_scatter.txt"); open(p, "w").write("PRELOADER 0x0\n{\n}\n")
try:
    core_mtk.parse_scatter(p); raise SystemExit("empty scatter accepted")
except RuntimeError:
    pass
assert core_mtk.check_chip("", {"cpu": "MT6765"})[0] is False
print("PASS M9 empty scatter / missing platform")

# M7: OFP cache without marker is not trusted
ofp = os.path.join(T, "A5.ofp"); open(ofp, "wb").write(b"x")
os.makedirs(ofp[:-4] + "_extracted"); open(os.path.join(ofp[:-4] + "_extracted", "_ofpinfo.json"), "w").write("{}")
try:
    core_mtk.decrypt_mtk_ofp(ofp); raise SystemExit("unmarked MTK cache reused")
except FileNotFoundError:
    pass
print("PASS M7 stale cache\nALL MTK FAILURE TESTS PASSED")
