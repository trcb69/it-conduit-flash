"""Oppo A3s-style case (SD450 / MSM8953, eMMC, 512-byte sectors, one LUN, sbl1 not xbl_config,
PrimaryGPT/BackupGPT rows in rawprogram0.xml). Runs fully offline against a fake `edl`."""
import json, os, sys, tempfile, textwrap

T = tempfile.mkdtemp()
FAKE = os.path.join(T, "fake_edl.py"); CALLS = os.path.join(T, "calls.jsonl"); MODE = os.path.join(T, "mode")
S = 512
# name, start_sector, sectors  (phone GPT for a CPH1803)
LAYOUT = [("modem", 131072, 180224), ("sbl1", 311296, 1024), ("persist", 393216, 65536),
          ("modemst1", 458752, 4096), ("modemst2", 462848, 4096), ("fsg", 466944, 4096),
          ("boot", 471040, 131072), ("system", 602112, 6291456), ("userdata", 6893568, 23000000)]

open(FAKE, "w").write(textwrap.dedent(f"""
import sys, json
args = sys.argv[1:]; open({CALLS!r}, "a").write(json.dumps(args) + "\\n")
mode = open({MODE!r}).read().strip(); cmd = args[0]
LAYOUT = {LAYOUT!r}
if cmd == "printgpt":
    if mode == "firehose_again":
        print("main - Device is in firehose mode, skipping sahara")
    else:
        print("HWID:              0x000460e100510000 (MSM_ID:0x000460e1,OEM_ID:0x0051,MODEL_ID:0x0000)")
        print('CPU detected:      "MSM8953"')
        print("PK_HASH:           0x" + "ab" * 32 + "\\nSerial:            0x1a2b3c4d")
    print("\\nParsing Lun 0:\\nGPT Table:\\n-------------")
    shift = 8192 if mode == "odm_layout" else 0
    for n, st, sz in LAYOUT:
        st2 = st + (shift if n in ("persist", "modemst1", "modemst2", "fsg") else 0)
        print(f"{{n+':':20}} Offset 0x{{st2*{S}:016x}}, Length 0x{{sz*{S}:016x}}, Flags 0x0, UUID x, Type 0x0, Active False")
elif cmd == "r":
    for l, f in zip(args[1].split(","), args[2].split(",")):
        open(f, "wb").truncate(dict((n, sz * {S}) for n, st, sz in LAYOUT)[l])
elif cmd == "qfil":
    import os, xml.etree.ElementTree as ET
    print("[qfil] programming rawprogram0_safe.xml")
    for el in ET.parse(os.path.join(args[3], args[1])).getroot().iter("program"):
        if el.get("filename"):
            print("[qfil] programming " + os.path.join(args[3], el.get("filename")) + " to partition(0)@sector(6)...")
    if mode == "write_fail":
        print("firehose - [LIB]: ERROR: Failed to program system.img")
    print("[qfil] raw programming ok.")
"""))
os.environ["SAFEOFP_EDL"] = f"{sys.executable} {FAKE}"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import core as F  # noqa: E402
F.ARBEXTRACT = None

ofp = os.path.join(T, "CPH1803EX_11_A.34_200519.ofp"); open(ofp, "wb").write(b"x")
fw = ofp[:-4] + "_extracted"; os.makedirs(fw)
open(os.path.join(fw, "prog_emmc_firehose_8953_ddr.mbn"), "wb").write(
    b"\x7fELF..OU=02 000460E100000000 HW_ID..OU=04 0051 OEM_ID..OU=06 0000 MODEL_ID..")
files = {"modem": "NON-HLOS.bin", "sbl1": "sbl1.mbn", "persist": "persist.img", "modemst1": "",
         "modemst2": "", "fsg": "fs_image.tar.gz.mbn.img", "boot": "boot.img", "system": "system.img",
         "userdata": "userdata.img"}
rows = ['<program SECTOR_SIZE_IN_BYTES="512" filename="gpt_main0.bin" label="PrimaryGPT" '
        'num_partition_sectors="34" physical_partition_number="0" start_sector="0" />']
for n, st, sz in LAYOUT:
    rows.append(f'<program SECTOR_SIZE_IN_BYTES="512" filename="{files[n]}" label="{n}" '
                f'num_partition_sectors="{sz if n != "userdata" else 0}" physical_partition_number="0" '
                f'start_sector="{st}" />')
rows.append('<program SECTOR_SIZE_IN_BYTES="512" filename="gpt_backup0.bin" label="BackupGPT" '
            'num_partition_sectors="33" physical_partition_number="0" start_sector="NUM_DISK_SECTORS-33." />')
open(os.path.join(fw, "rawprogram0.xml"), "w").write("<?xml version='1.0'?><data>" + "".join(rows) + "</data>")
open(os.path.join(fw, "patch0.xml"), "w").write("<patches/>")
for fn in [f for f in files.values() if f] + ["gpt_main0.bin", "gpt_backup0.bin"]:
    open(os.path.join(fw, fn), "wb").write(b"img")
F.write_extract_mark(fw, ofp)


def case(mode, s=None):
    open(MODE, "w").write(mode); open(CALLS, "w").close()
    if s is None:
        s = F.Session(log=lambda m: None); s.opts["serial"] = False; s.load(ofp)
    return s, s.verify()

# 1. matching A3s
s, ok = case("good")
for g, m in s.checks: print(("OK  " if g else "BAD ") + m)
assert ok and s.opts["memory"] == "emmc"
assert any("older chip (sbl1" in m for _, m in s.checks)
assert s.flash(set(F.PROTECT_CORE + F.PROTECT_EXTRA))
safe = open(os.path.join(fw, "rawprogram0_safe.xml")).read()
for p in ("persist", "modemst1", "modemst2", "fsg"):
    assert f'label="{p}"' not in safe, p
assert 'label="PrimaryGPT"' in safe and 'label="boot"' in safe
assert any(json.loads(l)[0] == "reset" for l in open(CALLS))
print("PASS A3s good: GPT rows not flagged, eMMC, legacy ARB note, protected removed, rebooted")

# 2. verify again while phone already in Firehose (no HWID printed) -> reuse first read
s, ok = case("firehose_again", s)
assert ok, s.checks
print("PASS re-verify in Firehose mode")

# 3. wrong variant whose persist/modemst sit elsewhere (e.g. CPH1853 ODM build) -> blocked
s, ok = case("odm_layout")
assert not ok and any("Layout differs" in m for g, m in s.checks if not g)
print("PASS layout shift blocked:", [m for g, m in s.checks if not g][0][:90])

# 4. a write fails mid-flash -> no reboot, phone kept in EDL
s, ok = case("good")
open(MODE, "w").write("write_fail"); open(CALLS, "w").close()
assert s.flash(set(F.PROTECT_CORE)) is False
assert not any(json.loads(l)[0] == "reset" for l in open(CALLS))
print("PASS failed write -> no reboot\nALL A3s TESTS PASSED")
