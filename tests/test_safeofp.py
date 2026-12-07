"""Offline end-to-end test: fake OFP extraction + fake `edl` that behaves like bkerler/edl output."""
import os, sys, stat, tempfile, textwrap, json

T = tempfile.mkdtemp()
FAKE_EDL = os.path.join(T, "fake_edl.py")
CALLS = os.path.join(T, "calls.jsonl")
MODE = os.path.join(T, "mode")  # "good" | "wrongmodel" | "auth"

open(FAKE_EDL, "w").write(textwrap.dedent(f"""
import sys, json, os
args = sys.argv[1:]
open({CALLS!r}, "a").write(json.dumps(args) + "\\n")
mode = open({MODE!r}).read().strip()
cmd = args[0]
if mode == "auth":
    print("Sahara ... firehose - [LIB]: ERROR: Failed: NAK: Authentication required (VIP)")
    sys.exit(1)
if cmd == "printgpt":
    print('''
Version 0x2
------------------------
HWID:              0x0013f0e100510000 (MSM_ID:0x0013f0e1,OEM_ID:0x0051,MODEL_ID:0x0000)
CPU detected:      "sm6125"
PK_HASH:           0xaabbccddeeff00112233445566778899aabbccddeeff00112233445566778899
Serial:            0x4971f38f
''')
    big = 0x20000 if mode == "wrongmodel" else 0x10000
    print("\\nParsing Lun 0:\\nGPT Table:\\n-------------")
    print(f"persist:             Offset 0x0000000000006000, Length 0x0000000002000000, Flags 0x0, UUID x, Type 0x0, Active False")
    print(f"userdata:            Offset 0x0000000000006000, Length 0x0000000099990000, Flags 0x0, UUID x, Type 0x0, Active False")
    print("\\nParsing Lun 4:\\nGPT Table:\\n-------------")
    print(f"modemst1:            Offset 0x0000000000006000, Length 0x0000000000200000, Flags 0x0, UUID x, Type 0x0, Active False")
    print(f"modemst2:            Offset 0x0000000000006000, Length 0x0000000000200000, Flags 0x0, UUID x, Type 0x0, Active False")
    print(f"boot_a:              Offset 0x0000000000006000, Length 0x{{big:016x}}, Flags 0x0, UUID x, Type 0x0, Active True")
elif cmd == "r":
    SIZES = {{"persist": 0x2000000, "modemst1": 0x200000, "modemst2": 0x200000}}
    for l, f in zip(args[1].split(","), args[2].split(",")):
        open(f, "wb").truncate(SIZES.get(l, 512))
    print("Dumped")
elif cmd == "qfil":
    import xml.etree.ElementTree as ET
    for x in args[1].split(","):
        print("[qfil] programming " + x)
        for el in ET.parse(os.path.join(args[3], x)).getroot().iter("program"):
            if el.get("filename"):
                print("[qfil] programming " + os.path.join(args[3], el.get("filename")) + " to partition(0)@sector(6)...")
    print("[qfil] raw programming ok.")
"""))

os.environ["SAFEOFP_EDL"] = f"{sys.executable} {FAKE_EDL}"
os.environ["SAFEOFP_ARB"] = ""
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import core as F  # noqa: E402
F.ARBEXTRACT = None

# --- fake extracted OFP ---
ofp = os.path.join(T, "RMX2185_11_A.79_202204.ofp")
open(ofp, "wb").write(b"x")
fw = ofp[:-4] + "_extracted"
os.makedirs(fw)
open(os.path.join(fw, "prog_firehose_ddr.elf"), "wb").write(
    b"\x7fELF....OU=01 0000000000000000 SW_ID..OU=02 0013F0E100000000 HW_ID..OU=04 0051 OEM_ID..")
open(os.path.join(fw, "ProFile.xml"), "w").write('<Setting><BasicInfo Project="20682" Version="A.79" /></Setting>')
def prog(label, fn, lun, sectors):
    return (f'<program SECTOR_SIZE_IN_BYTES="4096" filename="{fn}" label="{label}" '
            f'num_partition_sectors="{sectors}" physical_partition_number="{lun}" start_sector="6" />')
open(os.path.join(fw, "rawprogram0.xml"), "w").write(
    "<?xml version='1.0'?><data>" + prog("persist", "persist.img", 0, 8192) +
    prog("userdata", "userdata.img", 0, 999) + "</data>")
open(os.path.join(fw, "rawprogram4.xml"), "w").write(
    "<?xml version='1.0'?><data>" + prog("modemst1", "modemst1.bin", 4, 512) + prog("modemst2", "", 4, 512) +
    prog("boot_a", "boot.img", 4, 16) + "</data>")
open(os.path.join(fw, "patch0.xml"), "w").write("<data/>")
for fn in ("persist.img", "userdata.img", "modemst1.bin", "boot.img"):
    open(os.path.join(fw, fn), "wb").write(b"img")
F.write_extract_mark(fw, ofp)

logs = []
def run_case(mode):
    open(MODE, "w").write(mode)
    open(CALLS, "w").close()
    s = F.Session(log=logs.append)
    s.opts["serial"] = False
    s.opts["arb_risk"] = True  # this fixture has no xbl_config/sbl1 and no arbextract
    s.load(ofp)
    return s, s.verify()

# 1) matching phone -> passes, flashes without the 3
s, ok = run_case("good")
for c in s.checks: print(("OK  " if c[0] else "BAD ") + c[1])
assert ok, "good case should pass"
assert s.opts["memory"] == "ufs" and s.opts["projid"] == "20682"
assert F.model_from_name(ofp) == "RMX2185"
bdir = s.backup(F.PROTECT_CORE + F.PROTECT_EXTRA)
assert sorted(os.listdir(bdir)) == ["modemst1.img", "modemst2.img", "persist.img"], os.listdir(bdir)
assert s.flash(set(F.PROTECT_CORE))
safe4 = open(os.path.join(fw, "rawprogram4_safe.xml")).read()
safe0 = open(os.path.join(fw, "rawprogram0_safe.xml")).read()
assert "modemst1" not in safe4 and "modemst2" not in safe4 and "boot_a" in safe4
assert "persist" not in safe0 and "userdata" in safe0
calls = [json.loads(l) for l in open(CALLS)]
qfil = next(c for c in calls if c[0] == "qfil")
assert qfil[1] == "rawprogram0_safe.xml,rawprogram4_safe.xml" and qfil[2] == "patch0.xml", qfil
assert "--loader=" + os.path.join(fw, "prog_firehose_ddr.elf") in qfil and "--memory=ufs" in qfil
assert any(c[0] == "reset" for c in calls)
print("PASS good phone")

# 2) wrong model (boot size differs) -> blocked
s, ok = run_case("wrongmodel")
assert not ok and any("Size mismatch" in m for g, m in s.checks if not g)
print("PASS wrong model blocked:", [m for g, m in s.checks if not g])

# 3) auth-locked phone -> blocked with clear reason
s, ok = run_case("auth")
assert not ok and any("server auth" in m for g, m in s.checks if not g)
print("PASS auth phone blocked")

# 4) ARB logic
assert F.check_arb(1, 2)[0] is False and F.check_arb(2, 2)[0] is True and F.check_arb(None, 1)[0] is False and F.check_arb(None, 1, accept=True)[0] is True
# 5) Sahara V3 output parse
d = F.parse_edl_info("- MSM HWID : 0x28c0e1 | model_id:0xa012 | oem_id:0051 OPPO\n- OEM PKHASH : 3cceb55b6d88a0be\n- HW_ID : 0028c0e10051a012")
assert d["msm"] == 0x28c0e1 and d["model"] == 0xa012 and d["oem"] == 0x51 and d["hwid"] == "0028c0e10051a012"
print("PASS ARB + V3 parsing\nALL TESTS PASSED")
