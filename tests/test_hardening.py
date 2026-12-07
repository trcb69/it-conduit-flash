"""Regression tests for the v0.5.0 safety hardening (Qualcomm engine + app bridge), offline with a fake `edl`.
Each case below failed on v0.4.0 (false success / fail-open) and must pass now."""
import json, os, sys, tempfile, textwrap, time

HERE = os.path.dirname(os.path.abspath(__file__))
T = tempfile.mkdtemp()
DATA = os.path.join(T, "data"); os.makedirs(DATA)
os.environ["CONDUIT_DATA"] = DATA
FAKE = os.path.join(T, "fake_edl.py"); CALLS = os.path.join(T, "calls.jsonl")
MODE = os.path.join(T, "mode"); SERIAL = os.path.join(T, "serial")
open(SERIAL, "w").write("4971f38f")

open(FAKE, "w").write(textwrap.dedent(f"""
import sys, json, os
import xml.etree.ElementTree as ET
args = sys.argv[1:]; mode = open({MODE!r}).read().strip(); cmd = args[0]
open({CALLS!r}, "a").write(json.dumps(args) + "\\n")
SIZES = {{"persist": 0x100000, "oppostanvbk": 0x1000, "boot": 0x10000, "xbl_config": 0x1000, "sbl1": 0x1000}}
if cmd == "printgpt":
    print("HWID:              0x0013f0e100510000 (MSM_ID:0x0013f0e1,OEM_ID:0x0051,MODEL_ID:0x0000)")
    print("PK_HASH:           0x" + "aa" * 32)
    print("Serial:            0x" + open({SERIAL!r}).read())
    print("\\nParsing Lun 0:\\nGPT Table:\\n-------------")
    for n, sz in SIZES.items():
        print(f"{{n+':':20}} Offset 0x0000000000006000, Length 0x{{sz:016x}}, Flags 0x0, UUID x, Type 0x0, Active False")
elif cmd == "r":
    for l, f in zip(args[1].split(","), args[2].split(",")):
        if mode != "readfail":
            open(f, "wb").truncate(512 if mode == "short" else SIZES[l])
elif cmd == "qfil":
    for x in args[1].split(","):
        print("[qfil] programming " + x)
        for el in ET.parse(os.path.join(args[3], x)).getroot().iter("program"):
            if el.get("filename") and mode != "noconfirm":
                print("[qfil] programming " + os.path.join(args[3], el.get("filename")) + " to partition(0)@sector(6)...")
    print("[qfil] raw programming ok.")
"""))
os.environ["SAFEOFP_EDL"] = f"{sys.executable} {FAKE}"
sys.path.insert(0, os.path.join(HERE, ".."))
import core as F  # noqa: E402
F.ARBEXTRACT = None
import app  # noqa: E402


def mode(m):
    open(MODE, "w").write(m); open(CALLS, "w").close()

def calls():
    return [json.loads(l) for l in open(CALLS)]

def build(name, rows, files, arb_label="sbl1"):
    ofp = os.path.join(T, name + ".ofp"); open(ofp, "wb").write(b"x")
    fw = ofp[:-4] + "_extracted"; os.makedirs(fw)
    open(os.path.join(fw, "prog_firehose_ddr.elf"), "wb").write(
        b"\x7fELF....OU=01 0000000000000000 SW_ID..OU=02 0013F0E100000000 HW_ID..OU=04 0051 OEM_ID..")
    body = "".join(f'<program SECTOR_SIZE_IN_BYTES="4096" filename="{fn}" label="{l}" num_partition_sectors="{n}" '
                   f'physical_partition_number="0" start_sector="6" />' for l, fn, n in rows)
    open(os.path.join(fw, "rawprogram0.xml"), "w").write("<?xml version='1.0'?><data>" + body + "</data>")
    open(os.path.join(fw, "patch0.xml"), "w").write("<data/>")
    for fn in files:
        open(os.path.join(fw, fn), "wb").write(b"img")
    F.write_extract_mark(fw, ofp)
    return ofp, fw

ROWS = [("persist", "persist.img", 256), ("boot", "boot.img", 16), ("sbl1", "sbl1.mbn", 1)]
OFP, FW = build("RMX2185_x", ROWS, ["persist.img", "boot.img", "sbl1.mbn"])

def session(ofp=OFP):
    s = F.Session(log=lambda m: None); s.opts["serial"] = False; s.load(ofp); return s

# ---- Q1: ARB unknown on an xbl_config chip is BLOCKED unless explicitly accepted
ofp2, fw2 = build("RMX2001_x", [("xbl_config", "xbl_config.elf", 1), ("boot", "boot.img", 16)],
                  ["xbl_config.elf", "boot.img"])
mode("good")
s = session(ofp2); s.verify()
arb = [c for c in s.checks if c[1].startswith("ARB")][0]
assert arb[0] is False and "NOT CHECKED" in arb[1], arb
s.opts["arb_risk"] = True; s.verify()
assert [c for c in s.checks if c[1].startswith("ARB")][0][0] is True
print("PASS Q1 ARB unknown blocks")

# ---- Q3: cache without marker / other file / broken hashes is not trusted
stale = os.path.join(T, "STALE.ofp"); open(stale, "wb").write(b"abc")
os.makedirs(stale[:-4] + "_extracted"); open(os.path.join(stale[:-4] + "_extracted", "rawprogram0.xml"), "w").write("<data/>")
try:
    F.decrypt_ofp(stale); raise SystemExit("unmarked cache was reused")
except FileNotFoundError:
    pass  # tried to decrypt again (tool absent in test) = cache not trusted
F.write_extract_mark(stale[:-4] + "_extracted", stale); open(stale, "wb").write(b"abcdef")  # ofp replaced
try:
    F.decrypt_ofp(stale); raise SystemExit("cache of another file was reused")
except FileNotFoundError:
    pass
for rc, out in ((0, "x\nerror on hashes. File might be broken!"), (1, "")):
    try:
        F.check_extract_output(rc, out); raise SystemExit("bad extraction accepted")
    except RuntimeError:
        pass
print("PASS Q3 partial/stale extraction rejected")

# ---- Q5: corrupt rawprogram is an error, not silently dropped
ofp3, fw3 = build("RMX2002_x", ROWS, ["persist.img", "boot.img", "sbl1.mbn"])
open(os.path.join(fw3, "rawprogram4.xml"), "w").write("<data><program")
try:
    session(ofp3); raise SystemExit("corrupt rawprogram ignored")
except RuntimeError as e:
    assert "corrupt" in str(e)
print("PASS Q5 corrupt rawprogram")

# ---- Q2: truncated backup / read failure aborts; device-unique extras are backed up
mode("good"); s = session(); s.verify()
b = s.backup(F.PROTECT_CORE + F.PROTECT_EXTRA)
assert sorted(os.listdir(b)) == ["oppostanvbk.img", "persist.img"], os.listdir(b)  # oppostanvbk added automatically
man = json.load(open(b + ".manifest.json")); assert man["serial"] == "4971f38f" and len(man["files"]) == 2
for m in ("short", "readfail"):
    mode(m)
    try:
        s.backup(["persist"]); raise SystemExit(f"{m} backup accepted")
    except RuntimeError:
        pass
print("PASS Q2 truncated/failed backup aborts, manifest written")

# ---- flash gates: missing file, dry run never writes, protected forced, positive confirmation
mode("good"); s = session(); s.verify()
os.rename(os.path.join(FW, "boot.img"), os.path.join(FW, "boot.img.x"))
try:
    s.flash(set()); raise SystemExit("flashed with a missing file")
except RuntimeError:
    pass
os.rename(os.path.join(FW, "boot.img.x"), os.path.join(FW, "boot.img"))
mode("good"); s.opts["dryrun"] = True
assert s.flash(set()) and not [c for c in calls() if c[0] in ("qfil", "reset")]
s.opts["dryrun"] = False
assert s.flash(set())                                                      # empty skip from a caller...
assert 'label="persist"' not in open(os.path.join(FW, "rawprogram0_safe.xml")).read()   # ...persist still skipped
mode("noconfirm"); assert s.flash(set()) is False and not [c for c in calls() if c[0] == "reset"]
print("PASS flash gates: missing file, honest dry run, protected enforced, positive confirmation")

# ---- Q4/F2/Q11/F1/F4/F3 through the bridge
events = []
class Win:
    def evaluate_js(self, js): events.extend(json.loads(js[len("window.onEvents("):-1]))
api = app.Api(); api._window = Win()
api.save_model({"brand": "Oppo", "name": "T", "variants": "RMX2185", "chipset": "x"})
api.save_model({"brand": "Oppo", "name": "M", "variants": "CPH1909", "chipset": "x", "platform": "mtk"})
def wait(kind, t=20):
    end = time.time() + t
    while time.time() < end:
        hit = [d for k, d in events if k == kind]
        if hit and not api.busy: time.sleep(0.2); return hit[-1]
        time.sleep(0.05)
    raise AssertionError(kind)
mode("good"); events.clear(); api.load_firmware(OFP, "oppo-t"); wait("firmware")
events.clear(); api.read_phone("oppo-t"); assert wait("checks")["passed"], events
assert api.flash("oppo-m", [], False)["ok"] is False                       # F1: other model/platform refused
assert api.read_phone("oppo-m")["ok"] is False                             # F1: MTK model on a Qualcomm session
open(SERIAL, "w").write("deadbeef"); mode("good")                          # Q4: phone swapped after Read
events.clear(); assert api.flash("oppo-t", [], False)["ok"]; wait("error")
assert not [c for c in calls() if c[0] in ("qfil", "r", "reset")], "wrote to a swapped phone"
open(SERIAL, "w").write("4971f38f")
events.clear(); assert api.flash("oppo-t", [], False)["ok"]; assert wait("flashed")["ok"]
assert api.flash("oppo-t", [], False)["ok"] is False                       # F2: green state gone after a flash
events.clear(); real = F.Session.verify
F.Session.verify = lambda self: (_ for _ in ()).throw(RuntimeError("boom"))
api.passed = True; api.read_phone("oppo-t"); wait("error"); F.Session.verify = real
assert api.passed is False                                                 # Q11
print("PASS Q4 swap, F1 platform, F2/Q11 state cleared")

# ---- F4/F3: restore after dry run really writes; serial-less / foreign / damaged backups refused
events.clear(); api.read_phone("oppo-t"); assert wait("checks")["passed"]
events.clear(); api.flash("oppo-t", [], True); wait("flashed"); assert api.s.opts["dryrun"] is False
bk = F.list_backups("4971f38f"); assert bk
good = bk[0]["path"]
mode("good"); events.clear(); assert api.restore(good, ["persist"])["ok"]; assert wait("restored")["ok"]
assert any(c[0] == "w" and "--skipwrite" not in c for c in calls())
assert api.restore(good, ["../x"])["ok"] is False                           # label validation
assert api.restore(os.path.join(DATA), ["persist"])["ok"] is False         # path outside backups
open(os.path.join(good, "persist.img"), "ab").write(b"tamper")
assert "damaged" in api.restore(good, ["persist"])["error"]                 # hash mismatch
foreign = good + "_x"; os.makedirs(foreign); open(os.path.join(foreign, "persist.img"), "wb").write(b"1")
json.dump({"serial": "other", "files": {}}, open(foreign + ".manifest.json", "w"))
assert "different phone" in api.restore(foreign, ["persist"])["error"]
api.s.dev.pop("serial"); assert "serial is unknown" in api.restore(good, ["persist"])["error"]
print("PASS F4 dryrun restore, F3 restore guards")

# ---- F8/F7/F11/F5: models.json handling and save_model
open(app.MODELS_PATH, "w").write("{ not json")
ms = app.load_models()
assert app.MODELS_WARNING and ms and ms[0]["id"] and os.path.isfile(app.MODELS_PATH + ".bad")   # restored from .bak
open(app.MODELS_PATH, "w").write(json.dumps({"models": [{"id": "x-y", "brand": "X", "name": "Y", "msm_id": "zz"}]}))
m = app.load_models()[0]
assert "persist" in m["protect"] and m["platform"] == "qualcomm" and "msm_id" not in m   # defaults + bad hex dropped
assert api.save_model({"brand": "X", "name": "Y"})["ok"] is False                       # slug collision refused
r = api.save_model({"brand": "日本", "name": "語"}); assert r["ok"] and r["id"]          # empty slug -> uuid
api.bound = None; api.s.dev = {"msm": 0x1234}
api.save_model({"id": "x-y", "brand": "X", "name": "Y", "use_phone": True})
assert "msm_id" not in app.load_models()[[x["id"] for x in app.load_models()].index("x-y")]  # F5 no foreign IDs
print("PASS F5/F7/F8/F11 models.json")

# ---- F8: a save failure after a good flash must not turn the flash into an error
mode("good"); events.clear(); api.s.dev = {}; api.read_phone("oppo-t"); wait("checks")
app.Api._mark_verified = lambda self, mid: (_ for _ in ()).throw(PermissionError("locked"))
events.clear(); api.flash("oppo-t", [], False); done = wait("flashed"); assert done["ok"]
print("PASS F8 flashed event survives models.json failure")

# ---- Q8: Cancel/timeout plumbing
import subprocess
rc, out = F.run([sys.executable, "-c", "import time; print('x', flush=True); time.sleep(30)"], lambda m: None,
                readonly=True, idle=2)
assert rc == 124
import threading
threading.Timer(1.0, F.cancel_readonly).start()
rc, out = F.run([sys.executable, "-c", "import time; time.sleep(30)"], lambda m: None, readonly=True)
assert rc == 130
print("PASS Q8 idle timeout + cancel\nALL HARDENING TESTS PASSED")
