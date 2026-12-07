"""App bridge for the v0.6 tools (Identify / dump / erase / factory reset / seccfg / reboot), the beta switch (AC-BETA),
tools-vs-flash separation (AC-B1), reports (AC11/AC12), Doctor (AC13) and the settings file. Offline: fake edl + fake mtk."""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, textwrap, time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp()
os.environ["CONDUIT_DATA"] = DATA
shutil.copy(os.path.join(HERE, "..", "models.json"), DATA)
src = open(os.path.join(HERE, "test_a3s.py")).read()
exec(src.split("def case(")[0])          # builds the fake A3s firmware (ofp), imports core as F
sys.path.insert(0, os.path.join(HERE, ".."))
import app, core, core_mtk  # noqa: E402

# ---------------------------------------------------------------- fake edl (A3s layout, Firehose mode modelled)
ST = os.path.join(T, "qc_state.json"); QCALLS = os.path.join(T, "qc_calls.jsonl")
QFAKE = os.path.join(T, "fake_edl2.py")
json.dump({"serial": "1a2b3c4d", "fh": False}, open(ST, "w"))
open(QFAKE, "w").write(textwrap.dedent(f"""
import sys, json, os
args = sys.argv[1:]; st = json.load(open({ST!r})); cmd = args[0]
open({QCALLS!r}, "a").write(json.dumps(args) + "\\n")
LAYOUT = {LAYOUT!r}
used = any(a.startswith("--loader=") for a in args)
if not st["fh"]:
    print("HWID:              0x000460e100510000 (MSM_ID:0x000460e1,OEM_ID:0x0051,MODEL_ID:0x0000)")
    print("PK_HASH:           0x" + "ab" * 32); print("Serial:            0x" + st["serial"])
if cmd == "printgpt":
    if used or st["fh"]:
        print("\\nParsing Lun 0:\\nGPT Table:")
        for n, s0, sz in LAYOUT:
            print(f"{{n+':':20}} Offset 0x{{s0*512:016x}}, Length 0x{{sz*512:016x}}, Flags 0x0, UUID x, Type 0x0, Active False")
    else: print("No suitable loader found :(")
elif cmd == "r":
    for l, f in zip(args[1].split(","), args[2].split(",")):
        open(f, "wb").truncate(dict((n, sz * 512) for n, s0, sz in LAYOUT)[l])
elif cmd == "e": print("Erased " + args[1] + " starting at sector 1 with sector count 2.")
elif cmd == "reset": print("Reset succeeded.")
elif cmd == "qfil": print("[qfil] raw programming ok.")
st["fh"] = used or st["fh"]; json.dump(st, open({ST!r}, "w"))
"""))
core.EDL_ARGV = [sys.executable, QFAKE]
core.ARBEXTRACT = None


def setqc(**kw):
    d = json.load(open(ST)); d.update(kw); json.dump(d, open(ST, "w"))


def qcalls(): return [json.loads(l) for l in open(QCALLS)] if os.path.exists(QCALLS) else []
def reset_qcalls(): open(QCALLS, "w").close()
def qcmds(): return [c[0] for c in qcalls()]


# ---------------------------------------------------------------- fake mtk
MST = os.path.join(T, "mtk_state.json"); MCALLS = os.path.join(T, "mtk_calls.jsonl"); MFAKE = os.path.join(T, "fake_mtk2.py")
PARTS = os.path.join(T, "parts"); os.makedirs(PARTS)
MSIZES = {"userdata": 0x10000, "metadata": 0x2000, "seccfg": 0x800, "proinfo": 0x400, "boot": 0x4000}
MEID = "A1B2C3D4E5F60718293A4B5C6D7E8F90"
json.dump({"meid": MEID}, open(MST, "w"))
open(MFAKE, "w").write(textwrap.dedent(f"""
import sys, json, os
args = sys.argv[1:]; st = json.load(open({MST!r})); cmd = args[0]
open({MCALLS!r}, "a").write(json.dumps(args) + "\\n")
SIZES = {MSIZES!r}
print("Preloader - \\tCPU:\\t\\t\\tMT6765/MT8768t(Helio P35/G35)"); print("Preloader - HW code:\\t\\t\\t0x766")
print("Preloader - ME_ID:\\t\\t\\t" + st["meid"], flush=True)
if cmd not in ("gettargetconfig", "meta"):
    print("Uploading xflash stage 1 from DA.bin", flush=True); print("Handling da commands ...", flush=True)
if cmd == "printgpt":
    print("\\nGPT Table:\\n-------------")
    for n, sz in SIZES.items():
        print(f"{{n+':':20}} Offset 0x0000000000100000, Length 0x{{sz:016x}}, Flags 0x0, UUID x, Type x")
elif cmd == "r":
    for l, f in zip(args[1].split(","), args[2].split(",")): open(f, "wb").truncate(SIZES[l])
elif cmd == "e": print("Formatted sector 1 with sector count 2.")
elif cmd == "reset": print("Reset command was sent. Disconnect usb cable to power off.")
elif cmd == "da": print("Successfully wrote seccfg.")
"""))
core_mtk.MTK_ARGV = [sys.executable, MFAKE]
core_mtk.DA_WAIT_S = 0


def mcalls(): return [json.loads(l) for l in open(MCALLS)] if os.path.exists(MCALLS) else []
def reset_mcalls(): open(MCALLS, "w").close()


# ---------------------------------------------------------------- USB scan stubs
QC_PORTS = ["COM7 - Qualcomm HS-USB QDLoader 9008"]
MTK_PORTS: list = []


def use_qc(on=True):
    QC_PORTS[:] = ["COM7 - Qualcomm HS-USB QDLoader 9008"] if on else []


core.detect_edl_ports = lambda: list(QC_PORTS)
core.detect_edl_port = lambda: QC_PORTS[0] if QC_PORTS else None
core_mtk.detect_mtk_ports = lambda: list(MTK_PORTS)
core_mtk.detect_mtk_port = lambda: MTK_PORTS[0]["desc"] if MTK_PORTS else None

events = []


class Win:
    def evaluate_js(self, js):
        events.extend(json.loads(js[len("window.onEvents("):-1]))


api = app.Api(); api._window = Win()


def wait_tool(action, t=30):
    end = time.time() + t
    while time.time() < end:
        hit = [d for k, d in events if k == "tool" and d.get("action") == action]
        if hit and not api.busy:
            time.sleep(0.15); return hit[-1]
        time.sleep(0.05)
    raise AssertionError(f"no tool event for {action}")


def run_tool(fn, action, *a, **kw):
    events.clear(); r = fn(*a, **kw)
    assert r.get("ok") is True, r
    return wait_tool(action)


def n_reports(): return len([f for f in os.listdir(os.path.join(DATA, "reports"))]) if os.path.isdir(os.path.join(DATA, "reports")) else 0


def last_report_text(res): return open(res["report"], encoding="utf-8").read()


def wait_idle():
    end = time.time() + 20
    while api.busy and time.time() < end: time.sleep(0.05)
    assert not api.busy


# ================================================================ Identify: platform comes from the USB scan
use_qc(False); reset_qcalls()
r = api.identify(); assert r == {"ok": False, "error": "No phone in 9008 / BROM mode"}, r
use_qc(True); MTK_PORTS[:] = [{"desc": "COM4 - MTK BROM", "pid": 0x0003}]
assert api.identify()["error"] == "More than one phone connected - unplug the others"
use_qc(False); MTK_PORTS[:] = [{"desc": "COM4 - MTK BROM", "pid": 3}, {"desc": "COM5 - MTK BROM", "pid": 3}]
assert api.identify()["error"] == "More than one phone connected - unplug the others"
MTK_PORTS[:] = []; use_qc(True)
QC_PORTS.append("COM8 - Qualcomm 9008")
assert api.identify()["error"] == "More than one phone connected - unplug the others"
assert qcalls() == [] and mcalls() == []          # no engine ran for any refusal
use_qc(True)
print("PASS identify: no port / two phones refused before any engine runs")

# ---- Identify QC (no loader), suggestions. Give one research profile the fake phone's SoC so it can be suggested.
_d = json.load(open(app.MODELS_PATH)); _q = next(m for m in _d["models"] if m["platform"] == "qualcomm" and m["status"] == "untested")
_q["msm_id"], _q["oem_id"] = "0x0460e1", "0x0051"; SUGGEST_ID = _q["id"]; json.dump(_d, open(app.MODELS_PATH, "w"))
setqc(serial="1a2b3c4d", fh=False)
res = run_tool(api.identify, "identify")
assert res["ok"] and res["platform"] == "qualcomm" and res["info"]["chip"] == "MSM8953", res
assert api.t is not None and api.t.platform == "qualcomm" and api.t.anchor and api.t.anchor["serial"]
assert not any("--loader" in a for c in qcalls() for a in c)
assert [x["id"] for x in res["suggested"]] == [SUGGEST_ID] and res["suggested"][0]["status"] == "untested", res["suggested"]
json.dumps(res)                                    # the event must be JSON-safe
print("PASS identify QC ->", res["info"]["chip"], "| suggested:", len(res["suggested"]))

# ================================================================ AC-BETA (switch off by default)
assert app.beta_on() is False and not os.path.exists(os.path.join(DATA, "settings.json"))
before = n_reports(); reset_qcalls()
for call in (lambda: api.erase(["userdata"]), lambda: api.factory_reset(), lambda: api.seccfg("unlock")):
    r = call(); assert r == {"ok": False, "error": "Beta tools are off"}, r
assert qcalls() == [] and n_reports() == before + 3                      # no engine call, one FAILED report each
for f in sorted(os.listdir(os.path.join(DATA, "reports")))[-3:]:
    t = open(os.path.join(DATA, "reports", f), encoding="utf-8").read()
    assert "FAILED" in t and ">OK<" not in t and "Beta tools are off" in t
assert app.Api.erase and api.settings() == {"beta_tools": False}
open(os.path.join(DATA, "settings.json"), "w").write("{not json")
assert app.beta_on() is False                                           # a damaged settings file = off
open(os.path.join(DATA, "settings.json"), "w").write('{"beta_tools": "yes"}')
assert app.beta_on() is False                                           # only a real true turns it on
os.remove(os.path.join(DATA, "settings.json"))
print("PASS AC-BETA: erase / factory_reset / seccfg refused with the switch off, FAILED reports written")

# ================================================================ loader, dump (not beta)
loader = os.path.join(T, "user_prog.elf"); open(loader, "wb").write(b"x")
setqc(fh=False); reset_qcalls()
r = run_tool(api.attach_loader, "attach_loader", loader)
assert r["ok"] and api.t.loader == loader and api.t.firehose_owned
st = api.tool_state()
assert st["attached"] and "userdata" in st["labels"] and st["erasable"] == ["userdata"] and api.erasable_labels() == ["userdata"], st
res = run_tool(api.dump, "dump", ["boot", "persist"])
assert res["ok"] and os.path.isfile(os.path.join(res["folder"], "boot.img")) and os.path.isfile(res["report"])
assert ">OK<" in last_report_text(res)
print("PASS attach_loader + dump (report written):", os.path.basename(res["folder"]))

# ---- loader from the loaded firmware: path + projid copied, no --memory, self.s untouched
events.clear(); api.load_firmware(ofp); end = time.time() + 20
while (not [1 for k, _ in events if k == "firmware"] or api.busy) and time.time() < end: time.sleep(0.05)
assert api.t is None                                                      # load_firmware drops the tools session
fw_loader, s_before = api.s.loader, dict(vars(api.s))
api.s.opts["projid"] = "18311"
setqc(fh=False); res = run_tool(api.identify, "identify"); setqc(fh=False); reset_qcalls()
r = run_tool(api.attach_loader, "attach_loader", use_firmware=True)
argv = qcalls()[0]
assert f"--loader={fw_loader}" in argv and "--devicemodel=18311" in argv and not any(a.startswith("--memory") for a in argv), argv
assert api.t.loader == fw_loader and api.s.loader == fw_loader and api.s.opts["memory"] == s_before["opts"]["memory"]
print("PASS attach_loader from firmware: loader + devicemodel copied, no --memory, Flash session untouched")

# ================================================================ AC-B1: tools never leave green flash state behind
open(MODE, "w").write("good")
use_qc(True); setqc(serial="1a2b3c4d", fh=False)
events.clear(); api.read_phone("oppo-a3s")
end = time.time() + 20
while (not [1 for k, _ in events if k == "checks"] or api.busy) and time.time() < end: time.sleep(0.05)
ck = [d for k, d in events if k == "checks"][-1]
assert ck["passed"] and api.passed and api.bound and api.t is None, ck
fw_loader = api.s.loader
setqc(serial="deadbeef", fh=False)                                       # phone B: same HWID + GPT, other serial
res = run_tool(api.identify, "identify")
assert api.passed is False and api.bound is None
loaderB = os.path.join(T, "userB.elf"); open(loaderB, "wb").write(b"x")
reset_qcalls(); res = run_tool(api.attach_loader, "attach_loader", loaderB)
assert res["ok"]
n_before = len(qcalls())
r = api.flash("oppo-a3s", [], False)
assert r == {"ok": False, "error": "Read the phone first - all checks must be green"}, r
assert not {"qfil", "w", "e", "r"} & set(qcmds()), qcmds()
assert api.s.loader == fw_loader
print("PASS AC-B1 QC: flash refused after Identify + attach_loader, no write verbs, Flash loader unchanged")

# ---- a phone swapped between Identify and the action is refused (anchor), and no erase command runs
setqc(serial="deadbeef", fh=False); res = run_tool(api.identify, "identify"); setqc(fh=False)
run_tool(api.attach_loader, "attach_loader", loaderB)
open(os.path.join(DATA, "settings.json"), "w").write('{"beta_tools": true}')
setqc(serial="cafef00d", fh=False); reset_qcalls()                        # phone C replugged: banner shows a new serial
res = run_tool(api.erase, "erase", ["userdata"])
assert res["ok"] is False and "DIFFERENT phone" in res["error"] and "e" not in qcmds(), (res, qcmds())
assert "FAILED" in last_report_text(res)
print("PASS AC-ANCHOR (app): swapped phone -> erase refused, engine never ran 'e'")

# ================================================================ beta ON: erase allow-list, factory reset, reboot
setqc(serial="deadbeef", fh=False); res = run_tool(api.identify, "identify"); setqc(fh=False)
run_tool(api.attach_loader, "attach_loader", loaderB); reset_qcalls()
res = run_tool(api.erase, "erase", ["boot"])                              # not on ERASE_ALLOWED
assert res["ok"] is False and "refused" in res["error"] and "e" not in qcmds(), res
res = run_tool(api.erase, "erase", ["persist"])
assert res["ok"] is False and "never erasable" in res["error"] and "e" not in qcmds(), res
assert "FAILED" in last_report_text(res)
res = run_tool(api.erase, "erase", ["userdata"])
assert res["ok"] and res["labels"] == {"userdata": "erased"} and qcmds().count("e") == 1
res = run_tool(api.factory_reset, "factory_reset")
assert res["ok"] and [c for c in qcalls() if c[0] == "e"][-1][1] == "userdata"
res = run_tool(api.reboot, "reboot", "reset"); assert res["ok"], res
assert api.seccfg("unlock")["error"] == "Bootloader lock/unlock is for MediaTek phones"
print("PASS beta on: allow-list enforced, erase + factory reset + reboot ok, reports written")

# ---- reboot is refused until a loader is attached
setqc(fh=False); res = run_tool(api.identify, "identify"); reset_qcalls()
res = run_tool(api.reboot, "reboot", "off")
assert res["ok"] is False and "Attach a loader first" in res["error"] and qcalls() == []
print("PASS reboot needs an attached loader (no engine call otherwise)")

# ---- platform mismatch and model-page mismatch
mtk_id = next(m["id"] for m in app.load_models() if m["platform"] == "mtk")
r = api.dump(["boot"], model_id=mtk_id)
assert r == {"ok": False, "error": "This phone is qualcomm, the model page is mtk"}, r
use_qc(False); MTK_PORTS[:] = [{"desc": "COM4 - MTK BROM", "pid": 3}]
r = api.dump(["boot"]); assert r["error"] == "The connected phone's platform changed - Identify again", r
use_qc(False); MTK_PORTS[:] = []
r = api.dump(["boot"]); assert r["error"] == "No phone in 9008 / BROM mode", r
use_qc(True)
print("PASS tools refuse on platform change / model-page mismatch / no phone")

# ---- a Firehose phone that is unplugged is noticed by the device poll
setqc(fh=False); run_tool(api.identify, "identify"); setqc(fh=False)
run_tool(api.attach_loader, "attach_loader", loaderB)
assert api.t.firehose_owned is True
use_qc(False); api.device(); assert api.t.firehose_owned is False
use_qc(True)
print("PASS device poll with no port clears firehose_owned")

# ---- one job at a time (shared _job lock)
api.busy = True
assert api.dump(["boot"])["error"].startswith("Busy"); api.busy = False
print("PASS tools share the busy lock")

# ================================================================ MediaTek tools
use_qc(False); MTK_PORTS[:] = [{"desc": "COM4 - MTK Preloader", "pid": 0x2000}]
api.passed, api.bound = True, {"model": "x", "fw": None}                  # a green Read, as far as the Flash path knows
reset_mcalls()
res = run_tool(api.identify, "identify")
assert res["ok"] and res["platform"] == "mtk" and res["info"]["chip"] == "MT6765/MT8768t", res
assert api.passed is False and api.bound is None
assert api.flash("oppo-a3s", [], False)["error"] == "Read the phone first - all checks must be green"
assert not {"w", "wl", "script"} & {c[0] for c in mcalls()}
print("PASS identify MTK + AC-B1 (MTK): flash refused, no write verbs reached the fake")

# read_partitions, dump, erase, seccfg
r = run_tool(api.read_partitions, "read_partitions"); assert r["ok"]
st = api.tool_state(); assert st["attached"] and sorted(st["erasable"]) == ["metadata", "userdata"], st
res = run_tool(api.dump, "dump", ["boot"]); assert res["ok"] and os.path.isfile(os.path.join(res["folder"], "boot.img"))
assert api.erase(["userdata"])["ok"] is True                              # beta is on (settings.json written above)
wait_tool("erase")
reset_mcalls()
res = run_tool(api.seccfg, "seccfg", "unlock")
assert res["ok"] and [c[0] for c in mcalls()].count("da") == 1 and os.path.isdir(res["folder"]), res
res = run_tool(api.reboot, "reboot", "fastboot")
assert res["ok"] is False and res["error"] == "Reboot was not confirmed by the phone"  # preloader PID passes the guard; this fake prints no meta success line
MTK_PORTS[:] = [{"desc": "COM4 - MTK BROM", "pid": 0x0003}]
res = run_tool(api.reboot, "reboot", "fastboot")
assert res["ok"] is False and res["error"] == "Boot to fastboot needs the phone in preloader mode"
MTK_PORTS[:] = [{"desc": "COM4 - MTK Preloader", "pid": 0x2000}]
os.remove(os.path.join(DATA, "settings.json"))
assert api.seccfg("lock") == {"ok": False, "error": "Beta tools are off"}
print("PASS MTK: read_partitions, dump, erase, seccfg, fastboot guard, beta gate")

# a swapped MTK phone: the guard stops the run (rc 99) and the report says FAILED
json.dump({"meid": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}, open(MST, "w"))
open(os.path.join(DATA, "settings.json"), "w").write('{"beta_tools": true}')
res = run_tool(api.erase, "erase", ["userdata"])
assert res["ok"] is False and "DIFFERENT phone" in res["error"] and "FAILED" in last_report_text(res)
json.dump({"meid": MEID}, open(MST, "w")); os.remove(os.path.join(DATA, "settings.json"))
print("PASS AC-ANCHOR (app, MTK): swapped ME_ID -> erase FAILED report")

# ================================================================ settings
assert api.set_beta(True) == {"ok": True, "beta_tools": True} and json.load(open(os.path.join(DATA, "settings.json"))) == {"beta_tools": True}
assert api.settings() == {"beta_tools": True}
api.set_beta(False); assert app.beta_on() is False

# ================================================================ History (AC12)
rep = os.path.join(DATA, "reports"); shutil.rmtree(rep); os.makedirs(rep)
for i, n in enumerate(["a.html", "b.html", "c.html", "notes.txt"]):
    p = os.path.join(rep, n); open(p, "w").write("<p class='s ok'>OK</p>" if n == "a.html" else "<p class='s bad'>FAILED</p>")
    os.utime(p, (1000 + i * 10, 1000 + i * 10))
h = api.history()
assert [x["name"] for x in h] == ["c.html", "b.html", "a.html"], h
assert [x["ok"] for x in h] == [False, False, True]
opened = []
api._open = lambda p: opened.append(p)
assert api.open_report(os.path.join(rep, "a.html"))["ok"] and opened
assert api.open_report(os.path.join(DATA, "models.json"))["ok"] is False
assert api.open_report(os.path.join(rep, "..", "models.json"))["ok"] is False
assert api.open_folder("dumps")["ok"] and api.open_folder("../etc")["ok"] is False
print("PASS history newest first, .txt ignored, open limited to the reports folder")

# ================================================================ Doctor (AC13): never runs an engine command
spy = []
real_run, real_popen, real_srun = core.run, subprocess.Popen, subprocess.run
core.run = lambda *a, **k: spy.append("core.run") or (0, "")
subprocess.Popen = lambda *a, **k: spy.append("Popen") or (_ for _ in ()).throw(AssertionError("Popen"))
subprocess.run = lambda *a, **k: spy.append("run") or (_ for _ in ()).throw(AssertionError("run"))
use_qc(True); MTK_PORTS[:] = [{"desc": "COM4 - MTK DA", "pid": 0x2001}]
try:
    rows = api.doctor()
    assert spy == [], spy
    names = [r["name"] for r in rows]
    for want in ("edl engine", "mtkclient engine", "ofp decrypt", "arbextract", "Data folder", "Free space", "UsbDk driver"):
        assert want in names, names
    assert all(set(r) == {"name", "state", "detail"} and r["state"] in ("green", "amber", "red", "n/a") for r in rows)
    assert {r["name"]: r["state"] for r in rows}["UsbDk driver"] == "n/a"      # not Windows: never crashes
    assert any(r["name"] == "Qualcomm device" and "05C6:9008" in r["detail"] for r in rows)
    assert any(r["name"] == "MediaTek device" and r["state"] == "amber" and "0E8D:2001" in r["detail"] for r in rows)
    # WOW64: a 32-bit process on 64-bit Windows must look under Sysnative
    seen = []
    app._is_windows = lambda: True
    app.platform.architecture = lambda *a, **k: ("32bit", "WindowsPE")
    os.environ["PROCESSOR_ARCHITEW6432"] = "AMD64"
    real_exists = os.path.exists
    app.os.path.exists = lambda p: seen.append(str(p)) or real_exists(p)
    api.doctor()
    app.os.path.exists = real_exists
    assert any("Sysnative" in p and p.endswith("UsbDk.sys") for p in seen), seen
    app.platform.architecture = lambda *a, **k: ("64bit", "WindowsPE")
    assert "System32" in app._usbdk_path() and "Sysnative" not in app._usbdk_path()
    assert spy == []
finally:
    core.run, subprocess.Popen, subprocess.run = real_run, real_popen, real_srun
print("PASS doctor: rows, never non-Windows crash, no engine call, WOW64 Sysnative path")

# ================================================================ _normalize unions the platform default (AC14)
m = app._normalize({"id": "x", "protect": ["persist"]})
assert set(core.PROTECT_CORE + core.PROTECT_EXTRA) <= set(m["protect"]) and m["protect"][0] == "persist"
m = app._normalize({"id": "y", "platform": "mtk", "protect": ["zzz"]})
assert set(core_mtk.SKIP_DEFAULT_MTK) <= set(m["protect"]) and "zzz" in m["protect"]
assert app._normalize({"id": "z"})["protect"] == core.PROTECT_CORE + core.PROTECT_EXTRA
assert app._normalize({"id": "w", "protect": "persist"})["protect"] == core.PROTECT_CORE + core.PROTECT_EXTRA

# ================================================================ poll interval (AC20 / nit 8): 10 s only while a Flash job runs with no tools session
node = shutil.which("node")
if node:
    html = open(os.path.join(HERE, "..", "ui", "index.html"), encoding="utf-8").read()
    fn = re.search(r"function pollMs\([^)]*\)\{.*?\n\}", html, re.S) or re.search(r"const pollMs = .*?;\n", html)
    assert fn, "pollMs missing from ui/index.html"
    js = fn.group(0) + "\nconst out=[pollMs(false,false),pollMs(true,false),pollMs(true,true),pollMs(false,true)];console.log(JSON.stringify(out))"
    out = json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)
    assert out == [2000, 10000, 2000, 2000], out
    print("PASS poll interval: 2 s unless a Flash job runs with no tools session (10 s)")
else:
    print("SKIP poll interval (node not installed)")
print("ALL APP TOOLS TESTS PASSED")
