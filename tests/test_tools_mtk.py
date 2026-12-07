"""MediaTek tools engine (core_mtk.MtkToolsSession) + AC-MTK-GATE + flash-path hardening, offline with a fake `mtk`."""
import hashlib, json, os, sys, tempfile, textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
T = tempfile.mkdtemp()
DATA = os.path.join(T, "data"); os.makedirs(DATA)
os.environ["CONDUIT_DATA"] = DATA
FAKE = os.path.join(T, "fake_mtk.py"); CALLS = os.path.join(T, "calls.jsonl"); ST = os.path.join(T, "st.json")
PARTS = os.path.join(T, "parts"); os.makedirs(PARTS)
SIZES = {"userdata": 0x10000, "metadata": 0x2000, "md_udc": 0x1000, "seccfg": 0x800, "proinfo": 0x400, "boot": 0x4000,
         "nvram": 0x1000}
MEID = "A1B2C3D4E5F60718293A4B5C6D7E8F90"
DEFAULT = {"meid": MEID, "stage1": True, "backstop": True, "sleep": 0.2, "fail": None, "seccfg": "ok", "short": False,
           "failpart": None}


def setst(**kw):
    d = dict(DEFAULT) if kw.pop("reset", False) or not os.path.exists(ST) else json.load(open(ST))
    d.update(kw); json.dump(d, open(ST, "w"))


setst(reset=True)
for n in SIZES:
    open(os.path.join(PARTS, n), "wb").write(os.urandom(64))
open(FAKE, "w").write(textwrap.dedent(f"""
import sys, json, os, time
args = sys.argv[1:]; st = json.load(open({ST!r})); cmd = args[0]
open({CALLS!r}, "a").write(json.dumps({{"args": args, "cwd": os.getcwd(), "state": os.path.exists(".state")}}) + "\\n")
SIZES = {SIZES!r}
n_script = sum(1 for l in open({CALLS!r}) if '"script"' in l) if cmd == "script" else 0
if st.get("drop_meid_second") and n_script >= 2: st["meid"] = None; st["stage1"] = True
print("Preloader - \\tCPU:\\t\\t\\tMT6765/MT8768t(Helio P35/G35)"); print("Preloader - HW code:\\t\\t\\t0x766")
print("Preloader - \\tSBC enabled:\\t\\tTrue\\nPreloader - \\tSLA enabled:\\t\\tFalse\\nPreloader - \\tDAA enabled:\\t\\tFalse")
if st["meid"]: print("Preloader - ME_ID:\\t\\t\\t" + st["meid"], flush=True)
da = cmd not in ("gettargetconfig", "meta")
if da and st["stage1"]: print("Uploading xflash stage 1 from DA.bin", flush=True)
if da and st["backstop"]: print("Handling da commands ...", flush=True)
if da: time.sleep(st["sleep"])
if st.get("fail"): print(st["fail"])
if cmd == "printgpt":
    print("\\nGPT Table:\\n-------------")
    for n, sz in SIZES.items():
        print(f"{{n+':':20}} Offset 0x0000000000100000, Length 0x{{sz:016x}}, Flags 0x0, UUID x, Type x")
elif cmd == "r":
    for l, f in zip(args[1].split(","), args[2].split(",")):
        open(f, "wb").truncate(3 if (st["short"] and l == "seccfg") else SIZES[l])
elif cmd == "e":
    if st["failpart"] == args[1]: print("Failed to format sector 1 with sector count 2.")
    else:
        open(os.path.join({PARTS!r}, args[1]), "wb").write(b"\\0" * 64); print("Formatted sector 1 with sector count 2.")
elif cmd == "reset": print("Reset command was sent. Disconnect usb cable to power off.")
elif cmd == "meta": print("Successfully set meta mode : " + args[1])
elif cmd == "script":
    for line in open(args[1]).read().splitlines():
        p = line.split(" ")
        if p[0] == "r":
            for l, f in zip(p[1].split(","), p[2].split(",")): open(f, "wb").truncate(SIZES[l])
            open(".state", "w").write("x")
        elif p[0] == "w":
            if os.path.exists(".state"): print("STATE PRESENT"); sys.exit(1)
            for f in p[2].split(","): print("Wrote " + f + " to sector 0 with sector count 1.")
elif cmd == "da":
    if st["seccfg"] == "prompt":
        r = input("Unknown lockstate or no lockstate. Shall I write a new one ?\\nDangerous !! Type v3 or v4. Enter cancels.")
        print("Unknown lockstate or no lockstate" if r == "" else "WROTE ON ANSWER")
    elif st["seccfg"] == "ok":
        open(os.path.join({PARTS!r}, "seccfg"), "wb").write(b"\\1" * 64); print("Successfully wrote seccfg.")
"""))
os.environ["CONDUIT_MTK"] = f"{sys.executable} {FAKE}"
sys.path.insert(0, os.path.join(HERE, ".."))
import core, core_mtk, reports  # noqa: E402
core_mtk.DA_WAIT_S = 0
PORTS = [{"desc": "COM4 - MTK Preloader", "pid": 0x2000}]
core_mtk.detect_mtk_ports = lambda: list(PORTS)
LOG = []


def calls(): return [json.loads(l) for l in open(CALLS)] if os.path.exists(CALLS) else []
def reset_calls(): open(CALLS, "w").close()
def h(l): return hashlib.sha256(open(os.path.join(PARTS, l), "rb").read()).hexdigest()
def failed_report(res):
    assert res["ok"] is False
    t = open(reports.write_report(res, {"serial": "x"}, os.path.join(T, "reports"))).read()
    assert "FAILED" in t and ">OK<" not in t
def new(gpt=True):
    setst(reset=True); s = core_mtk.MtkToolsSession(log=LOG.append); assert s.identify()["ok"]
    if gpt: assert s.read_partitions()["ok"]
    reset_calls(); return s

# ---- identify
setst(reset=True); s = core_mtk.MtkToolsSession(log=LOG.append); r = s.identify()
assert r["ok"] and s.anchor == {"me_id": MEID[:16], "hwcode": 0x766} and r["info"]["chip"] == "MT6765/MT8768t"
assert calls()[0]["args"] == ["gettargetconfig"] and not any(a.startswith("--directory") for a in calls()[0]["args"])
setst(meid=None); s = core_mtk.MtkToolsSession(log=LOG.append); r = s.identify()
assert not r["ok"] and "ME_ID" in r["error"] and s.anchor is None
assert not s.erase(["userdata"], allow_beta=True)["ok"] and not s.reboot("reset")["ok"]   # destructive refused
PORTS[:] = []; assert "No phone" in core_mtk.MtkToolsSession(log=LOG.append).identify()["error"]
PORTS[:] = [{"desc": "a", "pid": 3}, {"desc": "b", "pid": 3}]; assert "More than one" in core_mtk.MtkToolsSession(log=LOG.append).identify()["error"]
PORTS[:] = [{"desc": "COM4 - MTK Preloader", "pid": 0x2000}]
print("PASS identify")

# ---- dump works without an anchor (read-only), result files + manifest
setst(reset=True, meid=None); s = core_mtk.MtkToolsSession(log=LOG.append); s.identify(); s.dev["serial"] = "X"
setst(meid=None, stage1=False, backstop=False); assert s.read_partitions()["ok"]
r = s.dump(["boot"]); assert r["ok"] and os.listdir(r["folder"]) == ["boot.img"]
s = new(); r = s.dump(["boot", "nvram"]); assert r["ok"] and os.path.isfile(r["folder"] + ".manifest.json")
for c in calls(): assert c["cwd"].startswith(DATA) and "state" not in str(c["args"])
s = new(); setst(short=True); r = s.dump(["seccfg"]); assert not r["ok"] and r["labels"] == {"seccfg": "failed"}
print("PASS dump")

# ---- AC-MTK-GATE T1-T9 (the fake sleeps 2 s after its trigger line, then would change the partition)
def gate(name, mode, kw, rc, **st):
    s = new(); before = h(kw["p"]); setst(sleep=2, **st); reset_calls()
    r = kw["fn"](s); assert r["rc"] == rc, (name, r["rc"], r); assert h(kw["p"]) == before, name + ": bytes changed"
    failed_report(r)
erase = lambda s: s.erase(["userdata"], allow_beta=True)
secc = lambda s: s.seccfg("unlock", allow_beta=True)
gate("T1", 0, {"p": "userdata", "fn": erase}, 97, meid=None, backstop=False)
gate("T2", 0, {"p": "userdata", "fn": erase}, 97, meid=None, stage1=False)
gate("T3", 0, {"p": "seccfg", "fn": secc}, 97, meid=None, backstop=False)
gate("T4", 0, {"p": "seccfg", "fn": secc}, 97, meid=None, stage1=False)
gate("T5", 0, {"p": "userdata", "fn": erase}, 99, meid="B" * 32)
gate("T9", 0, {"p": "userdata", "fn": lambda s: s.reboot("reset")}, 97, meid=None, backstop=False)
s = new(); before = h("userdata"); r = erase(s); assert r["ok"] and h("userdata") != before     # T6 gate lets a good run through
print("PASS T1-T6, T9 gate")

s = new(); os.makedirs(os.path.join(T, "stale")); open(os.path.join(T, "stale", ".state"), "w").write("x")
real_wd = core.make_workdir; core.make_workdir = lambda: os.path.join(T, "stale")
reset_calls(); r = erase(s); core.make_workdir = real_wd                                          # T7
assert not r["ok"] and calls() == []
s = new(); PORTS[:] = [{"desc": "COM4 - MTK DA", "pid": 0x2001}]; reset_calls(); r = erase(s)   # T8
assert not r["ok"] and "DA mode" in r["error"] and calls() == []
PORTS[:] = [{"desc": "x", "pid": 0x1234}]; assert "DA mode" in erase(s)["error"]
PORTS[:] = [{"desc": "COM4 - MTK Preloader", "pid": 0x2000}]
print("PASS T7 T8")

# ---- AC-ANCHOR: another phone -> action never changes the phone
for name, fn, p in (("erase", erase, "userdata"), ("factory_reset", lambda s: s.factory_reset(allow_beta=True), "userdata"),
                    ("seccfg", secc, "seccfg"), ("reset", lambda s: s.reboot("reset"), "userdata")):
    s = new(); b = h(p); setst(meid="C" * 32); r = fn(s); assert r["rc"] == 99 and h(p) == b, name
    failed_report(r)
s = new(); r = s.reboot("fastboot"); assert r["ok"] and calls()[-1]["args"] == ["meta", "FASTBOOT"]
for pid in (0x0003, 0x2001, 0x1234):
    PORTS[:] = [{"desc": "x", "pid": pid}]; reset_calls(); r = s.reboot("fastboot")
    assert not r["ok"] and "preloader mode" in r["error"] and calls() == []
PORTS[:] = [{"desc": "COM4 - MTK Preloader", "pid": 0x2000}]
s = core_mtk.MtkToolsSession(log=LOG.append); assert not s.reboot("fastboot")["ok"]                # no anchor
print("PASS AC-ANCHOR")

# ---- beta gate, refusal, factory reset order, AC-FAIL strings
s = new()
for fn in (lambda: s.erase(["userdata"]), lambda: s.factory_reset(), lambda: s.seccfg("unlock")):
    try: fn(); raise SystemExit("beta off ran")
    except RuntimeError as e: assert "Beta tools are off" in str(e)
assert calls() == []
r = s.erase(["persist"], allow_beta=True)
assert r["error"].startswith("refused:") and calls() == [] and not s.erase(["boot"], allow_beta=True)["ok"] and calls() == []
r = s.factory_reset(allow_beta=True)
assert r["ok"] and [c["args"][:2] for c in calls() if c["args"][0] == "e"] == [["e", "userdata"], ["e", "metadata"], ["e", "md_udc"]]
s = new(); setst(failpart="userdata"); r = s.factory_reset(allow_beta=True)
assert r["labels"] == {"userdata": "failed", "metadata": "not attempted", "md_udc": "not attempted"}
assert [c["args"][1] for c in calls() if c["args"][0] == "e"] == ["userdata"]
for text in ("Failed to format sector 1 with sector count 2.", "Error: Couldn't detect partition: userdata",
             "Failed to format all partitions."):
    s = new(); setst(fail=text, failpart=None); r = s.erase(["userdata"], allow_beta=True); assert not r["ok"], text
    failed_report(r)
for text in ("Error on writing seccfg config to flash.", "Unknown lockstate or no lockstate",
             "Device has is either already unlocked or algo is unknown. Aborting.",
             "Unknown seccfg partition header. Aborting unlock.", "SecCfg is empty. Aborting unlock."):
    s = new(); setst(fail=text, seccfg="none"); r = s.seccfg("unlock", allow_beta=True)
    assert not r["ok"], text; failed_report(r)
s = new(); setst(fail="Failed to dump partition x"); assert not s.reboot("reset")["ok"]
s = new(); setst(seccfg="none"); r = s.seccfg("unlock", allow_beta=True)  # rc 0, no success line, no failure line
assert not r["ok"] and r["error"]; failed_report(r)
print("PASS beta / refusal / AC-FAIL")

# ---- seccfg: two runs, backup first, stdin closed (input() would hang otherwise), (a) and (d)
s = new(); reset_calls(); b = h("seccfg"); r = s.seccfg("unlock", allow_beta=True)
assert r["ok"] and h("seccfg") != b and os.path.isdir(r["folder"]) and r["folder"].endswith("_seccfg")
assert sorted(os.listdir(r["folder"])) == ["proinfo.img", "seccfg.img"]
cs = calls(); assert cs[0]["args"][0] == "r" and cs[1]["args"] == ["da", "seccfg", "unlock"] and cs[0]["cwd"] != cs[1]["cwd"]
s = new(); setst(seccfg="prompt"); r = s.seccfg("lock", allow_beta=True)
assert not r["ok"] and "unknown lock state" in r["error"]; failed_report(r)                  # (a)
s = new(); setst(short=True); reset_calls(); r = s.seccfg("unlock", allow_beta=True)
assert not r["ok"] and [c["args"][0] for c in calls()] == ["r"]                                # (d) run 2 never starts
print("PASS seccfg")

# ---- flash path hardening (N3): .state cleared before the write run, rc 97 on no ME_ID, DA PID refused
def scatter(fw):
    os.makedirs(fw)
    rows = "- general: MTK_PLATFORM_CFG\n  info:\n    - config_version: V1.1.2\n      platform: MT6765\n      project: p\n      storage: EMMC\n"
    for i, (n, fn) in enumerate((("nvram", "NONE"), ("boot", "boot.img"))):
        rows += (f"- partition_index: SYS{i}\n  partition_name: {n}\n  file_name: {fn}\n  is_download: {'true' if fn != 'NONE' else 'false'}\n"
                 f"  linear_start_addr: 0x100000\n  partition_size: {hex(SIZES[n])}\n  region: EMMC_USER\n")
    open(os.path.join(fw, "boot.img"), "wb").write(b"\0" * 16)
    open(os.path.join(fw, "MT6765_Android_scatter.txt"), "w").write(rows)
    return os.path.join(fw, "MT6765_Android_scatter.txt")
def fsess(name):
    setst(reset=True, stage1=False, backstop=False); s = core_mtk.MtkSession(log=LOG.append); s.load(scatter(os.path.join(T, name)))
    assert s.verify(); return s
s = fsess("fw1"); open(os.path.join(s.fwdir, ".state"), "w").write("stale"); reset_calls()
assert s.flash(set())                         # T10: backup run writes .state, the fake exits 1 if it is still there for the write run
assert [c["args"][0] for c in calls()].count("script") == 2
s = fsess("fw2"); setst(drop_meid_second=True); reset_calls()                                # T11: write run has no ME_ID + stage-1
assert s.flash(set()) is False and [c["args"][0] for c in calls()].count("script") == 2
s = fsess("fw3"); PORTS[:] = [{"desc": "DA", "pid": 0x2001}]; reset_calls(); assert s.flash(set()) is False and calls() == []
PORTS[:] = [{"desc": "COM4 - MTK Preloader", "pid": 0x2000}]
print("PASS flash-path N3")
# ---- same-second jobs (CI regression: FileExistsError on a fast machine): every backup gets its own NEW folder
import datetime as _dt
class _Frozen(_dt.datetime):
    @classmethod
    def now(cls, tz=None): return cls(2026, 12, 7, 4, 0, 47)
_real = core_mtk.datetime.datetime, core.datetime.datetime
core_mtk.datetime.datetime = core.datetime.datetime = _Frozen
try:
    setst(reset=True); r1 = new().seccfg("unlock", allow_beta=True)
    setst(reset=True); r2 = new().seccfg("unlock", allow_beta=True)
    assert r1["ok"] and r2["ok"] and r1["folder"] != r2["folder"], (r1, r2)
    for r in (r1, r2):
        assert sorted(f for f in os.listdir(r["folder"]) if f.endswith(".img")) == ["proinfo.img", "seccfg.img"]
    base = os.path.join(T, "nd", "x"); a, b = core.new_dir(base), core.new_dir(base)
    assert a != b and os.path.isdir(a) and os.path.isdir(b) and b == base + "_2"
finally:
    core_mtk.datetime.datetime, core.datetime.datetime = _real
print("PASS same-second backups get separate folders")
print("ALL MTK TOOLS TESTS PASSED")
