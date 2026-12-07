"""Qualcomm tools engine (core.ToolsSession), offline with a fake `edl` that models Firehose mode honestly:
after a run that used --loader the next run prints no Sahara banner until replug()."""
import json, os, subprocess, sys, tempfile, textwrap, time

HERE = os.path.dirname(os.path.abspath(__file__))
T = tempfile.mkdtemp()
DATA = os.path.join(T, "data"); os.makedirs(DATA)
os.environ["CONDUIT_DATA"] = DATA
FAKE = os.path.join(T, "fake_edl.py"); CALLS = os.path.join(T, "calls.jsonl")
ST = os.path.join(T, "state.json")


def setst(**kw):
    d = json.load(open(ST)) if os.path.exists(ST) else {"serial": "4971f38f", "banner": "legacy", "fh": False,
                                                           "erase": "ok", "reset": "ok", "autogpt": False}
    d.update(kw); json.dump(d, open(ST, "w"))


setst()
open(FAKE, "w").write(textwrap.dedent(f"""
import sys, json, os
args = sys.argv[1:]; st = json.load(open({ST!r})); cmd = args[0]
open({CALLS!r}, "a").write(json.dumps({{"args": args, "cwd": os.getcwd()}}) + "\\n")
SIZES = {{"userdata": 0x10000, "metadata": 0x2000, "persist": 0x1000, "boot": 0x4000, "frp": 0x100}}
used_loader = any(a.startswith("--loader=") for a in args)
def banner():
    if st["banner"] == "legacy":
        print("HWID:              0x000460e100510000 (MSM_ID:0x000460e1,OEM_ID:0x0051,MODEL_ID:0x0000)")
        print("PK_HASH:           0x" + "aa" * 32); print("Serial:            0x" + st["serial"])
    else:
        print("MSM HWID : 0x000460e1 | model_id:0x0000 | oem_id:0051"); print("OEM PKHASH : " + "aa" * 32)
        print("- Chip Serial Number : " + st["serial"])
def gpt():
    print("\\nParsing Lun 0:\\nGPT Table:")
    for n, sz in SIZES.items():
        print(f"{{n+':':20}} Offset 0x0000000000006000, Length 0x{{sz:016x}}, Flags 0x0, UUID x, Type 0x0, Active False")
def done():
    st["fh"] = used_loader or st["fh"]; json.dump(st, open({ST!r}, "w"))
if not st["fh"]:
    banner()
if cmd == "printgpt":
    if used_loader or st["autogpt"] or st["fh"]: gpt()
    else: print("No suitable loader found :(")
elif cmd == "r":
    for l, f in zip(args[1].split(","), args[2].split(",")):
        if st.get("read") != "fail": open(f, "wb").truncate(SIZES[l] if st.get("read") != "short" else 3)
elif cmd == "e":
    l = args[1]
    if st["erase"] == "nak": print("Error:NAK", file=sys.stderr, flush=True)  # edl logs errors on stderr
    if st["erase"] == "error": print("Error:", file=sys.stderr, flush=True)
    if st["erase"] == "nosuch": print("Couldn't erase partition " + l + ". Either wrong memorytype given or no gpt partition.")
    elif st["erase"] == "otherlabel": print("Erased boot starting at sector 1 with sector count 2.")
    elif st["erase"] == "silent": pass
    else: print("Erased " + l + " starting at sector 1234 with sector count 5678.")
elif cmd == "reset":
    print("Reset failed: nope" if st["reset"] == "fail" else "Reset succeeded.")
done()
"""))
os.environ["SAFEOFP_EDL"] = f"{sys.executable} {FAKE}"
sys.path.insert(0, os.path.join(HERE, ".."))
import core, reports  # noqa: E402
PORTS = ["COM3 - Qualcomm 9008"]
core.detect_edl_ports = lambda: list(PORTS)
LOADER = os.path.join(T, "prog.elf"); open(LOADER, "wb").write(b"x")
LOG = []


def calls(): return [json.loads(l) for l in open(CALLS)] if os.path.exists(CALLS) else []
def reset_calls(): open(CALLS, "w").close()
def cmds(): return [c["args"][0] for c in calls()]
def replug(): setst(fh=False)
def new(attach=True):
    setst(serial="4971f38f", banner="legacy", fh=False, erase="ok", reset="ok", read="ok")
    s = core.ToolsSession(log=LOG.append); r = s.identify(); assert r["ok"], r; reset_calls()
    if attach: replug(); s.attach_loader(LOADER); reset_calls()
    return s
def failed_report(res):
    assert res["ok"] is False
    p = reports.write_report(res, {"serial": "x"}, os.path.join(T, "reports")); t = open(p).read()
    assert "FAILED" in t and ">OK<" not in t

# ---- erase rules (AC6a)
for l in sorted(core.NEVER_ERASE_LITERAL | core.BOOT_CHAIN) + ["FRP", "persist_a", "oplusreserve1", "oplusreserve2",
                                                              "cdt", "sec", "XBL_A", "lk2"]:
    assert core.erase_refusal(l), l
import core_mtk
for c in (core.PROTECT_ALL, core_mtk.PROTECT_MTK, core.GPT_LABELS):
    assert all(core.erase_refusal(l) for l in c)
for l in ("oplusstanvbk", "hw", "efs", "oeminfo", "mdtp", "boot", "system", "vendor", "recovery", "dtbo", "vbmeta",
          "zz_unknown_part"):
    assert core.erase_refusal(l), l
assert "not on the erasable list" in core.erase_refusal("zz_unknown_part") and "not on the erasable list" in core.erase_refusal("vendor")
for l in ("userdata", "USERDATA", "metadata", "md_udc", "cache", "misc", "misc_a"):
    assert core.erase_refusal(l) is None, l
assert not (core.ERASE_ALLOWED & (core.NEVER_ERASE_LITERAL | core.BOOT_CHAIN | core.PROTECT_ALL | set(core_mtk.PROTECT_MTK) | core.GPT_LABELS))
print("PASS AC6a erase rules")

# ---- identify (AC3/AC4): both banner forms, no banner, auto-picked loader
for form in ("legacy", "v3"):
    setst(banner=form, fh=False, serial="4971f38f"); s = core.ToolsSession(log=LOG.append); r = s.identify()
    assert r["ok"] and s.anchor["serial"] == "4971f38f" and r["info"]["chip"] == "MSM8953", (form, r)
    assert "SoC 0x0460e1 = MSM8953" in r["lines"][0] and r["info"]["vendor"] == "Oppo/Oneplus"
setst(autogpt=True, fh=False); s = core.ToolsSession(log=LOG.append); assert s.identify()["ok"] and s.firehose_owned is False
setst(autogpt=False, fh=True)  # already in firehose: no banner
s = core.ToolsSession(log=LOG.append); r = s.identify(); assert not r["ok"] and s.anchor is None
reset_calls(); setst(fh=False); s.identify()
for c in calls():
    assert c["args"] == ["printgpt"] and not [a for a in c["args"] if a.startswith("--loader")]
    assert not set(c["args"]) & {"w", "e", "qfil", "reset", "wl", "wf", "script", "da"}
PORTS[:] = []; assert "No phone" in core.ToolsSession(log=LOG.append).identify()["error"]
PORTS[:] = ["a", "b"]; assert "More than one" in core.ToolsSession(log=LOG.append).identify()["error"]
PORTS[:] = ["COM3 - Qualcomm 9008"]
print("PASS identify")

# ---- attach_loader, opts (N6)
setst(fh=False); s = core.ToolsSession(log=LOG.append); s.identify(); setst(fh=True); reset_calls()  # phone left in Firehose
try: s.attach_loader(LOADER); raise SystemExit("attach without re-plug accepted")
except RuntimeError as e: assert "Re-plug" in str(e)
replug(); s.opts["serial"] = True; reset_calls(); s.attach_loader(LOADER, projid="19801")
argv = calls()[0]["args"]; assert "--devicemodel=19801" in argv and not [a for a in argv if a.startswith("--memory")] and "--serial" in argv
assert s.firehose_owned and s.labels()
replug(); s2 = core.ToolsSession(log=LOG.append); s2.identify(); setst(serial="deadbeef"); replug()
try: s2.attach_loader(LOADER); raise SystemExit("different phone accepted")
except RuntimeError as e: assert "DIFFERENT" in str(e)
print("PASS attach_loader / opts / different phone")

# ---- reconfirm (a)-(d), legacy and V3
for form in ("legacy", "v3"):
    setst(banner=form); s = new()
    assert s.erase(["userdata"], allow_beta=True)["ok"], "(a) firehose-mode action after attach"
    setst(banner=form); s = new(); setst(serial="deadbeef"); replug(); reset_calls()
    r = s.erase(["userdata"], allow_beta=True); assert not r["ok"] and "DIFFERENT" in r["error"] and "e" not in cmds()  # (b)
    failed_report(r)
setst(banner="legacy"); s = new(); PORTS[:] = []; s.firehose_owned = False  # (c) a re-plug was seen (device() poll sets this)
PORTS[:] = ["COM3 - Qualcomm 9008"]; reset_calls()
r = s.erase(["userdata"], allow_beta=True); assert not r["ok"] and "Re-plug" in r["error"] and "e" not in cmds()
s = new(); PORTS[:] = ["a", "b"]; reset_calls(); r = s.erase(["userdata"], allow_beta=True)
assert not r["ok"] and cmds() == [] and not s.firehose_owned  # (d) refused without any engine call
PORTS[:] = ["COM3 - Qualcomm 9008"]
print("PASS reconfirm (a)-(d)")

# ---- AC-ANCHOR: swap between Identify and action -> the action command never ran
for name, fn in (("erase", lambda s: s.erase(["userdata"], allow_beta=True)), ("factory_reset", lambda s: s.factory_reset(allow_beta=True)),
                 ("reboot", lambda s: s.reboot("reset")), ("reboot-off", lambda s: s.reboot("off")), ("reboot-edl", lambda s: s.reboot("edl")),
                 ("dump", lambda s: s.dump(["boot"]))):
    s = new(); setst(serial="deadbeef"); replug(); reset_calls(); r = fn(s)
    assert not r["ok"] and not set(cmds()) & {"e", "reset", "r"}, name
    failed_report(r)
print("PASS AC-ANCHOR")

# ---- beta gate, refusal, one call per label, AC-FAIL
s = new(); reset_calls()
for fn in (lambda: s.erase(["userdata"]), lambda: s.factory_reset()):
    try: fn(); raise SystemExit("beta off ran")
    except RuntimeError as e: assert "Beta tools are off" in str(e)
assert calls() == []
r = s.erase(["persist"], allow_beta=True); assert not r["ok"] and r["error"].startswith("refused:") and r["rc"] is None and calls() == []
r = s.erase(["vendor"], allow_beta=True); assert "not on the erasable list" in r["error"]
setst(); r = s.erase(["userdata", "metadata"], allow_beta=True)
assert r["ok"] and r["labels"] == {"userdata": "erased", "metadata": "erased"}
es = [c["args"] for c in calls() if c["args"][0] == "e"]; assert [a[:2] for a in es] == [["e", "userdata"], ["e", "metadata"]]
for mode in ("nak", "error", "nosuch", "otherlabel", "silent"):  # AC-FAIL: every failure text -> FAILED, rc 0 or not
    s = new(); setst(erase=mode); r = s.erase(["userdata"], allow_beta=True)
    assert r["ok"] is False and r["labels"]["userdata"] == "failed", mode
    failed_report(r)
s = new(); setst(erase="nak"); reset_calls(); r = s.factory_reset(allow_beta=True)
assert r["labels"] == {"userdata": "failed", "metadata": "not attempted"} and not r["ok"]
assert [c["args"][1] for c in calls() if c["args"][0] == "e"] == ["userdata"]
s = new(); r = s.factory_reset(allow_beta=True); assert r["ok"] and list(r["labels"]) == ["userdata", "metadata"]
print("PASS erase / factory reset / AC-FAIL (the 'Error:' line is captured from the real core.run wrapper)")

# ---- reboot (AC8): needs attach_loader first; success text; failure text
s = core.ToolsSession(log=LOG.append); s.identify(); assert "Attach a loader" in s.reboot("reset")["error"]
for mode, flag in (("reset", None), ("off", "--resetmode=off"), ("edl", "--resetmode=edl")):
    s = new(); reset_calls(); r = s.reboot(mode); assert r["ok"], r
    a = calls()[-1]["args"]; assert a[0] == "reset" and (flag in a if flag else len(a) == 2 or "--resetmode" not in " ".join(a))
s = new(); setst(reset="fail"); r = s.reboot("reset"); assert not r["ok"]; failed_report(r)
print("PASS reboot")

# ---- dump: DATA with space and comma, manifest, short file, work dirs
core.DATA = os.path.join(T, "da ta,x"); os.makedirs(core.DATA)
s = new(); reset_calls(); r = s.dump(["boot", "persist"])
assert r["ok"] and sorted(os.listdir(r["folder"])) == ["boot.img", "persist.img"], r
assert os.path.isfile(r["folder"] + ".manifest.json")
for c in calls():
    assert not any(" " in a for a in c["args"]) and "," not in c["cwd"] and " " not in c["cwd"], c
    assert not [a for a in c["args"] if a.startswith("--directory")]
assert not os.listdir(os.path.join(core.DATA, "work")) if os.path.isdir(os.path.join(core.DATA, "work")) else True
for m in ("short", "fail"):
    s = new(); setst(read=m); r = s.dump(["boot"]); assert not r["ok"] and r["labels"] == {"boot": "failed"}
assert not new().dump(["nonexistent"])["ok"]
core.DATA = DATA
print("PASS dump")

# ---- work dir fallbacks (critic: spaced temp path)
real_tmp, real_short = tempfile.gettempdir, core.SHORT_ROOT
core.DATA = os.path.join(T, "sp ace"); tempfile.gettempdir = lambda: os.path.join(T, "tmp sp")
core.SHORT_ROOT = os.path.join(T, "short"); wd = core.make_workdir()
assert wd.startswith(core.SHORT_ROOT) and " " not in wd and "," not in wd
tempfile.gettempdir = lambda: os.path.join(T, "tmp_ok"); wd2 = core.make_workdir(); assert wd2.startswith(os.path.join(T, "tmp_ok"))
core.DATA = DATA; wd3 = core.make_workdir(); assert wd3.startswith(os.path.join(DATA, "work"))
tempfile.gettempdir, core.SHORT_ROOT = real_tmp, real_short
print("PASS work dir fallbacks")

# ---- stdin: default DEVNULL everywhere; stdin_text closed before output is read
seen = []; real = subprocess.Popen
class Spy(real):
    def __init__(self, *a, **k): seen.append(k.get("stdin")); super().__init__(*a, **k)
subprocess.Popen = Spy
s = new(); s.dump(["boot"]); s.erase(["userdata"], allow_beta=True)
assert seen and all(x == subprocess.DEVNULL for x in seen), seen
seen.clear()
code = "import sys; print('got', repr(sys.stdin.read()), flush=True)"  # read() only returns once stdin is closed
rc, out = core.run([sys.executable, "-c", code], lambda m: None, stdin_text="\n")
subprocess.Popen = real
assert seen == [subprocess.PIPE] and "got '\\n'" in out, out
print("PASS stdin plumbing")
print("ALL QC TOOLS TESTS PASSED")
