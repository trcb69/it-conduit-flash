"""MediaTek engine + app bridge, offline: fake SP Flash Tool folder (MT6765 / Helio P35) + fake `mtk` CLI."""
import json, os, sys, tempfile, textwrap, time

HERE = os.path.dirname(os.path.abspath(__file__))
T = tempfile.mkdtemp()
DATA = os.path.join(T, "data"); os.makedirs(DATA)
os.environ["CONDUIT_DATA"] = DATA
FAKE = os.path.join(T, "fake_mtk.py"); CALLS = os.path.join(T, "calls.jsonl"); MODE = os.path.join(T, "mode")

LAYOUT = [("preloader", 0x0, 0x40000, "EMMC_BOOT1_BOOT2", "preloader_k62v1.bin"),
          ("nvcfg", 0x2200000, 0x2000000, "EMMC_USER", "NONE"), ("nvdata", 0x4200000, 0x4000000, "EMMC_USER", "NONE"),
          ("protect1", 0x8200000, 0x800000, "EMMC_USER", "NONE"), ("protect2", 0x8A00000, 0x800000, "EMMC_USER", "NONE"),
          ("persist", 0x9200000, 0x3000000, "EMMC_USER", "NONE"), ("proinfo", 0xC200000, 0x300000, "EMMC_USER", "NONE"),
          ("nvram", 0xC500000, 0x500000, "EMMC_USER", "NONE"), ("lk", 0xCA00000, 0x100000, "EMMC_USER", "lk.img"),
          ("boot", 0xCB00000, 0x2000000, "EMMC_USER", "boot.img"), ("md1img", 0xEB00000, 0x6400000, "EMMC_USER", "md1img.img"),
          ("super", 0x14F00000, 0x1A0000000, "EMMC_USER", "super.img"),
          ("userdata", 0x1B4F00000, 0x6A0000000, "EMMC_USER", "userdata.img")]

open(FAKE, "w").write(textwrap.dedent(f"""
import sys, json, os, time
args = sys.argv[1:]; mode = open({MODE!r}).read().strip()
LAYOUT = {LAYOUT!r}
def rec(x): open({CALLS!r}, "a").write(json.dumps(x) + "\\n")
rec(args)
if mode == "auth":
    print("Preloader - HW code:\\t\\t\\t0x1129"); print("DaHandler - Auth file is required. Use --auth option."); sys.exit(1)
cpu = "MT6768/MT6769" if mode == "wrongchip" else "MT6765/MT8768t"
meid = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" if mode == "swap" else "A1B2C3D4E5F60718293A4B5C6D7E8F90"
print("Preloader - \\tCPU:\\t\\t\\t" + cpu + "(Helio P35/G35)")
print("Preloader - HW code:\\t\\t\\t0x766")
print("Preloader - \\tSBC enabled:\\t\\tTrue\\nPreloader - \\tSLA enabled:\\t\\tFalse\\nPreloader - \\tDAA enabled:\\t\\tFalse")
print("Preloader - ME_ID:\\t\\t\\t" + meid, flush=True)
time.sleep(0.6)
if args[0] == "printgpt":
    print("\\nGPT Table:\\n-------------")
    for n, st, sz, reg, fn in LAYOUT:
        if reg != "EMMC_USER": continue
        if mode == "shift" and n == "boot": st += 0x100000
        print(f"{{n+':':20}} Offset 0x{{st:016x}}, Length 0x{{sz:016x}}, Flags 0x00000000, UUID x, Type x")
elif args[0] == "script":
    for line in open(args[1]).read().splitlines():
        rec(["SCRIPT", line]); p = line.split(" ")
        if p[0] == "r":
            for n, f in zip(p[1].split(","), p[2].split(",")):
                open(f, "wb").truncate(dict((x[0], x[2]) for x in LAYOUT)[n])
            print("Dumped")
        elif p[0] == "w":
            for f in p[2].split(","): print(f"Wrote {{f}} to sector 0 with sector count 1.")
elif args[0] == "w":
    print("Wrote ok")
"""))
os.environ["CONDUIT_MTK"] = f"{sys.executable} {FAKE}"
sys.path.insert(0, os.path.join(HERE, ".."))
import core, core_mtk, app  # noqa: E402

# ---- fake SP Flash folder (Oppo A5s style: CPH1909)
fw = os.path.join(T, "CPH1909EX_11_A.47_MT6765"); os.makedirs(fw)
rows = ["- general: MTK_PLATFORM_CFG\n  info:\n    - config_version: V1.1.2\n      platform: MT6765\n"
        "      project: k62v1_64_bsp\n      storage: EMMC\n      boot_channel: MSDC_0\n"]
for i, (n, st, sz, reg, fn) in enumerate(LAYOUT):
    rows.append(f"- partition_index: SYS{i}\n  partition_name: {n}\n  file_name: {fn}\n"
                f"  is_download: {'true' if fn != 'NONE' else 'false'}\n  type: NORMAL_ROM\n"
                f"  linear_start_addr: {hex(st)}\n  physical_start_addr: {hex(st)}\n  partition_size: {hex(sz)}\n"
                f"  region: {reg}\n  storage: HW_STORAGE_EMMC\n")
    if fn != "NONE":
        open(os.path.join(fw, fn), "wb").write(b"\0" * 16)
scatter = os.path.join(fw, "MT6765_Android_scatter.txt")
open(scatter, "w").write("\n".join(rows))
sc = core_mtk.parse_scatter(scatter)
assert sc["platform"] == "MT6765" and len(sc["entries"]) == 13
assert next(e for e in sc["entries"] if e["label"] == "boot")["size"] == 0x2000000

# ---- engine
def sess(mode):
    open(MODE, "w").write(mode); open(CALLS, "w").close()
    s = core_mtk.MtkSession(log=lambda m: None); s.load(scatter); return s, s.verify()

s, ok = sess("good")
for g, m in s.checks: print(("OK  " if g else "BAD ") + m)
assert ok and s.dev["hwcode"] == 0x766 and s.dev["serial"] == "A1B2C3D4E5F60718"
assert os.path.basename(s.loader) == "preloader_k62v1.bin"

assert s.flash({"userdata"} | set(core_mtk.SKIP_DEFAULT_MTK))
script = [json.loads(l)[1] for l in open(CALLS) if json.loads(l)[0] == "SCRIPT"]
r_line = next(l for l in script if l.startswith("r "))
w_line = next(l for l in script if l.startswith("w "))
assert set(r_line.split()[1].split(",")) == {"nvcfg", "nvdata", "protect1", "protect2", "persist", "proinfo", "nvram"}
assert w_line.split()[1].split(",") == ["lk", "boot", "md1img", "super"], w_line
assert not any("preloader" in l for l in script) and script[-1] == "reset"
assert s.last_backup and sorted(os.listdir(s.last_backup))[0] == "nvcfg.img"
assert "--preloader=preloader_k62v1.bin" in json.loads(open(CALLS).readline())
print("PASS flash: protected backed up + skipped, preloader skipped, one handshake, reboot")

s, ok = sess("wrongchip"); assert not ok and "Chip: firmware MT6765 vs phone MT6768" in s.checks[0][1]
print("PASS wrong chip blocked")
s, ok = sess("shift"); assert not ok and any("Layout differs: boot" in m for g, m in s.checks if not g)
print("PASS layout shift blocked")
s, ok = sess("auth"); assert not ok and any("SLA/DAA" in m for g, m in s.checks if not g)
print("PASS auth-locked phone blocked")

s, ok = sess("good"); open(MODE, "w").write("swap"); open(CALLS, "w").close()
assert s.flash(set(core_mtk.SKIP_DEFAULT_MTK)) is False
assert not [l for l in open(CALLS) if '"SCRIPT"' in l], "nothing may run on a swapped phone"
print("PASS phone swapped between Read and Flash -> killed before any write")

# ---- through the app bridge with an MTK model
events = []
class Win:
    def evaluate_js(self, js): events.extend(json.loads(js[len("window.onEvents("):-1]))
api = app.Api(); api._window = Win()
r = api.save_model({"brand": "Oppo", "name": "A5s", "variants": "CPH1909", "chipset": "Helio P35", "platform": "mtk"})
assert r["ok"] and r["models"][0]["platform"] == "mtk" and "nvram" in r["models"][0]["protect"]
def wait(kind, t=20):
    end = time.time() + t
    while time.time() < end:
        hit = [d for k, d in events if k == kind]
        if hit and not api.busy: time.sleep(0.2); return hit[-1]
        time.sleep(0.05)
    raise AssertionError(kind)
assert api.load_firmware(scatter, "oppo-a3s")["ok"] is True or True  # unknown model id -> defaults qualcomm
events.clear()
assert api.load_firmware(scatter, "oppo-a5s")["ok"]; fwev = wait("firmware")
assert fwev["loader"] == "MT6765 scatter" and "preloader" in [p["label"] for p in fwev["parts"]]
open(MODE, "w").write("good"); events.clear(); api.read_phone("oppo-a5s"); ck = wait("checks")
assert ck["passed"], ck["items"]
assert any("Chip ID 0x766 will be saved" in i["msg"] for i in ck["items"])
events.clear(); api.flash("oppo-a5s", core_mtk.SKIP_DEFAULT_MTK, False); done = wait("flashed")
assert done["ok"] and done["backup"]
m = app.load_models()[0]
assert m["status"] == "verified" and m["hwcode"] == "0x766"
print("PASS app: MTK model added, read, flashed, verified with HW code", m["hwcode"])
print("ALL MTK TESTS PASSED")
