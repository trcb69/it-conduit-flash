"""v0.7 downgrade check - engine level, offline. Real-format boot / vbmeta headers (AOSP bootimg.h and
avb_vbmeta_image.h layouts, see core.py), fake `edl` (rs / printgpt) and fake `mtk` (script mode)."""
import atexit, json, os, shutil, struct, sys, tempfile, textwrap, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
T = tempfile.mkdtemp()
atexit.register(shutil.rmtree, T, True)  # the fake phones are small, but do not leave a folder per run
DATA = os.path.join(T, "data"); os.makedirs(DATA)
os.environ["CONDUIT_DATA"] = DATA
EDL = os.path.join(T, "fake_edl.py"); MTK = os.path.join(T, "fake_mtk.py")
ECALLS = os.path.join(T, "edl_calls.jsonl"); MCALLS = os.path.join(T, "mtk_calls.jsonl")
EWORLD = os.path.join(T, "edl_world.json"); MWORLD = os.path.join(T, "mtk_world.json")


# ---------------------------------------------------------------- header builders (byte-exact per the AOSP headers)
def ov(y, m, a=14, b=0, c=0):
    return (a << 25) | (b << 18) | (c << 11) | ((y - 2000) << 4) | m


def boot(ver, y, m, size=4096, **kw):
    """bootimg.h: v0-v2 os_version @44, header_version @40; v3/v4 os_version @16, header_size @20, header_version @40."""
    b = bytearray(size); b[0:8] = b"ANDROID!"
    val = kw.get("ovraw", ov(y, m))
    if ver <= 2:
        struct.pack_into("<I", b, 40, ver); struct.pack_into("<I", b, 44, val)
    else:
        struct.pack_into("<I", b, 16, val); struct.pack_into("<I", b, 20, 4096 if ver == 3 else 4108)
        struct.pack_into("<I", b, 40, ver)
    return bytes(b)


def vbmeta(idx, loc=0, size=4096):
    """avb_vbmeta_image.h: magic AVB0 @0, rollback_index u64 BE @112, flags @120, rollback_index_location @124."""
    b = bytearray(size); b[0:4] = b"AVB0"
    struct.pack_into(">Q", b, 112, idx); struct.pack_into(">I", b, 120, 0); struct.pack_into(">I", b, 124, loc)
    return bytes(b)


sys.path.insert(0, os.path.join(HERE, ".."))
open(EDL, "w").write(textwrap.dedent(f"""
import sys, json, os, time
args = sys.argv[1:]
w = json.load(open({EWORLD!r}))
open({ECALLS!r}, "a").write(json.dumps({{"args": args, "cwd": os.getcwd()}}) + "\\n")
cmd = args[0]
ss = w["ss"]
if cmd == "printgpt":
    if w.get("xiaomi_auth"):
        print("Xiaomi EDL Auth detected."); print("Error on EDL Authentification"); sys.exit(0)
    print("HWID:              0x000460e100510000 (MSM_ID:0x000460e1,OEM_ID:0x0051,MODEL_ID:0x0000)")
    print('CPU detected:      "MSM8953"')
    print("PK_HASH:           0x" + "ab" * 32 + "\\nSerial:            0x1a2b3c4d")
    if w.get("xiaomi_detected"):
        print("Xiaomi EDL Auth detected.")
    for lun in sorted({{p[0] for p in w["parts"]}}):
        print(f"\\nParsing Lun {{lun}}:\\nGPT Table:\\n-------------")
        for l, name, st, sz in w["parts"]:
            if l == lun:
                print(f"{{name+':':20}} Offset 0x{{st*ss:016x}}, Length 0x{{sz*ss:016x}}, Flags 0x0, UUID x, Type 0x0, Active False")
elif cmd == "rs":
    start, count, fname = int(args[1]), int(args[2]), args[3]
    lun = int([a for a in args if a.startswith("--lun=")][0].split("=")[1])
    name = next((p[1] for p in w["parts"] if p[0] == lun and p[2] == start), None)
    spec = w["heads"].get(name, {{"mode": "nosuccess"}})
    mode = spec["mode"] if isinstance(spec, dict) else "ok"
    if w.get("sleep"):
        time.sleep(w["sleep"])
    if mode in ("cancel", "timeout"):
        sys.exit(130 if mode == "cancel" else 124)
    if mode == "ok":
        data = bytes.fromhex(spec)
        data = data + bytes(count * ss - len(data))
        if w.get("short"):
            data = data[:-1]
        open(fname, "wb").write(data)
        print(f"Dumped sector {{start}} with sector count {{count}} as {{fname}}.")
    elif mode == "error":
        open(fname, "wb").write(bytes(count * ss)); print(f"Dumped sector {{start}} with sector count {{count}} as {{fname}}.")
        print("firehose - Error: read failed")
    # mode "nosuccess": prints nothing
elif cmd == "r":
    for l, f in zip(args[1].split(","), args[2].split(",")):
        open(f, "wb").write(b"x")
elif cmd == "qfil":
    import xml.etree.ElementTree as ET
    for el in ET.parse(os.path.join(args[3], args[1])).getroot().iter("program"):
        if el.get("filename"):
            print("[qfil] programming " + os.path.join(args[3], el.get("filename")) + " to partition(0)@sector(6)...")
    print("[qfil] raw programming ok.")
"""))
open(MTK, "w").write(textwrap.dedent(f"""
import sys, json, os
args = sys.argv[1:]
w = json.load(open({MWORLD!r}))
open({MCALLS!r}, "a").write(json.dumps({{"args": args, "cwd": os.getcwd()}}) + "\\n")
if w.get("raise"):
    sys.exit(3)
print("Preloader - \\tCPU:\\t\\t\\tMT6765/MT8768t(Helio P35/G35)")
print("Preloader - HW code:\\t\\t\\t0x766")
print("Preloader - ME_ID:\\t\\t\\tA1B2C3D4E5F60718293A4B5C6D7E8F90", flush=True)
def gpt():
    print("\\nGPT Table:\\n-------------")
    for n, st, sz in w["parts"]:
        print(f"{{n+':':20}} Offset 0x{{st:016x}}, Length 0x{{sz:016x}}, Flags 0x00000000, UUID x, Type x")
if args[0] == "printgpt":
    gpt()
elif args[0] == "script":
    for line in open(args[1]).read().splitlines():
        p = line.split(" ")
        open({MCALLS!r}, "a").write(json.dumps({{"script": line}}) + "\\n")
        if p[0] == "printgpt":
            gpt()
        elif p[0] == "r":
            name, fname = p[1], p[2]
            spec = w["heads"].get(name, {{"mode": "missing"}})
            if isinstance(spec, dict) and spec["mode"] == "missing":
                print(f"Error: Couldn't detect partition: {{name}}\\nAvailable partitions:")
            elif isinstance(spec, dict) and spec["mode"] == "fail":
                print(f"Failed to dump sector 5 with sector count 9 as {{fname}}.")
            elif isinstance(spec, dict) and spec["mode"] == "wrongline":
                open(fname, "wb").write(bytes(4096)); print(f"Dumped partition {{name}} as {{fname}}.")
            else:
                data = bytes.fromhex(spec["hex"]) if isinstance(spec, dict) else bytes.fromhex(spec)
                data = data + bytes(w.get("hdrlen", 4096) - len(data))
                open(fname, "wb").write(data)
                print(f"Dumped sector 5 with sector count 99999 as {{fname}}.")
"""))
os.environ["SAFEOFP_EDL"] = f"{sys.executable} {EDL}"
os.environ["CONDUIT_MTK"] = f"{sys.executable} {MTK}"
import core as F  # noqa: E402
import core_mtk  # noqa: E402
F.ARBEXTRACT = None
ALL_CALLS: list = []
LOGS: list = []


def check(cond, msg):
    assert cond, msg


# ---------------------------------------------------------------- AC1 / AC2 parsers and helpers
def parsers():
    for v in (0, 1, 2, 3, 4):
        check(F.boot_patch(boot(v, 2024, 2)) == (2024, 2), f"boot v{v}")
    check(F.boot_patch(boot(5, 2024, 2)) is None, "header_version 5")
    b = bytearray(boot(2, 2024, 2)); struct.pack_into("<I", b, 40, 0x100)
    check(F.boot_patch(bytes(b)) is None, "CAF dt_size-like value at offset 40")
    check(F.boot_patch(boot(2, 2024, 2, ovraw=0)) is None, "os_version 0")
    check(F.boot_patch(boot(2, 2024, 0)) is None and F.boot_patch(boot(2, 2024, 13)) is None, "month 0 / 13")
    check(F.boot_patch(boot(2, 2024, 2)[:47]) is None, "47 bytes")
    check(F.boot_patch(b"ANDROID?" + boot(2, 2024, 2)[8:]) is None, "bad magic")
    check(F.boot_patch(None) is None, "None")
    check(F.boot_patch(boot(3, 2031, 12)) == (2031, 12), "year 2031 month 12")
    check(F.vbmeta_rollback(vbmeta(3, 0)) == (3, 0), "vbmeta 3/0")
    check(F.vbmeta_rollback(vbmeta(2 ** 40, 2)) == (2 ** 40, 2), "u64")
    check(F.vbmeta_rollback(vbmeta(3)[:127]) is None, "127 bytes")
    check(F.vbmeta_rollback(b"AVB1" + vbmeta(3)[4:]) is None, "AVB1")
    p = os.path.join(T, "sp.img"); open(p, "wb").write(b"\x3a\xff\x26\xed" + bytes(100))
    check(F.read_head(p) is None, "sparse")
    e = os.path.join(T, "empty.img"); open(e, "wb").write(b"")
    check(F.read_head(e) is None and F.read_head(os.path.join(T, "nope.img")) is None, "empty / missing")
    ok = os.path.join(T, "ok.img"); open(ok, "wb").write(boot(2, 2024, 2, size=9000))
    check(len(F.read_head(ok)) == 4096, "read_head caps at 4096")
    check(F.is_blank(bytes(4096)) and F.is_blank(b"\xff" * 4096), "blank")
    check(not F.is_blank(bytes(4095) + b"\x01") and not F.is_blank(b""), "not blank")
    print("PASS parsers (AC1, AC2)")


# ---------------------------------------------------------------- AC3 rule matrix
def rule():
    cd = F.check_downgrade
    G = lambda p, r: {"patch": p, "rb": r}
    ok, m = cd(G((2024, 2), (3, 0)), G((2024, 2), (3, 0)))
    check(ok and m == "Downgrade check: firmware patch 2024-02 >= phone 2024-02; firmware rollback index 3 >= phone 3", m)
    check(cd(G((2024, 3), (4, 0)), G((2024, 2), (3, 0)))[0], "newer")
    ok, m = cd(G((2023, 11), (3, 0)), G((2024, 2), (3, 0)))
    check(not ok and m == "DOWNGRADE: firmware patch 2023-11 is older than phone 2024-02 - blocked: tick 'I accept "
          "the downgrade risk' only if you are sure", m)
    ok, m = cd(G((2024, 2), (2, 0)), G((2024, 2), (3, 0)))
    check(not ok and m.startswith("DOWNGRADE: firmware rollback index 2 is lower than phone 3 - with verified boot on"), m)
    ok, m = cd(G((2023, 1), (1, 0)), G((2024, 2), (3, 0)))
    check(not ok and m.index("firmware patch") < m.index("firmware rollback index") and "; " in m, m)
    ok, m = cd(G((2023, 11), (3, 0)), G((2024, 2), (3, 0)), accept=True)
    check(ok and m.endswith(" - risk accepted by you") and m.startswith("DOWNGRADE:"), m)
    ok, m = cd(G((2024, 2), (3, 0)), G(None, (3, 0)))
    check(ok and m == "WARNING: downgrade check incomplete - could not read phone patch level; flash same or newer "
          "build only; checked: rollback index 3 >= 3", m)
    ok, m = cd(G((2024, 2), None), G((2024, 2), (3, 0)))
    check(ok and m == "WARNING: downgrade check incomplete - could not read firmware rollback index; flash same or "
          "newer build only; checked: patch 2024-02 >= 2024-02", m)
    ok, m = cd(G((2023, 11), None), G((2024, 2), (3, 0)))
    check(not ok and m.startswith("DOWNGRADE:"), "red wins over amber")
    ok, m = cd(G((2024, 2), (3, 0)), G((2024, 2), (3, 1)))
    check(ok and "rollback index (locations differ)" in m and m.startswith("WARNING:"), m)
    ok, m = cd(G(None, None), G(None, None))
    check(m.startswith("WARNING: downgrade check incomplete - could not read firmware patch level, phone patch level, "
                       "firmware rollback index, phone rollback index;"), m)
    ok, m = cd(G((2024, 2), (3, 0)), {"patch": (2024, 2), "rb": (3, 0), "cancelled": True}, accept=True)
    check(not ok and m == "Downgrade check: phone read cancelled or timed out - Read the phone again", m)
    st = F.downgrade_state(*cd(G((2023, 11), None), G((2024, 2), (3, 0)), accept=True))
    check(st["state"] == "red" and st["accepted"] is True, st)
    check(F.downgrade_state(True, "WARNING: x")["accepted"] is False, "amber is never 'accepted'")
    print("PASS rule matrix (AC3)")


# ---------------------------------------------------------------- QC scaffolding
PARTS = {"sbl1": 100, "boot_a": 1000, "boot_b": 2000, "vbmeta_a": 3000, "vbmeta_b": 4000}  # start sectors
SECT = 100


def qc_case(name, heads, fw_boot=None, fw_vbmeta=None, ss=512, lun=0, parts=None, extra_rows="", sbl="sbl1", **world):
    """Fresh firmware folder + fake phone. heads: label -> bytes (ok) | dict(mode=...). Returns the Session after verify."""
    sc = lambda n, st: st * 512 // ss  # same byte offsets whatever the sector size
    fw = os.path.join(T, f"fw_{name}"); os.makedirs(fw)
    open(os.path.join(fw, "prog_firehose_ddr.elf"), "wb").write(
        b"\x7fELF..OU=02 000460E100000000 HW_ID..OU=04 0051 OEM_ID..OU=06 0000 MODEL_ID..")
    rows = [f'<program SECTOR_SIZE_IN_BYTES="{ss}" filename="sbl1.mbn" label="{sbl}" num_partition_sectors="{SECT}" '
            f'physical_partition_number="0" start_sector="{sc("sbl1", 100)}" />']
    for lab, img in (("boot_a", fw_boot), ("vbmeta_a", fw_vbmeta)):
        if img is None:
            continue
        open(os.path.join(fw, lab + ".img"), "wb").write(img)
        rows.append(f'<program SECTOR_SIZE_IN_BYTES="{ss}" filename="{lab}.img" label="{lab}" '
                    f'num_partition_sectors="{SECT}" physical_partition_number="{lun}" start_sector="{sc(lab, PARTS[lab])}" />')
    open(os.path.join(fw, "sbl1.mbn"), "wb").write(b"x")
    open(os.path.join(fw, "rawprogram0.xml"), "w").write("<?xml version='1.0'?><data>" + "".join(rows) + extra_rows + "</data>")
    ofp = os.path.join(T, f"CPH1803EX_{name}.ofp"); open(ofp, "wb").write(b"x")
    F.write_extract_mark(fw, ofp)
    os.rename(fw, ofp[:-4] + "_extracted")
    gparts = [[0, sbl, sc("sbl1", 100), SECT]]
    for lab in (parts if parts is not None else PARTS):
        if lab != "sbl1":
            gparts.append([lun, lab, sc(lab, PARTS[lab]), SECT * 512 // ss])
    json.dump({"ss": ss, "parts": gparts, "heads": {k: (v.hex() if isinstance(v, bytes) else v) for k, v in heads.items()},
               **world}, open(EWORLD, "w"))
    open(ECALLS, "w").close()
    LOGS.clear()
    s = F.Session(log=LOGS.append); s.opts["serial"] = False; s.load(ofp)
    s.verify()
    calls = [json.loads(l) for l in open(ECALLS)]
    ALL_CALLS.extend(("qc", c) for c in calls)
    return s, calls


def rs_calls(calls):
    return [c for c in calls if c["args"][0] == "rs"]


def leftover(pattern):
    import glob
    return glob.glob(os.path.join(T, "**", pattern), recursive=True)


GOOD_B, GOOD_V = boot(2, 2024, 2), vbmeta(3, 0)


def qc_reads():
    heads = {l: GOOD_B for l in ("boot_a", "boot_b")} | {l: GOOD_V for l in ("vbmeta_a", "vbmeta_b")}
    s, calls = qc_case("reads", heads, GOOD_B, GOOD_V)
    check(calls[0]["args"][0] == "printgpt", "printgpt first")
    rs = rs_calls(calls)
    got = sorted(c["args"][1:5] for c in rs)
    want = sorted([str(PARTS[l] * 512 // 512), "8", f"{l}.hdr", "--lun=0"] for l in ("boot_a", "boot_b", "vbmeta_a", "vbmeta_b"))
    check(got == want, (got, want))  # includes the _b slots although the rawprogram lists only _a
    check(len(calls) == 5 and all(any(a.startswith("--loader=") for a in c["args"]) for c in rs), calls)
    check(all(" " not in c["cwd"] and "," not in c["cwd"] for c in rs), "workdir has no space/comma")
    check(not leftover("*.hdr"), "no .hdr left")
    check(s.downgrade["state"] == "green" and not s.downgrade["accepted"], s.downgrade)
    check(s.checks[-1][1].startswith("Downgrade check: firmware patch 2024-02 >= phone 2024-02"), s.checks[-1])
    # UFS, 4096-byte sectors, lun 4
    s, calls = qc_case("ufs", heads, GOOD_B, GOOD_V, ss=4096, lun=4)
    rs = rs_calls(calls)
    got = sorted(c["args"][1:5] for c in rs)
    want = sorted([str(PARTS[l] * 512 // 4096), "1", f"{l}.hdr", "--lun=4"] for l in ("boot_a", "boot_b", "vbmeta_a", "vbmeta_b"))
    check(got == want, (got, want))
    check(s.downgrade["state"] == "green", (s.downgrade, LOGS))
    # same-LUN entries that disagree on sector size -> no rs for that LUN, phone markers unknown
    bad_row = ('<program SECTOR_SIZE_IN_BYTES="4096" filename="" label="xyz" num_partition_sectors="1" '
               'physical_partition_number="0" start_sector="9" />')
    s, calls = qc_case("conflict", heads, GOOD_B, GOOD_V, extra_rows=bad_row)
    check(not rs_calls(calls), "conflicting sector sizes -> no rs")
    check(s.downgrade["state"] == "amber" and "phone patch level" in s.downgrade["line"], s.downgrade)
    print("PASS qc reads (AC4)")


def qc_slots():
    V = {"vbmeta_a": GOOD_V, "vbmeta_b": GOOD_V}
    def run(name, bh, vh=None, fwb=GOOD_B, fwv=GOOD_V, **kw):
        s, _ = qc_case(name, {**bh, **(vh or V)}, fwb, fwv, **kw)
        return s.downgrade
    d = run("a", {"boot_a": boot(2, 2024, 2), "boot_b": boot(2, 2023, 11)}, fwb=boot(2, 2024, 2))
    check(d["state"] == "green" and "phone 2024-02" in d["line"], d)
    d = run("b0", {"boot_a": boot(2, 2024, 2), "boot_b": bytes(4096)}, fwb=boot(2, 2024, 2))
    check(d["state"] == "green" and "phone 2024-02" in d["line"] and any("boot_b(lun0): blank slot - ignored" in l for l in LOGS), (d, LOGS))
    d = run("bF", {"boot_a": boot(2, 2024, 2), "boot_b": b"\xff" * 4096}, fwb=boot(2, 2024, 2))
    check(d["state"] == "green" and "phone 2024-02" in d["line"], d)
    d = run("bboth", {"boot_a": bytes(4096), "boot_b": b"\xff" * 4096}, fwb=boot(2, 2024, 2))
    check(d["state"] == "amber" and "phone patch level" in d["line"], d)
    # B1: magic present, os_version 0 on boot_a; valid boot_b 2023-11; firmware 2023-11 -> amber, never green
    d = run("c", {"boot_a": boot(2, 2024, 2, ovraw=0), "boot_b": boot(2, 2023, 11)}, fwb=boot(2, 2023, 11))
    check(d["state"] == "amber" and "phone patch level" in d["line"] and not d["line"].startswith("Downgrade check"), d)
    d = run("d", {"boot_a": b"\x11" * 4096, "boot_b": boot(2, 2023, 11)}, fwb=boot(2, 2023, 11))
    check(d["state"] == "amber" and "phone patch level" in d["line"], d)
    d = run("e1", {"boot_a": GOOD_B, "boot_b": GOOD_B}, {"vbmeta_a": b"\x22" * 4096, "vbmeta_b": GOOD_V})
    check(d["state"] == "amber" and "phone rollback index" in d["line"], d)
    d = run("e2", {"boot_a": GOOD_B, "boot_b": GOOD_B}, {"vbmeta_a": bytes(4096), "vbmeta_b": GOOD_V})
    check(d["state"] == "green" and "phone 3" in d["line"], d)
    # newer slot decides: boot_b newer than the firmware is a red even though boot_a is older
    d = run("hi", {"boot_a": boot(2, 2023, 1), "boot_b": boot(2, 2025, 1)}, fwb=boot(2, 2024, 2))
    check(d["state"] == "red" and "phone 2025-01" in d["line"], d)
    # (f) no success line / Error line
    d = run("f1", {"boot_a": GOOD_B, "boot_b": {"mode": "nosuccess"}})
    check(d["state"] == "amber" and "phone patch level" in d["line"], d)
    d = run("f2", {"boot_a": GOOD_B, "boot_b": {"mode": "error"}})
    check(d["state"] == "amber" and "phone patch level" in d["line"], d)
    d = run("f3", {"boot_a": GOOD_B, "boot_b": GOOD_B}, short=True)
    check(d["state"] == "amber", "file one byte short is a failed read")
    print("PASS qc slots (AC5)")


def qc_skip():
    dummy = b"img"
    s, calls = qc_case("skip", {}, dummy, dummy)
    check(not rs_calls(calls) and len(calls) == 1, calls)
    check(s.downgrade["state"] == "amber" and "firmware patch level" in s.downgrade["line"]
          and "firmware rollback index" in s.downgrade["line"], s.downgrade)
    # one marker known -> only that marker's slots are read
    s, calls = qc_case("skip1", {l: GOOD_B for l in ("boot_a", "boot_b")}, GOOD_B, dummy)
    check(sorted(c["args"][3] for c in rs_calls(calls)) == ["boot_a.hdr", "boot_b.hdr"], calls)
    print("PASS qc skip rule (AC6)")


def cancel():
    heads = {l: GOOD_B for l in ("boot_a", "boot_b")} | {l: GOOD_V for l in ("vbmeta_a", "vbmeta_b")}
    for mode in ("cancel", "timeout"):
        h = dict(heads); h["boot_a"] = {"mode": mode}; h["boot_b"] = {"mode": mode}
        s, calls = qc_case("c_" + mode, h, GOOD_B, GOOD_V)
        check(len(rs_calls(calls)) == 1, f"{mode}: no further rs after the first ({calls})")
        check(not s.checks[-1][0] and "cancelled or timed out" in s.checks[-1][1], s.checks[-1])
        s.opts["downgrade_risk"] = True
        check(not s._downgrade()[0], "the tick cannot override a cancelled read")
        check(s.downgrade["state"] == "error" and not s.downgrade["accepted"], s.downgrade)
    # rs is registered read-only: Cancel can stop it
    json.dump({"ss": 512, "parts": [[0, "boot_a", 1000, 100]], "heads": {"boot_a": GOOD_B.hex()}, "sleep": 5},
              open(EWORLD, "w"))
    res = {}
    t = threading.Thread(target=lambda: res.update(r=F.edl(["rs", "1000", "8", "x.hdr", "--lun=0"], None, {}, lambda m: None,
                                                          cwd=T)))
    t.start(); time.sleep(1.0)
    check(F.cancel_readonly() == 1, "rs job is read-only/cancellable")
    t.join(10)
    check(res["r"][0] == 130, res)
    print("PASS cancel (AC11)")


def xiaomi_auth():
    def run(world, name):
        json.dump({"ss": 512, "parts": [[0, "sbl1", 100, SECT]] if world.get("gpt") else [], "heads": {}, **world},
                  open(EWORLD, "w"))
        fw = os.path.join(T, f"xfw_{name}"); os.makedirs(fw)
        open(os.path.join(fw, "prog_firehose_ddr.elf"), "wb").write(b"\x7fELF")
        open(os.path.join(fw, "rawprogram0.xml"), "w").write("<?xml version='1.0'?><data/>")
        ofp = os.path.join(T, f"X_{name}.ofp"); open(ofp, "wb").write(b"x"); F.write_extract_mark(fw, ofp)
        os.rename(fw, ofp[:-4] + "_extracted")
        s = F.Session(log=lambda m: None); s.opts["serial"] = False; s.load(ofp); s.verify()
        return [m for _, m in s.checks]
    ms = run({"xiaomi_auth": True}, "a")
    check(any(m.startswith("Phone wants Xiaomi EDL auth and edl's built-in signatures were refused") for m in ms), ms)
    check(not any("Oplus" in m for m in ms), ms)
    ms = run({"xiaomi_detected": True, "gpt": True}, "b")
    check(not any("Xiaomi EDL auth" in m or "Oplus" in m for m in ms), ms)
    ms = run({"gpt": False, "xiaomi_detected": False}, "c")  # no GPT, no Xiaomi line, no auth words: neither message
    check(not any("Xiaomi EDL auth" in m for m in ms), ms)
    # Oplus wording unchanged: put an 'auth' word in the output without the Xiaomi failure line
    ms = run({"xiaomi_detected": True, "gpt": False}, "d")
    check(any("Oplus" in m for m in ms), "Xiaomi line without the failure line keeps the Oplus message: " + str(ms))
    print("PASS xiaomi auth message (AC17)")


# ---------------------------------------------------------------- MTK
def mtk_case(name, heads, fw_boot=None, fw_vbmeta=None, sc_labels=("boot", "vbmeta"), phone=("boot", "vbmeta"), **world):
    fw = os.path.join(T, f"mfw {name}")  # space in the folder name on purpose: cwd = fwdir and bare names keep it safe
    os.makedirs(fw)
    rows = ["- general: MTK_PLATFORM_CFG\n  info:\n    - config_version: V1.1.2\n      platform: MT6765\n"
            "      project: x\n      storage: EMMC\n"]
    images = {"boot": fw_boot, "vbmeta": fw_vbmeta, "boot_a": fw_boot, "vbmeta_a": fw_vbmeta}
    for i, l in enumerate(sc_labels):
        fn = f"{l}.img"
        if images.get(l) is not None:
            open(os.path.join(fw, fn), "wb").write(images[l])
        rows.append(f"- partition_index: SYS{i}\n  partition_name: {l}\n  file_name: {fn}\n  is_download: true\n"
                    f"  type: NORMAL_ROM\n  linear_start_addr: {hex(0x1000000 * (i + 1))}\n"
                    f"  physical_start_addr: 0x0\n  partition_size: 0x100000\n  region: EMMC_USER\n")
    open(os.path.join(fw, "pre.bin"), "wb").write(b"x")
    rows.append("- partition_index: SYS9\n  partition_name: preloader\n  file_name: pre.bin\n  is_download: true\n"
                "  type: NORMAL_ROM\n  linear_start_addr: 0x0\n  physical_start_addr: 0x0\n  partition_size: 0x40000\n"
                "  region: EMMC_BOOT1_BOOT2\n")
    sc = os.path.join(fw, "MT6765_Android_scatter.txt"); open(sc, "w").write("\n".join(rows))
    gparts = [[l, 0x1000000 * (i + 1), 0x100000] for i, l in enumerate(phone)]
    json.dump({"parts": gparts, "heads": {k: (v.hex() if isinstance(v, bytes) else v) for k, v in heads.items()}, **world},
              open(MWORLD, "w"))
    open(MCALLS, "w").close()
    s = core_mtk.MtkSession(log=LOGS.append); LOGS.clear(); s.load(sc)
    err = None
    try:
        s.verify()
    except Exception as e:  # noqa
        err = e
    calls = [json.loads(l) for l in open(MCALLS)]
    ALL_CALLS.extend(("mtk", c) for c in calls)
    return s, calls, fw, err


def mtk_reads():
    heads = {"boot": GOOD_B, "vbmeta": GOOD_V}
    s, calls, fw, err = mtk_case("one", heads, GOOD_B, GOOD_V)
    procs = [c for c in calls if "args" in c]
    check(len(procs) == 1, f"exactly one mtk process: {procs}")
    check(procs[0]["args"][:2] == ["script", "_conduit_read.txt"] and "--preloader=pre.bin" in procs[0]["args"], procs)
    lines = [c["script"] for c in calls if "script" in c]
    want = ["printgpt"] + [f"r {l} _conduit_hdr_{l}.bin --length=0x1000"
                           for l in ("boot", "boot_a", "boot_b", "vbmeta", "vbmeta_a", "vbmeta_b")]
    check(lines == want, lines)
    check(s.dev["hwcode"] == 0x766 and s.dev["serial"] == "A1B2C3D4E5F60718" and len(s.gpt) == 2, (s.dev, s.gpt))
    check(not [f for f in os.listdir(fw) if f.startswith("_conduit_")], os.listdir(fw))
    check(core_mtk.MtkSession._ro is False and s._ro is False, "_ro reset")
    check(s.downgrade["state"] == "green", (s.downgrade, LOGS))
    # a crashing / failing run still resets _ro and cleans up
    s, calls, fw, err = mtk_case("crash", heads, GOOD_B, GOOD_V, **{"raise": True})
    check(s._ro is False and not [f for f in os.listdir(fw) if f.startswith("_conduit_")], "cleanup after a failed run")
    check(s.downgrade["state"] in ("amber", "error"), s.downgrade)
    # N1: phone has boot_a + boot_b, scatter lists only boot_a -> both slots are read (never green from boot_a alone)
    s, calls, fw, err = mtk_case("ab", {"boot_a": boot(2, 2024, 2), "boot_b": boot(2, 2025, 1), "vbmeta_a": GOOD_V,
                                        "vbmeta_b": GOOD_V}, boot(2, 2024, 2), GOOD_V, sc_labels=("boot_a", "vbmeta_a"),
                                 phone=("boot_a", "boot_b", "vbmeta_a", "vbmeta_b"))
    check(s.downgrade["state"] == "red" and "phone 2025-01" in s.downgrade["line"], s.downgrade)
    s, calls, fw, err = mtk_case("ab2", {"boot_a": boot(2, 2024, 2), "boot_b": {"mode": "fail"}, "vbmeta_a": GOOD_V,
                                         "vbmeta_b": GOOD_V}, boot(2, 2024, 2), GOOD_V, sc_labels=("boot_a", "vbmeta_a"),
                                 phone=("boot_a", "boot_b", "vbmeta_a", "vbmeta_b"))
    check(s.downgrade["state"] == "amber" and "phone patch level" in s.downgrade["line"], s.downgrade)
    print("PASS mtk one handshake (AC7)")


def mtk_fail():
    def run(name, heads, **kw):
        s, calls, fw, err = mtk_case(name, heads, GOOD_B, GOOD_V, **kw)
        return s.downgrade
    d = run("f1", {"boot": GOOD_B})  # vbmeta missing on the phone's side of the script
    check(d["state"] == "amber" and "phone rollback index" in d["line"], d)
    d = run("f2", {"boot": GOOD_B, "vbmeta": GOOD_V}, hdrlen=512)
    check(d["state"] == "amber", ("512-byte file", d))
    d = run("f3", {"boot": GOOD_B, "vbmeta": {"mode": "wrongline"}})
    check(d["state"] == "amber" and "phone rollback index" in d["line"], d)
    d = run("f4", {"boot": boot(2, 2024, 2, ovraw=0), "vbmeta": GOOD_V})
    check(d["state"] == "amber" and "phone patch level" in d["line"], d)
    d = run("f5", {"boot": {"mode": "fail"}, "vbmeta": GOOD_V})
    check(d["state"] == "amber", d)
    print("PASS mtk failures (AC8)")


def mtk_skip():
    s, calls, fw, err = mtk_case("skip", {}, bytes(16), bytes(16))
    procs = [c for c in calls if "args" in c]
    check(len(procs) == 1 and procs[0]["args"][0] == "printgpt" and not [c for c in calls if "script" in c], procs)
    check(s.downgrade["state"] == "amber" and "firmware patch level" in s.downgrade["line"], s.downgrade)
    print("PASS mtk skip rule (AC9)")


def reads_only():
    bad = {"w", "wl", "wf", "ws", "e", "es", "ep", "qfil", "reset", "da", "--skipwrite"}
    seen = 0
    for kind, c in ALL_CALLS:
        if kind == "qc":
            check(c["args"][0] in ("printgpt", "rs"), c)
            check(not bad & set(c["args"]), c)
            seen += c["args"][0] == "rs"
        elif "script" in c:
            check(c["script"].split(" ")[0] in ("printgpt", "r"), c)
            check(not bad & set(c["script"].split(" ")[1:]), c)
            seen += c["script"].startswith("r ")
        else:
            check(c["args"][0] in ("printgpt", "script"), c)
    check(seen > 10, "reads_only must have looked at real read calls")
    print("PASS reads only (AC10)")


if __name__ == "__main__":
    parsers(); rule(); qc_reads(); qc_slots(); qc_skip(); cancel(); xiaomi_auth()
    mtk_reads(); mtk_fail(); mtk_skip(); reads_only()
    print("ALL DOWNGRADE ENGINE TESTS PASSED")
