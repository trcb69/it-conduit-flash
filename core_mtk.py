"""IT-Conduit Flash - MediaTek engine (bkerler/mtkclient).

Firmware in:  Oppo/Realme MTK .ofp (decrypted with oppo_decrypt/ofp_mtk_decrypt.py)
              or any SP Flash Tool folder (pick its MTxxxx_Android_scatter.txt - Infinix, Tecno, Xiaomi MTK...).
Checks:       chip (scatter platform vs phone hwcode/CPU) . partitions (name + size + offset vs phone GPT)
              . secure-boot auth (SLA/DAA patched BROM -> stop, that's an UnlockTool job).
Safety:       nvram/nvdata/nvcfg/protect1/protect2/proinfo/persist/seccfg OFF by default + backed up first.
              preloader OFF by default (it lives in eMMC boot1, separate write).
              The flash run re-reads the phone's ME_ID/hwcode and is killed before any write if it's a different phone.
"""
from __future__ import annotations

import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time

import core

OFP_MTK_DECRYPT = os.path.join(core.HERE, "tools", "oppo_decrypt", "ofp_mtk_decrypt.py")
MTK_ARGV = core.engine_argv("mtk", "CONDUIT_MTK", [shutil.which("mtk") or "mtk"])
OFP_MTK_ARGV = core.engine_argv("ofpmtk", "CONDUIT_OFPMTK", [sys.executable, OFP_MTK_DECRYPT])
PROTECT_MTK = ["nvram", "nvdata", "nvcfg", "protect1", "protect2", "proinfo", "persist", "seccfg",
               "sec1", "secro", "otp", "efuse"]  # last four: device-unique on many layouts (UNVERIFIED per model)
SKIP_DEFAULT_MTK = PROTECT_MTK + ["preloader"]
MTK_VID = 0x0E8D
MTK_PIDS = {0x0003: "BROM", 0x2000: "Preloader", 0x2001: "DA", 0x20FF: "Preloader"}
AUTH_RE = re.compile(r"Auth file is required|Send auth error|sla challenge|Error on running kamakiri", re.I)
FAIL_RE = re.compile(r"Failed to write|Failed to dump|Couldn't detect partition|\bError\b|doesn't exist|Exception|"
                     r"Traceback|gives as many filenames", re.I)
# AC-MTK-GATE triggers (mtkclient f591dcf). Pre-DA: xflash_lib.py:957, xmlflash/xml_lib.py:276, legacy/dalegacy_lib.py:562/685/743.
STAGE1_RE = re.compile(r"Uploading (?:xflash|legacy) stage 1 from")
# Backstop, best-effort: mtk_main.py:743 prints it right before handle_da_cmds (mtk_main.py:744); script mode never prints it.
BACKSTOP_RE = re.compile(r"Handling da commands \.\.\.")
# Tool failure strings (cited per line): DH:672 / DH:676 / XF:850 / XF:839 / XF:824,829 / XF:818 / v6.py:1082 / DH:687-689
TOOL_FAIL_RE = re.compile(r"Failed to format|Couldn't detect partition|Error on writing seccfg|Unknown lockstate|"
                          r"already unlocked or algo is unknown|Unknown seccfg partition header|SecCfg is empty|"
                          r"Aborting|Failed to dump|Failed to write|\bError\b|Exception|Traceback", re.I)
DA_WAIT_S = 90  # how long a run that follows a DA session waits for the user to unplug / re-enter BROM
USER_REGIONS = ("EMMC_USER", "UFS_LU2")  # the user area, for both the layout check and the write filter


# ------------------------------------------------------------------ firmware
def parse_scatter(path: str) -> dict:
    """SP Flash Tool scatter (V1.x/V2.x YAML-ish). Returns platform, storage, project + partition rows."""
    text = open(path, encoding="utf-8", errors="replace").read()
    g = lambda k: (re.search(rf"^\s*{k}:\s*(\S+)", text, re.M) or [None, ""])[1]
    out = {"platform": g("platform").upper(), "storage": g("storage").upper(), "project": g("project"),
           "entries": []}
    for block in re.split(r"\n\s*-\s+partition_index:", text)[1:]:
        f = dict(re.findall(r"^\s*(\w+):\s*(.*?)\s*$", block, re.M))
        name = f.get("partition_name", "")
        if not name:
            continue
        fn = f.get("file_name", "NONE")
        try:
            size, start = int(f.get("partition_size", "0x0"), 0), int(f.get("linear_start_addr", "0x0"), 0)
        except ValueError as e:
            raise RuntimeError(f"Scatter: unreadable number in partition '{name}' ({e})") from e
        out["entries"].append({
            "label": name,
            "filename": "" if fn.upper() == "NONE" else fn,
            "download": f.get("is_download", "false").lower() == "true",
            "size": size, "start": start,
            "region": f.get("region", "EMMC_USER").upper(),
            "lun": 0, "sectors": size // 512, "sector_size": 512,
        })
    if not out["entries"]:
        raise RuntimeError("Scatter has no partition rows (legacy V1 scatter?) - not supported, refusing to flash blind.")
    return out


def find_scatter(folder: str) -> str | None:
    hits = glob.glob(os.path.join(folder, "**", "*[Ss]catter*.txt"), recursive=True)
    return sorted(hits, key=len)[0] if hits else None


def decrypt_mtk_ofp(ofp: str, log=print) -> str:
    outdir = os.path.splitext(os.path.abspath(ofp))[0] + "_extracted"
    if core.extract_cache_ok(outdir, ofp) and os.path.isfile(os.path.join(outdir, "_ofpinfo.json")) \
            and find_scatter(outdir):
        log(f"[ofp] using cached extraction: {outdir}")
        return outdir
    if not core.FROZEN and not os.path.isfile(OFP_MTK_DECRYPT):
        raise FileNotFoundError(f"ofp_mtk_decrypt.py not found at {OFP_MTK_DECRYPT}")
    log("[ofp] decrypting MediaTek OFP...")
    part = outdir + ".partial"
    shutil.rmtree(part, ignore_errors=True)
    rc, out = core.run(OFP_MTK_ARGV + [ofp, part], log)
    if "Unknown key" in out:
        raise RuntimeError("OFP key unknown - not an MTK OFP oppo_decrypt knows (Qualcomm OFP? new key?)")
    core.check_extract_output(rc, out)
    if not os.path.isdir(part) or not find_scatter(part):
        raise RuntimeError("Decryption finished but no scatter file found - not a MediaTek OFP.")
    info = {k: (re.search(rf"Detected {k}:(.*)", out) or [None, ""])[1].strip()
            for k in ("prjname", "prjinfo", "cpu", "flash")}
    with open(os.path.join(part, "_ofpinfo.json"), "w") as f:
        json.dump(info, f)
    core.commit_extraction(part, outdir, ofp)
    return outdir


# ------------------------------------------------------------------ device
def detect_mtk_port() -> str | None:
    try:
        from serial.tools import list_ports
        for p in list_ports.comports():
            if p.vid == MTK_VID:
                return f"{p.device} - MTK {MTK_PIDS.get(p.pid, hex(p.pid or 0))}"
    except Exception:
        pass
    try:
        import usb.core
        for pid, mode in MTK_PIDS.items():
            if usb.core.find(idVendor=MTK_VID, idProduct=pid) is not None:
                return f"USB - MTK {mode}"
    except Exception:
        pass
    if shutil.which("lsusb"):
        out = subprocess.run(["lsusb"], capture_output=True, text=True).stdout.lower()
        for pid, mode in MTK_PIDS.items():
            if f"0e8d:{pid:04x}" in out:
                return f"USB - MTK {mode}"
    return None


def detect_mtk_ports() -> list[dict]:
    """Every device with VID 0x0E8D as {"desc", "pid"} (detect_mtk_port stays as it was for v0.5.0 callers)."""
    found: list[dict] = []
    try:
        from serial.tools import list_ports
        found = [{"desc": f"{p.device} - MTK {MTK_PIDS.get(p.pid, hex(p.pid or 0))}", "pid": p.pid or 0}
                 for p in list_ports.comports() if p.vid == MTK_VID]
    except Exception:
        pass
    if found:
        return found
    try:
        import usb.core
        found = [{"desc": f"USB - MTK {MTK_PIDS.get(d.idProduct, hex(d.idProduct))}", "pid": d.idProduct}
                 for d in usb.core.find(find_all=True, idVendor=MTK_VID)]
    except Exception:
        pass
    if found:
        return found
    if shutil.which("lsusb"):
        out = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=15).stdout.lower()
        found = [{"desc": f"USB - MTK {MTK_PIDS.get(int(m, 16), '0x' + m)}", "pid": int(m, 16)}
                 for m in re.findall(r"0e8d:([0-9a-f]{4})", out)]
    return found


def da_refusal(wait: int = 0, log=print) -> str | None:
    """AC-MTK-GATE DA-reinit closure: a phone already in DA (PID 0x2001) or with an unknown PID could skip the
    ME_ID/stage-1 lines. wait > 0 = poll that long for the user to unplug it (the run follows a DA session)."""
    end = time.monotonic() + wait
    announced = False
    while True:
        if any(p["pid"] == 0x2001 or p["pid"] not in MTK_PIDS for p in detect_mtk_ports()):
            if time.monotonic() >= end:
                return "Phone is in DA mode - unplug, power off and re-enter BROM/preloader"
            if not announced:
                log("[mtk] phone is still in DA mode - unplug it, power off and re-enter BROM/preloader")
                announced = True
            time.sleep(1)
            continue
        return None


def run_guarded(cmd: list[str], log, cwd: str, expect_serial: str | None, expect_hwcode: int | None = None,
                readonly: bool = False, stdin_text: str | None = None) -> tuple[int, str]:
    """core.run + the identity guard. 99 = other phone/chip, 98 = data transfer or no ME_ID, 97 = the DA is about
    to start (stage-1 / 'Handling da commands') and no ME_ID equal to the expected one was seen first."""
    state = {"meid": False}

    def guard(line: str):
        m = re.search(r"ME_ID:\s*([0-9A-F]+)", line, re.I)
        if m:
            state["meid"] = True
            if m.group(1).upper()[:16] != expect_serial:
                log("[guard] DIFFERENT PHONE connected - stopped before writing anything")
                return 99
        m = re.search(r"HW code:\s*0x([0-9a-f]+)", line, re.I)
        if m and expect_hwcode is not None and int(m.group(1), 16) != expect_hwcode:
            log("[guard] different chip connected - stopped before writing anything")
            return 99
        if not state["meid"] and (STAGE1_RE.search(line) or BACKSTOP_RE.search(line)):
            log("[guard] phone identity (ME_ID) not confirmed before the DA started - stopped, nothing was done")
            return 97
        if not state["meid"] and re.search(r"\bWrote\b|Writing|Dumping|Dumped", line):
            log("[guard] phone identity (ME_ID) not seen before data transfer - stopped")
            return 98
        return None
    rc, out = core.run(cmd, log, cwd=cwd, readonly=readonly, idle=None, on_line=guard if expect_serial else None,
                       stdin_text=stdin_text)
    if expect_serial and not state["meid"] and rc not in (97, 98, 99):
        log("[guard] phone identity (ME_ID) was never reported - treating the run as failed")
        return 98, out
    return rc, out


def parse_mtk_info(text: str) -> dict:
    d: dict = {}
    m = re.search(r"HW code:\s*0x([0-9a-f]+)", text, re.I)
    if m:
        d["hwcode"] = int(m.group(1), 16)
    m = re.search(r"CPU:\s*([^\s(]+)\s*\(([^)]*)\)", text)
    if m:
        d["cpu"], d["soc"] = m.group(1), m.group(2)
    for k in ("SBC", "SLA", "DAA"):
        m = re.search(rf"{k} enabled:\s*(True|False)", text)
        if m:
            d[k.lower()] = m.group(1) == "True"
    m = re.search(r"ME_ID:\s*([0-9A-F]+)", text, re.I)
    if m:
        d["serial"] = m.group(1).upper()[:16]
    return d


def check_chip(platform: str, dev: dict) -> tuple[bool, str]:
    if "cpu" not in dev:
        return (False, "Phone did not answer (no BROM/preloader handshake) - hold the key combo while plugging in")
    names = [n.upper() for n in dev["cpu"].split("/")]
    if not platform:
        return (False, f"Phone chip {dev['cpu']} ({dev.get('soc', '')}) - scatter has no platform line, "
                       "cannot confirm the firmware is for this chip")
    ok = platform.upper() in names
    return (ok, f"Chip: firmware {platform} vs phone {dev['cpu']} ({dev.get('soc', '')})")


def check_gpt_mtk(entries: list[dict], gpt: dict, offsets: dict) -> list[tuple[bool, str]]:
    if not gpt:
        return [(False, "Could not read the phone's partition table")]
    names = {k[1]: k for k in gpt}
    missing, wrong, moved = [], [], []
    compared = 0
    for e in entries:
        if not (e["download"] and e["filename"]) or e["region"] not in USER_REGIONS:
            continue
        compared += 1
        key = names.get(e["label"])
        if not key:
            missing.append(e["label"])
            continue
        if e["label"] in core.NO_SIZE_CHECK or e["size"] == 0:
            continue
        if gpt[key] != e["size"]:
            wrong.append(f"{e['label']}: fw {e['size'] // 1024}K vs phone {gpt[key] // 1024}K")
        if key in offsets and e["start"] and offsets[key] != e["start"]:
            moved.append(f"{e['label']}: fw @{e['start']:#x} vs phone @{offsets[key]:#x}")
    return [
        (compared > 0, f"Phone GPT read: {len(gpt)} partitions, {compared} compared" if compared
         else "No user-area firmware partitions could be compared with the phone (unknown region names)"),
        (not missing, "All firmware partitions exist on phone" if not missing else f"Missing on phone: {', '.join(missing[:8])}"),
        (not wrong, "Partition sizes match (same model/layout)" if not wrong else f"Size mismatch: {'; '.join(wrong[:6])}"),
        (not moved, "Partition offsets match" if not moved else f"Layout differs: {'; '.join(moved[:5])}"),
    ]


def _code(path: str, profile: dict) -> str | None:
    for name in (os.path.basename(path), os.path.basename(os.path.dirname(path))):
        for m in core.MODEL_RE.finditer(name):
            if not re.fullmatch(r"MT[68]\d{3}", m.group(1), re.I):
                return m.group(1).upper()
    return profile.get("prjname") or None


# ------------------------------------------------------------------ session
class MtkSession:
    platform = "mtk"

    def __init__(self, log=print):
        self.log = log
        self.ofp = self.fwdir = self.scatter = None
        self.sc: dict = {"entries": []}
        self.entries: list[dict] = []
        self.profile: dict = {}
        self.dev: dict = {}
        self.gpt: dict = {}
        self.gpt_offsets: dict = {}
        self.checks: list[tuple[bool, str]] = []
        self.opts = {"dryrun": False, "memory": "emmc", "downgrade_risk": False}
        self.downgrade: dict = core.downgrade_reset()
        self.loader = None  # firmware preloader (EMI config for BROM mode)
        self.last_backup = None

    # --- step 1
    def load(self, path: str):
        self.ofp = path
        if path.lower().endswith(".ofp"):
            self.fwdir = decrypt_mtk_ofp(path, self.log)
            try:
                self.profile = json.load(open(os.path.join(self.fwdir, "_ofpinfo.json")))
            except Exception:
                self.profile = {}
            self.scatter = find_scatter(self.fwdir)
        else:
            self.scatter = path
            self.fwdir = os.path.dirname(os.path.abspath(path))
        if not self.scatter:
            raise RuntimeError("No *_Android_scatter.txt in this firmware - can't map files to partitions safely.")
        self.sc = parse_scatter(self.scatter)
        if not self.sc["platform"] and self.profile.get("cpu"):
            self.sc["platform"] = self.profile["cpu"].upper()
        self.entries = [e for e in self.sc["entries"] if e["download"] and e["filename"]]
        self.opts["memory"] = "ufs" if "UFS" in self.sc["storage"] else "emmc"
        pl = next((e for e in self.entries if e["label"] == "preloader"), None)
        self.loader = os.path.join(self.fwdir, pl["filename"]) if pl and os.path.isfile(
            os.path.join(self.fwdir, pl["filename"])) else None
        missing = [e["filename"] for e in self.entries if not os.path.isfile(os.path.join(self.fwdir, e["filename"]))]
        if missing:
            self.log(f"[fw] files listed in scatter but missing: {', '.join(missing[:6])}")

    def fw_info(self) -> dict:
        return {"name": os.path.basename(self.ofp), "code": _code(self.ofp, self.profile),
                "storage": self.opts["memory"], "loader": f"{self.sc['platform'] or '?'} scatter", "info": self.profile,
                "parts": [{"label": e["label"], "file": e["filename"], "lun": 0, "mb": round(e["size"] / 1048576, 1)}
                          for e in self.entries]}

    # --- mtkclient runner (cwd = firmware dir so paths never contain spaces: mtk's script mode splits on spaces)
    def mtk(self, args: list[str], expect_serial: str | None = None, da_wait: int = 0) -> tuple[int, str]:
        cmd = MTK_ARGV + args
        if self.loader:
            cmd.append(f"--preloader={os.path.basename(self.loader)}")
        if expect_serial:  # guarded flash-path run (N3): no stale DA-reinit state, and no phone still in DA
            state = os.path.join(self.fwdir, ".state")
            try:
                if os.path.exists(state):
                    os.remove(state)
            except OSError as e:
                raise RuntimeError("Could not clear mtkclient state file") from e
            why = da_refusal(da_wait, self.log)
            if why:
                raise RuntimeError(why)
        return run_guarded(cmd, self.log, self.fwdir, expect_serial, self.dev.get("hwcode"),
                           readonly=args[0] == "printgpt" or self._ro)

    _ro = False  # set while a script contains only reads, so Cancel may stop it

    # --- step 2
    def verify(self) -> bool:
        self.log("[mtk] waiting for phone: power off, hold Vol+ and Vol- (or Vol-), plug USB")
        self.downgrade = core.downgrade_reset()
        fw = self._fw_markers()
        labels = (core.BOOT_LABELS if fw["patch"] else ()) + (core.VBMETA_LABELS if fw["rb"] else ())
        if labels:
            rc, out, reads, cancelled = self._read_with_headers(labels)
        else:
            rc, out = self.mtk(["printgpt"])
        self.dev = parse_mtk_info(out)
        self.gpt = core.parse_gpt(out)
        self.gpt_offsets = core.parse_gpt_offsets(out)
        self.checks = []
        if not self.gpt and AUTH_RE.search(out):
            self.checks.append((False, "Phone needs SLA/DAA auth (patched BROM) - free mtkclient can't open it. "
                                       "Use UnlockTool for this one."))
        self.checks.append(check_chip(self.sc["platform"], self.dev))
        self.checks.append(("serial" in self.dev, "Phone ME_ID read (identity guard active)" if "serial" in self.dev
                            else "Phone did not report its ME_ID - cannot guard against a phone swap"))
        if "sbc" in self.dev:
            self.checks.append((True, f"Secure boot: SBC {self.dev['sbc']} . SLA {self.dev.get('sla')} . "
                                      f"DAA {self.dev.get('daa')} (exploit handled by mtkclient)"))
        self.checks += check_gpt_mtk(self.sc["entries"], self.gpt, self.gpt_offsets)
        bad = self._file_problems(set(SKIP_DEFAULT_MTK))
        self.checks.append((bool(self.entries) and not bad, "Firmware files present and fit their partitions"
                            if self.entries and not bad else
                            "No downloadable partitions in the scatter" if not self.entries
                            else f"Firmware file problems: {'; '.join(bad[:5])}"))
        self.checks.append((True, "ARB: MediaTek anti-rollback isn't checkable here - flash same or newer build only"))
        phone: dict = {"patch": None, "rb": None, "cancelled": False}
        if labels:
            phone["cancelled"] = cancelled
            if not cancelled:
                names = {k[1] for k in self.gpt}
                for key, labs, parser in (("patch", core.BOOT_LABELS, core.boot_patch),
                                          ("rb", core.VBMETA_LABELS, core.vbmeta_rollback)):
                    sub = {l: reads.get(l) for l in labs if l in labels and l in names}
                    phone[key] = core.phone_marker(sub, parser, self.log) if sub else None
        res = core.check_downgrade(fw, phone, bool(self.opts.get("downgrade_risk")))
        self.downgrade = core.downgrade_state(*res)
        self.log(f"[downgrade] {res[1]}")
        self.checks.append(res)
        return all(ok for ok, _ in self.checks)

    def _fw_markers(self) -> dict:
        def images(labs):  # scatter rows that are downloaded, have a file and sit in the user area
            return [os.path.join(self.fwdir, e["filename"]) for e in self.entries
                    if e["label"] in labs and e["region"] in USER_REGIONS]
        return {"patch": core.fw_marker(images(core.BOOT_LABELS), core.boot_patch, self.log),
                "rb": core.fw_marker(images(core.VBMETA_LABELS), core.vbmeta_rollback, self.log)}

    def _read_with_headers(self, labels) -> tuple[int, str, dict, bool]:
        """ONE `mtk script` run (one BROM handshake): printgpt, then `r <label> ... --length=0x1000` for every label.
        Only reads. All labels are scripted whatever the scatter lists, because the phone's GPT is unknown until the
        script has run; a label that is not on the phone just prints 'Couldn't detect partition' (DH:382) and the
        caller ignores labels absent from the GPT. Labels are fixed names without a space (mtk splits
        script lines on spaces, MM:441); fwdir itself may contain spaces because cwd = fwdir and names are bare.
        Returns (rc, output, {label: bytes | None}, cancelled)."""
        script = os.path.join(self.fwdir, "_conduit_read.txt")
        files = {l: f"_conduit_hdr_{l}.bin" for l in labels}
        junk = [script] + [os.path.join(self.fwdir, f) for f in files.values()]

        def clean():
            for j in junk:
                try:
                    if os.path.exists(j):
                        os.remove(j)
                except OSError as e:
                    self.log(f"[warn] could not delete {j}: {e}")
        clean()
        with open(script, "w") as f:
            f.write("\n".join(["printgpt"] + [f"r {l} {fn} --length=0x1000" for l, fn in files.items()]) + "\n")
        self._ro = True
        try:
            rc, out = self.mtk(["script", os.path.basename(script)])
            reads: dict = {}
            for l, fn in files.items():
                p = os.path.join(self.fwdir, fn)
                done = re.search(rf"Dumped sector \d+ with sector count \d+ as {re.escape(fn)}\.", out)  # DH:372-373
                failed = re.search(rf"Failed to dump sector \d+ with sector count \d+ as {re.escape(fn)}", out)
                reads[l] = None
                if done and not failed and os.path.isfile(p) and os.path.getsize(p) == core.HDR_BYTES:
                    with open(p, "rb") as f:
                        reads[l] = f.read()
            return rc, out, reads, rc in (124, 130)
        finally:
            self._ro = False
            clean()

    def reconfirm(self, strict_gpt: bool = True) -> None:
        """MTK: every run re-reads ME_ID/HW code and is killed on a mismatch (see mtk())."""

    def _file_problems(self, skip: set[str]) -> list[str]:
        """Selected entries whose image is missing, empty or bigger than its partition."""
        bad = []
        for e in self.entries:
            if e["label"] in skip:
                continue
            f = os.path.join(self.fwdir, e["filename"])
            if not os.path.isfile(f) or os.path.getsize(f) == 0:
                bad.append(f"{e['filename']} missing/empty")
            elif e["size"] and os.path.getsize(f) > e["size"]:
                bad.append(f"{e['filename']} larger than partition {e['label']}")
        return bad

    def present(self, labels):
        names = {k[1] for k in self.gpt}
        return [l for l in labels if l in names]

    # --- backup / restore / flash
    def _backup_cmd(self, labels: list[str]) -> tuple[str, list[str], str]:
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        rel = os.path.basename(core.new_dir(os.path.join(self.fwdir, f"_bk_{stamp}")))
        files = [f"{rel}/{l}.img" for l in labels]
        return f"r {','.join(labels)} {','.join(files)}", files, rel

    def _move_backup(self, rel: str, labels: list[str]) -> str:
        """Every requested image must exist and match the phone's partition length, else raise (nothing is written)."""
        src = os.path.join(self.fwdir, rel)
        for l in labels:
            f = os.path.join(src, l + ".img")
            sizes = {v for (lun, n), v in self.gpt.items() if n == l}
            if not os.path.isfile(f) or os.path.getsize(f) == 0 or (sizes and os.path.getsize(f) not in sizes):
                raise RuntimeError(f"Backup of '{l}' is missing or incomplete - NOT flashing.")
        dst = core.new_dir(os.path.join(core.DATA, "backups", f"{self.dev.get('serial', 'mtk')}_{rel[4:]}"))
        for f in os.listdir(src):  # into the NEW folder (moving the folder itself would nest it in an existing one)
            shutil.move(os.path.join(src, f), os.path.join(dst, f))
        os.rmdir(src)
        core.write_manifest(dst, self.dev, self.platform, self.ofp)
        return dst

    def backup(self, labels: list[str]) -> str | None:
        labels = self.present(labels)
        if not labels:
            self.log("[backup] WARNING: none of the protected partitions exist on this phone - nothing backed up")
            return None
        line, files, rel = self._backup_cmd(labels)
        script = os.path.join(self.fwdir, "_conduit_backup.txt")
        with open(script, "w") as f:
            f.write(line + "\n")
        self._ro = True
        try:
            rc, out = self.mtk(["script", os.path.basename(script)], expect_serial=self.dev.get("serial"),
                               da_wait=DA_WAIT_S)
        finally:
            self._ro = False
        if rc != 0 or FAIL_RE.search(out):
            raise RuntimeError("Backup run reported errors - NOT flashing.")
        return self._move_backup(rel, labels)

    def restore(self, bdir: str, labels: list[str]) -> bool:
        tmp = os.path.join(self.fwdir, "_restore")
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp)
        labels = [l for l in labels if os.path.isfile(os.path.join(bdir, l + ".img"))]
        if not labels:
            return False
        for l in labels:
            shutil.copy(os.path.join(bdir, l + ".img"), tmp)
        rc, out = self.mtk(["w", ",".join(labels), ",".join(f"_restore/{l}.img" for l in labels)],
                           expect_serial=self.dev.get("serial"))
        wrote = set(re.findall(r"Wrote (\S+) to sector", out))
        return rc == 0 and not FAIL_RE.search(out) and all(f"_restore/{l}.img" in wrote for l in labels)

    def flash(self, skip: set[str], allow_protected: bool = False) -> bool:
        """Phase 1: read the phone + back up protected partitions + verify the backup.
        Phase 2 (only if phase 1 is clean): reconnect, write, reboot."""
        skip = set(skip)
        if not allow_protected:
            skip |= set(PROTECT_MTK)  # the engine, not only the UI, keeps IMEI/nvram safe
        todo = [e for e in self.entries if e["label"] not in skip and e["label"] != "preloader"
                and e["region"] in USER_REGIONS]
        pl = next((e for e in self.entries if e["label"] == "preloader"), None)
        write_pl = bool(pl and "preloader" not in skip and pl["region"].startswith("EMMC_BOOT"))
        if pl and "preloader" not in skip and not write_pl:  # nit 4
            self.log(f"[flash] preloader is ticked but NOT written: its region {pl['region']} is not EMMC_BOOT*")
        if not todo and not write_pl:
            raise RuntimeError("Nothing selected to write (all partitions skipped or none match the user area).")
        problems = self._file_problems(skip if write_pl else skip | {"preloader"})
        if problems:
            raise RuntimeError(f"Firmware not usable: {'; '.join(problems[:5])} - NOT flashing.")
        if any(" " in e["filename"] for e in todo):
            raise RuntimeError("A firmware file name has a space - rename it (mtkclient script mode splits on spaces)")
        protect = self.present(PROTECT_MTK)
        try:
            self.last_backup = self.backup(protect) if protect else None
        except RuntimeError as e:  # incomplete backup or different phone: nothing has been written yet
            self.last_backup = None
            self.log(f"[flash] {e}")
            return False
        if not protect:
            self.log("[backup] WARNING: no protected partitions found on the phone - nothing backed up")
        if self.last_backup:
            self.log(f"[backup] verified: {len(protect)} partitions saved, sizes match - {self.last_backup}")
        lines = [f"w {','.join(e['label'] for e in todo)} {','.join(e['filename'] for e in todo)}"] if todo else []
        expect = [e["filename"] for e in todo]
        if write_pl:
            lines.append(f"w preloader {pl['filename']} --parttype=boot1")
            expect.append(pl["filename"])
        lines.append("reset")
        self.log(f"[flash] skipping: {', '.join(sorted(skip)) or 'nothing'}")
        if self.opts["dryrun"]:
            self.log("[dry run] backup-only test: nothing was written. The write script would be:\n  "
                     + "\n  ".join(lines))
            return True
        script = os.path.join(self.fwdir, "_conduit_flash.txt")
        with open(script, "w") as f:
            f.write("\n".join(lines) + "\n")
        self.log("[mtk] backup verified. Reconnect the phone in BROM now (power off, hold keys, plug USB)")
        try:
            rc, out = self.mtk(["script", os.path.basename(script)], expect_serial=self.dev.get("serial"),
                               da_wait=DA_WAIT_S)
        except RuntimeError as e:  # refused before launch (N3): nothing was written
            self.log(f"[flash] {e}")
            return False
        bad = [l for l in out.splitlines() if FAIL_RE.search(l)]
        if rc in (97, 98, 99):
            bad.append("different phone or identity not confirmed")
        wrote = set(re.findall(r"Wrote (\S+) to sector", out))
        unconfirmed = [f for f in expect if f not in wrote]
        if unconfirmed:
            bad.append(f"no 'Wrote' confirmation for: {', '.join(unconfirmed[:8])}")
        if bad:
            self.log("[flash] PROBLEMS:\n  " + "\n  ".join(bad[:10]))
        return rc == 0 and not bad


# ------------------------------------------------------------------ v0.6 tools session
# Public engine API (app/UI layer builds on this)
#   detect_mtk_ports() -> [{"desc","pid"}]    every 0x0E8D device
#   MtkToolsSession(log)  - separate from MtkSession; every run: fresh work dir as cwd, never --directory, runs through
#                           run_guarded with expect_serial = anchor (AC-MTK-GATE)
#     .identify() -> result              `mtk gettargetconfig` (no DA). anchor {me_id, hwcode}; no ME_ID => ok False, no
#                                        anchor (dump still works, every destructive/reboot tool is refused)
#     .read_partitions() -> result       guarded `mtk printgpt`; fills .gpt (needed by dump/erase/seccfg)
#     .labels() -> list[str]
#     .dump(labels) -> result            read-only; DATA/dumps/<serial>_<stamp>/ + manifest
#     .erase(labels, allow_beta=False) / .factory_reset(allow_beta=False) -> result   (RuntimeError if beta off)
#     .seccfg(action, allow_beta=False)  action unlock|lock; run 1 backup (seccfg/proinfo/devinfo), then run 2
#     .reboot(mode)                      mode reset (guarded `mtk reset`) | fastboot (`mtk meta FASTBOOT`, preloader PID)
#   There is no reconfirm(): identity is enforced inside every run by the guard (rc 97/98/99 -> ok False).
def _gate_error(rc: int) -> str | None:
    return {97: "Phone identity (ME_ID) was not confirmed before the DA started - stopped, nothing was done",
            98: "Phone identity (ME_ID) not confirmed - stopped",
            99: "DIFFERENT phone than the one identified - stopped"}.get(rc)


def _fails(out: str) -> list[str]:
    return [l.strip() for l in out.splitlines() if TOOL_FAIL_RE.search(l)][:8]


class MtkToolsSession:
    platform = "mtk"

    def __init__(self, log=print):
        self.log = log
        self.dev: dict = {}
        self.gpt: dict = {}
        self.anchor: dict | None = None
        self.opts: dict = {}

    def labels(self) -> list[str]:
        return sorted({k[1] for k in self.gpt})

    def _launch_refusal(self, wait: int = 0) -> str | None:
        ports = detect_mtk_ports()
        if len(ports) > 1:
            return "More than one phone connected - unplug the others"
        return da_refusal(wait, self.log)

    def _run(self, args: list[str], guarded: bool = True, da_wait: int = 0, stdin_text: str | None = None,
             readonly: bool = False, keep=None) -> tuple[int, str]:
        """One engine run in a fresh work dir. Raises RuntimeError when refused before launch. `keep(wd)` may move
        result files out before the directory is deleted."""
        why = self._launch_refusal(da_wait)
        if why:
            raise RuntimeError(why)
        wd = core.make_workdir()
        try:
            if os.path.exists(os.path.join(wd, ".state")):
                raise RuntimeError("Could not start: stale mtkclient state in the work folder")
            rc, out = run_guarded(MTK_ARGV + args, self.log, wd, self.anchor["me_id"] if (guarded and self.anchor) else None,
                                  self.anchor["hwcode"] if (guarded and self.anchor) else None,
                                  readonly=readonly, stdin_text=stdin_text)
            if keep:
                keep(wd, rc, out)
            return rc, out
        finally:
            core.remove_workdir(wd, self.log)

    def _need_anchor(self, action: str) -> dict | None:
        if not self.anchor:
            return core.tool_result(action, error="No confirmed phone identity (ME_ID) - Identify first; "
                                                  "destructive tools are not available for this phone")
        return None

    # ---- identify (no DA)
    def identify(self) -> dict:
        self.dev, self.gpt, self.anchor = {}, {}, None
        try:
            if not detect_mtk_ports():
                return core.tool_result("identify", error="No phone in 9008 / BROM mode")
            rc, out = self._run(["gettargetconfig"], guarded=False)
        except RuntimeError as e:
            return core.tool_result("identify", error=str(e))
        dev = parse_mtk_info(out)
        if "hwcode" not in dev:
            return core.tool_result("identify", rc=rc, error="Phone did not answer (no BROM/preloader handshake)",
                                    lines=_fails(out))
        self.dev = dev
        import chipdb
        info = dict(dev, chip=chipdb.mtk_name(dev["hwcode"]))
        lines = [f"HW code 0x{dev['hwcode']:04x} = {info['chip']}" if info["chip"] else f"HW code 0x{dev['hwcode']:04x}"]
        if "sbc" in dev:
            lines.append(f"Secure boot: SBC {dev['sbc']} . SLA {dev.get('sla')} . DAA {dev.get('daa')}")
        if "serial" not in dev:
            return core.tool_result("identify", rc=rc, lines=lines, info=info,
                                    error="Phone did not report its ME_ID - destructive tools are not available for it")
        self.anchor = {"me_id": dev["serial"], "hwcode": dev["hwcode"]}
        lines.append(f"ME_ID {dev['serial']}")
        return core.tool_result("identify", ok=True, rc=rc, lines=lines, info=info)

    def read_partitions(self) -> dict:
        try:
            rc, out = self._run(["printgpt"], readonly=True)
        except RuntimeError as e:
            return core.tool_result("read_partitions", error=str(e))
        gpt = core.parse_gpt(out)
        err = _gate_error(rc)
        if err or not gpt:
            return core.tool_result("read_partitions", rc=rc, error=err or "Could not read the partition table",
                                    lines=_fails(out))
        self.gpt = gpt
        return core.tool_result("read_partitions", ok=True, rc=rc, lines=[f"{len(gpt)} partitions"])

    # ---- dump (read-only)
    def _read_files(self, action: str, labels: list[str], dest) -> dict:
        """Read labels into a work dir, size-check against the GPT, move to dest(). Result dict."""
        names = {k[1] for k in self.gpt}
        bad = [l for l in labels if not re.fullmatch(r"[\w.\-]+", l) or l not in names]
        if bad or not labels:
            return core.tool_result(action, error=f"Not on this phone: {', '.join(bad) or '(nothing selected)'}")
        box: dict = {}

        def keep(wd, rc, out):
            good = [l for l in labels if os.path.isfile(os.path.join(wd, l + ".img"))
                    and os.path.getsize(os.path.join(wd, l + ".img")) in
                    {v for (_, n), v in self.gpt.items() if n == l}]
            box["good"] = good
            if rc == 0 and len(good) == len(labels) and not TOOL_FAIL_RE.search(out):
                folder = dest()  # dest() creates a new folder (core.new_dir), never reuses one
                for l in labels:
                    shutil.move(os.path.join(wd, l + ".img"), os.path.join(folder, l + ".img"))
                core.write_manifest(folder, self.dev, self.platform, None)
                box["folder"] = folder
        try:
            rc, out = self._run(["r", ",".join(labels), ",".join(f"{l}.img" for l in labels)], readonly=True, keep=keep)
        except RuntimeError as e:
            return core.tool_result(action, error=str(e))
        res = {l: ("read" if "folder" in box else "failed") for l in labels}
        if "folder" in box:
            return core.tool_result(action, ok=True, rc=rc, labels=res, folder=box["folder"])
        return core.tool_result(action, rc=rc, labels=res, lines=_fails(out),
                                error=_gate_error(rc) or "Read incomplete or failed - nothing kept")

    def dump(self, labels: list[str]) -> dict:
        return self._read_files("dump", labels, lambda: core.unique_dump_dir(self.dev.get("serial", "mtk")))

    # ---- erase / factory reset (beta)
    def _erase_seq(self, action: str, labels: list[str]) -> dict:
        res = {l: "not attempted" for l in labels}
        names = {k[1] for k in self.gpt}
        for l in labels:
            why = core.erase_refusal(l) or (None if l in names else f"{l} is not on this phone")
            if why:
                return core.tool_result(action, labels=res, error=f"refused: {why}")
        r = self._need_anchor(action)
        if r or not labels:
            return r or core.tool_result(action, labels=res, error="Nothing selected")
        rc = None
        for l in labels:
            try:
                rc, out = self._run(["e", l])  # user area only: no --parttype
            except RuntimeError as e:
                return core.tool_result(action, rc=rc, labels=res, error=str(e))
            gate = _gate_error(rc)
            if gate or rc != 0 or len(re.findall(r"Formatted sector", out)) != 1 or TOOL_FAIL_RE.search(out):
                res[l] = "failed"
                return core.tool_result(action, rc=rc, labels=res, lines=_fails(out),
                                        error=gate or f"Erase of {l} failed - sequence stopped")
            res[l] = "erased"
        return core.tool_result(action, ok=True, rc=rc, labels=res)

    def erase(self, labels: list[str], allow_beta: bool = False) -> dict:
        if not allow_beta:
            raise RuntimeError("Beta tools are off")
        return self._erase_seq("erase", list(labels))

    def factory_reset(self, allow_beta: bool = False) -> dict:
        if not allow_beta:
            raise RuntimeError("Beta tools are off")
        names = {k[1] for k in self.gpt}
        labels = [l for l in ("userdata", "metadata", "md_udc") if l in names]
        if not any(l in labels for l in ("userdata", "metadata")):
            return core.tool_result("factory_reset", error="Factory reset is not available: no userdata or metadata partition")
        return self._erase_seq("factory_reset", labels)

    # ---- seccfg unlock / lock (beta): run 1 = backup, run 2 = the change
    def seccfg(self, action: str, allow_beta: bool = False) -> dict:
        if not allow_beta:
            raise RuntimeError("Beta tools are off")
        if action not in ("unlock", "lock"):
            return core.tool_result("seccfg", error="Action must be unlock or lock")
        r = self._need_anchor("seccfg")
        names = {k[1] for k in self.gpt}
        if r or "seccfg" not in names:
            return r or core.tool_result("seccfg", error="No seccfg partition on this phone")
        labels = ["seccfg"] + [l for l in ("proinfo", "devinfo") if l in names]
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        bk = self._read_files("seccfg", labels, lambda: core.new_dir(os.path.join(
            core.DATA, "backups", f"{self.dev.get('serial', 'mtk')}_{stamp}_seccfg")))
        if not bk["ok"]:
            bk["error"] = f"Backup before seccfg failed - nothing was changed. {bk['error']}"
            return bk
        self.log("[mtk] backup verified. Reconnect the phone in BROM now (power off, hold keys, plug USB)")
        try:  # stdin "\n": upstream input() gets an empty answer = cancel (XF:831-839, legacy.py:258-265)
            rc, out = self._run(["da", "seccfg", action], da_wait=DA_WAIT_S, stdin_text="\n")
        except RuntimeError as e:
            return core.tool_result("seccfg", labels=bk["labels"], folder=bk["folder"], error=str(e))
        gate = _gate_error(rc)
        ok = rc == 0 and "Successfully wrote seccfg." in out and not TOOL_FAIL_RE.search(out)
        err = None if ok else gate or ("unknown lock state - not changed" if "Unknown lockstate" in out
                                       else "seccfg was not changed")
        return core.tool_result("seccfg", ok=ok, rc=rc, labels=bk["labels"], folder=bk["folder"],
                                lines=_fails(out), error=err)

    # ---- reboot
    def reboot(self, mode: str = "reset") -> dict:
        if mode not in ("reset", "fastboot"):
            return core.tool_result("reboot", error=f"Unknown reboot mode: {mode}")
        r = self._need_anchor("reboot")
        if r:
            return r
        try:
            if mode == "fastboot":  # no DA, writes no flash: not run under the ME_ID gate (spec N10)
                ports = detect_mtk_ports()
                if len(ports) != 1 or ports[0]["pid"] not in (0x2000, 0x20FF):
                    return core.tool_result("reboot", error="Boot to fastboot needs the phone in preloader mode")
                rc, out = self._run(["meta", "FASTBOOT"], guarded=False)
                ok = rc == 0 and "Successfully set meta mode : FASTBOOT" in out and not TOOL_FAIL_RE.search(out)
            else:
                rc, out = self._run(["reset"])
                ok = rc == 0 and "Reset command was sent" in out and not TOOL_FAIL_RE.search(out)
        except RuntimeError as e:
            return core.tool_result("reboot", error=str(e))
        return core.tool_result("reboot", ok=ok, rc=rc, lines=_fails(out),
                                error=None if ok else _gate_error(rc) or "Reboot was not confirmed by the phone")
