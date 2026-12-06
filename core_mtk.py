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

import core

OFP_MTK_DECRYPT = os.path.join(core.HERE, "tools", "oppo_decrypt", "ofp_mtk_decrypt.py")
MTK_ARGV = core.engine_argv("mtk", "CONDUIT_MTK", [shutil.which("mtk") or "mtk"])
OFP_MTK_ARGV = core.engine_argv("ofpmtk", "CONDUIT_OFPMTK", [sys.executable, OFP_MTK_DECRYPT])
PROTECT_MTK = ["nvram", "nvdata", "nvcfg", "protect1", "protect2", "proinfo", "persist", "seccfg"]
SKIP_DEFAULT_MTK = PROTECT_MTK + ["preloader"]
MTK_VID = 0x0E8D
MTK_PIDS = {0x0003: "BROM", 0x2000: "Preloader", 0x2001: "DA", 0x20FF: "Preloader"}
AUTH_RE = re.compile(r"Auth file is required|Send auth error|sla challenge|Error on running kamakiri", re.I)
FAIL_RE = re.compile(r"Failed to write|Couldn't detect partition|\bError\b|doesn't exist|Exception", re.I)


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
        out["entries"].append({
            "label": name,
            "filename": "" if fn.upper() == "NONE" else fn,
            "download": f.get("is_download", "false").lower() == "true",
            "size": int(f.get("partition_size", "0x0"), 16),
            "start": int(f.get("linear_start_addr", "0x0"), 16),
            "region": f.get("region", "EMMC_USER").upper(),
            "lun": 0, "sectors": int(f.get("partition_size", "0x0"), 16) // 512, "sector_size": 512,
        })
    return out


def find_scatter(folder: str) -> str | None:
    hits = glob.glob(os.path.join(folder, "**", "*[Ss]catter*.txt"), recursive=True)
    return sorted(hits, key=len)[0] if hits else None


def decrypt_mtk_ofp(ofp: str, log=print) -> str:
    outdir = os.path.splitext(os.path.abspath(ofp))[0] + "_extracted"
    if os.path.isfile(os.path.join(outdir, "_ofpinfo.json")):
        log(f"[ofp] using cached extraction: {outdir}")
        return outdir
    if not core.FROZEN and not os.path.isfile(OFP_MTK_DECRYPT):
        raise FileNotFoundError(f"ofp_mtk_decrypt.py not found at {OFP_MTK_DECRYPT}")
    log("[ofp] decrypting MediaTek OFP...")
    rc, out = core.run(OFP_MTK_ARGV + [ofp, outdir], log)
    if "Unknown key" in out:
        raise RuntimeError("OFP key unknown - not an MTK OFP oppo_decrypt knows (Qualcomm OFP? new key?)")
    info = {k: (re.search(rf"Detected {k}:(.*)", out) or [None, ""])[1].strip()
            for k in ("prjname", "prjinfo", "cpu", "flash")}
    json.dump(info, open(os.path.join(outdir, "_ofpinfo.json"), "w"))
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
        return (True, f"Phone chip {dev['cpu']} ({dev.get('soc', '')}) - scatter has no platform line")
    ok = platform.upper() in names
    return (ok, f"Chip: firmware {platform} vs phone {dev['cpu']} ({dev.get('soc', '')})")


def check_gpt_mtk(entries: list[dict], gpt: dict, offsets: dict) -> list[tuple[bool, str]]:
    if not gpt:
        return [(False, "Could not read the phone's partition table")]
    names = {k[1]: k for k in gpt}
    missing, wrong, moved = [], [], []
    for e in entries:
        if not (e["download"] and e["filename"]) or e["region"] != "EMMC_USER" and "USER" not in e["region"]:
            continue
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
        (True, f"Phone GPT read: {len(gpt)} partitions"),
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
        self.opts = {"dryrun": False, "memory": "emmc"}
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
    def mtk(self, args: list[str], expect_serial: str | None = None) -> tuple[int, str]:
        cmd = MTK_ARGV + args
        if self.loader:
            cmd.append(f"--preloader={os.path.basename(self.loader)}")
        self.log("$ " + " ".join(cmd))
        p = subprocess.Popen(cmd, cwd=self.fwdir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             creationflags=core.NO_WINDOW,
                             errors="replace")
        lines = []
        for line in p.stdout:
            line = line.rstrip()
            lines.append(line)
            if line:
                self.log(line)
            if expect_serial:
                m = re.search(r"ME_ID:\s*([0-9A-F]+)", line, re.I)
                if m and m.group(1).upper()[:16] != expect_serial:
                    p.kill()
                    self.log("[guard] DIFFERENT PHONE connected - stopped before writing anything")
                    return 99, "\n".join(lines)
        return p.wait(), "\n".join(lines)

    # --- step 2
    def verify(self) -> bool:
        self.log("[mtk] waiting for phone: power off, hold Vol+ and Vol- (or Vol-), plug USB")
        rc, out = self.mtk(["printgpt"])
        self.dev = parse_mtk_info(out)
        self.gpt = core.parse_gpt(out)
        self.gpt_offsets = core.parse_gpt_offsets(out)
        self.checks = []
        if not self.gpt and AUTH_RE.search(out):
            self.checks.append((False, "Phone needs SLA/DAA auth (patched BROM) - free mtkclient can't open it. "
                                       "Use UnlockTool for this one."))
        self.checks.append(check_chip(self.sc["platform"], self.dev))
        if "sbc" in self.dev:
            self.checks.append((True, f"Secure boot: SBC {self.dev['sbc']} . SLA {self.dev.get('sla')} . "
                                      f"DAA {self.dev.get('daa')} (exploit handled by mtkclient)"))
        self.checks += check_gpt_mtk(self.sc["entries"], self.gpt, self.gpt_offsets)
        self.checks.append((True, "ARB: MediaTek anti-rollback isn't checkable here - flash same or newer build only"))
        return all(ok for ok, _ in self.checks)

    def present(self, labels):
        names = {k[1] for k in self.gpt}
        return [l for l in labels if l in names]

    # --- backup / restore / flash (one phone handshake each)
    def _backup_cmd(self, labels: list[str]) -> tuple[str, list[str], str]:
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        rel = f"_bk_{stamp}"
        os.makedirs(os.path.join(self.fwdir, rel), exist_ok=True)
        files = [f"{rel}/{l}.img" for l in labels]
        return f"r {','.join(labels)} {','.join(files)}", files, rel

    def _move_backup(self, rel: str) -> str | None:
        src = os.path.join(self.fwdir, rel)
        imgs = [f for f in os.listdir(src) if f.endswith(".img") and os.path.getsize(os.path.join(src, f)) > 0]
        if not imgs:
            return None
        dst = os.path.join(core.DATA, "backups", f"{self.dev.get('serial', 'mtk')}_{rel[4:]}")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.move(src, dst)
        return dst

    def backup(self, labels: list[str]) -> str | None:
        labels = self.present(labels)
        if not labels:
            return None
        line, files, rel = self._backup_cmd(labels)
        script = os.path.join(self.fwdir, "_conduit_backup.txt")
        open(script, "w").write(line + "\n")
        self.mtk(["script", os.path.basename(script)], expect_serial=self.dev.get("serial"))
        return self._move_backup(rel)

    def restore(self, bdir: str, labels: list[str]) -> bool:
        tmp = os.path.join(self.fwdir, "_restore")
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp)
        labels = [l for l in labels if os.path.isfile(os.path.join(bdir, l + ".img"))]
        for l in labels:
            shutil.copy(os.path.join(bdir, l + ".img"), tmp)
        rc, out = self.mtk(["w", ",".join(labels), ",".join(f"_restore/{l}.img" for l in labels)],
                           expect_serial=self.dev.get("serial"))
        return rc == 0 and not FAIL_RE.search(out)

    def flash(self, skip: set[str]) -> bool:
        """Backup protected + write selected + reboot, all in ONE handshake."""
        protect = self.present(PROTECT_MTK)
        bline, files, rel = self._backup_cmd(protect) if protect else ("", [], None)
        todo = [e for e in self.entries if e["label"] not in skip and e["label"] != "preloader"
                and e["region"] in ("EMMC_USER", "UFS_LU2") and os.path.isfile(os.path.join(self.fwdir, e["filename"]))]
        if any(" " in e["filename"] for e in todo):
            raise RuntimeError("A firmware file name has a space - rename it (mtkclient script mode splits on spaces)")
        lines = [bline] if bline else []
        if not self.opts["dryrun"]:
            lines.append(f"w {','.join(e['label'] for e in todo)} {','.join(e['filename'] for e in todo)}")
            pl = next((e for e in self.entries if e["label"] == "preloader"), None)
            if pl and "preloader" not in skip:
                lines.append(f"w preloader {pl['filename']} --parttype=boot1")
            lines.append("reset")
        else:
            self.log(f"[dry run] would write: {', '.join(e['label'] for e in todo)}")
        script = os.path.join(self.fwdir, "_conduit_flash.txt")
        open(script, "w").write("\n".join(l for l in lines if l) + "\n")
        self.log(f"[flash] skipping: {', '.join(sorted(skip)) or 'nothing'}")
        self.log("[mtk] reconnect the phone in BROM now (power off, hold keys, plug USB)")
        rc, out = self.mtk(["script", os.path.basename(script)], expect_serial=self.dev.get("serial"))
        self.last_backup = self._move_backup(rel) if rel and os.path.isdir(os.path.join(self.fwdir, rel)) else None
        bad = [l for l in out.splitlines() if FAIL_RE.search(l)]
        if rc == 99:
            bad.append("different phone")
        if bad:
            self.log("[flash] PROBLEMS:\n  " + "\n  ".join(bad[:10]))
        return rc == 0 and not bad
