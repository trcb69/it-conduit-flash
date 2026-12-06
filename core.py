#!/usr/bin/env python3
"""
IT-Conduit Flash core engine  -  pick an Oppo / Realme / OnePlus Qualcomm .ofp, check the phone, flash it
without wiping IMEI / persist (the "untick the 3" step you do in UnlockTool).

Flow (each step must pass before FLASH is enabled):
  1. Choose .ofp  -> decrypted with bkerler/oppo_decrypt (ofp_qc_decrypt.py), cached next to the .ofp
  2. Detect phone -> Qualcomm HS-USB QDLoader 9008 (EDL) on USB / COM port
  3. Verify       -> edl printgpt with the OFP's own loader, then:
                       a) loader accepted by the phone (Sahara)            = right SoC + right signing key
                       b) HWID  phone vs loader cert (MSM / OEM / MODEL)    = right chip, right brand
                       c) GPT   phone partitions vs OFP rawprogram (LUN+size) = right model / layout
                       d) ARB   firmware xbl_config index >= phone index     = no anti-rollback brick
  4. Untick       -> persist, modemst1, modemst2 are OFF by default (+ fsg, fsc, ocdt)
  5. Backup       -> protected partitions are read to ./backups/<serial>_<time>/ first
  6. Flash        -> filtered rawprogram*_safe.xml + patch*.xml through `edl qfil`, then reboot

Requires:  Python 3.10+,  bkerler/edl  (pip install from its repo -> gives the `edl` command),
           bkerler/oppo_decrypt (ofp_qc_decrypt.py),  optional koaaN/arbextract binary.
Paths can be overridden with env vars SAFEOFP_EDL, SAFEOFP_OFPDEC, SAFEOFP_ARB.

Limits (read before use): new Oplus phones (roughly 2021+) need a server-signed auth / VIP digest
to accept writes. Open-source edl cannot do that; the Verify step will tell you, and that phone
stays an UnlockTool job.
"""
from __future__ import annotations

import datetime
import glob
import os
import re
import shutil
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET

FROZEN = getattr(sys, "frozen", False)  # running from the packaged .exe
HERE = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("CONDUIT_DATA") or HERE  # backups/ and models.json live here
NO_WINDOW = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW: no console flashes on Windows


def engine_argv(name: str, env: str, dev_default: list[str]) -> list[str]:
    """How to start an engine. Packaged: conduit-engine.exe <name>. Dev: env override or the installed tool."""
    if os.environ.get(env):
        return os.environ[env].split()
    if FROZEN:
        exe = "conduit-engine.exe" if os.name == "nt" else "conduit-engine"
        return [os.path.join(HERE, exe), name]
    return dev_default

OFP_DECRYPT = os.environ.get("SAFEOFP_OFPDEC") or os.path.join(HERE, "tools", "oppo_decrypt", "ofp_qc_decrypt.py")
EDL_ARGV = engine_argv("edl", "SAFEOFP_EDL", [shutil.which("edl") or "edl"])
OFP_QC_ARGV = engine_argv("ofpqc", "SAFEOFP_OFPQC", [sys.executable, OFP_DECRYPT])
ARBEXTRACT = (os.environ.get("SAFEOFP_ARB") or shutil.which("arbextract")
              or next(iter(glob.glob(os.path.join(HERE, "tools", "arbextract*"))), None))

PROTECT_CORE = ["persist", "modemst1", "modemst2"]     # the "3": sensors/fingerprint + IMEI/EFS
PROTECT_EXTRA = ["fsg", "fsc", "ocdt"]                  # also device-unique (EFS backup, cookie, CDT)
NO_SIZE_CHECK = {"userdata"}                            # last partition: size depends on storage variant
GPT_LABELS = {"primarygpt", "backupgpt"}
QC_VID, QC_EDL_PID = 0x05C6, 0x9008

MODEL_RE = re.compile(r"\b((?:RMX|CPH|PH[A-Z]|PG[A-Z]|PJ[A-Z]|PK[A-Z]|PL[A-Z]|NE|LE|KB|IN|MT|BE|DN)\d{3,4})",
                      re.I)


# --------------------------------------------------------------------------------------------
# Firmware side
# --------------------------------------------------------------------------------------------
def decrypt_ofp(ofp_path: str, log=print) -> str:
    """Decrypt once; reuse the folder next time."""
    outdir = os.path.splitext(os.path.abspath(ofp_path))[0] + "_extracted"
    if glob.glob(os.path.join(outdir, "**", "rawprogram*.xml"), recursive=True):
        log(f"[ofp] using cached extraction: {outdir}")
        return outdir
    if not FROZEN and not os.path.isfile(OFP_DECRYPT):
        raise FileNotFoundError(f"ofp_qc_decrypt.py not found at {OFP_DECRYPT} (set SAFEOFP_OFPDEC)")
    log("[ofp] decrypting (takes a few minutes for big ROMs)...")
    rc, out = run(OFP_QC_ARGV + [ofp_path, outdir], log)
    if "Unknown key" in out:
        raise RuntimeError("OFP key unknown - this may be a MediaTek OFP (use ofp_mtk_decrypt / mtkclient), "
                           "or a new key oppo_decrypt does not have yet.")
    if not glob.glob(os.path.join(outdir, "**", "rawprogram*.xml"), recursive=True):
        raise RuntimeError("Decryption finished but no rawprogram*.xml found - not a Qualcomm EDL OFP.")
    return outdir


def read_profile(fwdir: str) -> dict:
    """Pull project / version / model style attributes out of ProFile.xml (structure varies by year)."""
    info: dict[str, str] = {}
    p = os.path.join(fwdir, "ProFile.xml")
    if not os.path.isfile(p):
        return info
    try:
        root = ET.parse(p).getroot()
    except ET.ParseError:
        return info
    want = re.compile(r"proj|version|model|platform|chip|name|market|nv", re.I)
    for el in [root] + [c for c in root] + [g for c in root for g in c]:
        for k, v in el.attrib.items():
            if want.search(k) and v and len(v) < 80 and "filename" not in k.lower() and k not in info:
                info[k] = v
    return info


def model_from_name(path: str) -> str | None:
    m = MODEL_RE.search(os.path.basename(path))
    return m.group(1).upper() if m else None


def find_loader(fwdir: str) -> str | None:
    pats = ["prog_firehose*", "*firehose*.elf", "*firehose*.mbn", "*firehose*.melf", "*FHPRG*", "prog_*.elf",
            "prog_*.mbn", "prog_*.melf"]
    hits: list[str] = []
    for pat in pats:
        hits += glob.glob(os.path.join(fwdir, "**", pat), recursive=True)
    hits = sorted(set(h for h in hits if os.path.isfile(h)))
    if not hits:
        return None
    hits.sort(key=lambda h: (0 if "ddr" in h.lower() else 1, -os.path.getsize(h)))  # DDR loader preferred
    return hits[0]


def parse_loader_ids(loader: str) -> dict:
    """Read MSM/OEM/MODEL from the loader's signing cert (older MBN v3/v5 store them as OU text)."""
    with open(loader, "rb") as f:
        data = f.read()
    ids: dict = {}
    m = re.search(rb"0[0-9] ([0-9A-Fa-f]{16}) HW_ID", data)
    if m:
        hw = m.group(1).decode().lower()
        ids["hw_id"] = hw
        ids["msm"] = int(hw[2:8], 16)
    m = re.search(rb"0[0-9] ([0-9A-Fa-f]{4}) OEM_ID", data)
    if m:
        ids["oem"] = int(m.group(1), 16)
    m = re.search(rb"0[0-9] ([0-9A-Fa-f]{4}) MODEL_ID", data)
    if m:
        ids["model"] = int(m.group(1), 16)
    return ids


def parse_rawprograms(fwdir: str) -> list[dict]:
    entries = []
    for xml in sorted(glob.glob(os.path.join(fwdir, "**", "rawprogram*.xml"), recursive=True)):
        if xml.endswith("_safe.xml") or "BLANK_GPT" in xml.upper() or "WIPE_PARTITIONS" in xml.upper():
            continue
        try:
            root = ET.parse(xml).getroot()
        except ET.ParseError:
            continue
        for el in root.iter("program"):
            label = el.get("label", "")
            entries.append({
                "xml": xml,
                "label": label,
                "filename": el.get("filename", ""),
                "lun": int(el.get("physical_partition_number", "0") or 0),
                "sectors": int(el.get("num_partition_sectors", "0") or 0),
                "sector_size": int(el.get("SECTOR_SIZE_IN_BYTES", "4096") or 4096),
                "start": el.get("start_sector", ""),
            })
    return entries


def patch_files(fwdir: str) -> list[str]:
    return sorted(glob.glob(os.path.join(fwdir, "**", "patch*.xml"), recursive=True))


def write_safe_xml(xml_path: str, skip_labels: set[str]) -> str:
    """Copy rawprogramN.xml -> rawprogramN_safe.xml with unticked partitions removed."""
    tree = ET.parse(xml_path)
    root = tree.getroot()
    for el in list(root):
        if el.tag in ("program", "erase") and el.get("label", "") in skip_labels:
            root.remove(el)
    out = xml_path[:-4] + "_safe.xml"
    tree.write(out, encoding="utf-8", xml_declaration=True)
    return out


# --------------------------------------------------------------------------------------------
# Device side (parsing edl output)
# --------------------------------------------------------------------------------------------
def parse_edl_info(text: str) -> dict:
    d: dict = {}
    m = re.search(r"HWID:\s+0x([0-9a-f]+)\s*\(MSM_ID:0x([0-9a-f]+),\s*OEM_ID:0x([0-9a-f]+),\s*MODEL_ID:0x([0-9a-f]+)\)",
                  text, re.I)
    if m:
        d.update(hwid=m.group(1).lower(), msm=int(m.group(2), 16), oem=int(m.group(3), 16), model=int(m.group(4), 16))
    m = re.search(r"MSM HWID\s*:\s*0x([0-9a-f]+)\s*\|\s*model_id:0x([0-9a-f]+)\s*\|\s*oem_id:([0-9a-f]+)", text, re.I)
    if m:  # Sahara V3 (SM8350+)
        d.update(msm=int(m.group(1), 16), model=int(m.group(2), 16), oem=int(m.group(3), 16))
    m = re.search(r"\bHW_ID\s*:\s*([0-9a-f]{16})", text, re.I)
    if m:
        d["hwid"] = m.group(1).lower()
    m = re.search(r"(?:PK_HASH|OEM PKHASH)\s*:\s*(?:0x)?([0-9a-f]{16,})", text, re.I)
    if m:
        d["pkhash"] = m.group(1).lower()
    m = re.search(r"(?:Serial|Chip Serial Number)\s*:\s*(?:0x)?([0-9a-f]+)", text, re.I)
    if m:
        d["serial"] = m.group(1).lower()
    m = re.search(r'CPU detected:\s*"([^"]+)"', text)
    if m:
        d["cpu"] = m.group(1)
    return d


def parse_gpt(text: str) -> dict[tuple[int, str], int]:
    """(lun, partition) -> length in bytes, from `edl printgpt` output."""
    gpt: dict[tuple[int, str], int] = {}
    lun = 0
    for line in text.splitlines():
        m = re.search(r"Parsing Lun (\d+)", line)
        if m:
            lun = int(m.group(1))
            continue
        m = re.match(r"\s*([\w.\-]+):\s+Offset 0x([0-9a-f]+), Length 0x([0-9a-f]+)", line, re.I)
        if m:
            gpt[(lun, m.group(1))] = int(m.group(3), 16)
    return gpt


def detect_edl_port() -> str | None:
    """Return a description of the first 9008 device, or None."""
    try:
        from serial.tools import list_ports  # pyserial - Windows QDLoader COM port
        for p in list_ports.comports():
            if (p.vid == QC_VID and p.pid == QC_EDL_PID) or "9008" in (p.description or ""):
                return f"{p.device} - {p.description}"
    except Exception:
        pass
    try:
        import usb.core  # pyusb - libusb / UsbDk
        if usb.core.find(idVendor=QC_VID, idProduct=QC_EDL_PID) is not None:
            return "USB 05c6:9008"
    except Exception:
        pass
    if shutil.which("lsusb"):
        out = subprocess.run(["lsusb"], capture_output=True, text=True).stdout
        if "05c6:9008" in out.lower():
            return "USB 05c6:9008 (lsusb)"
    return None


def arb_index(img: str) -> int | None:
    if not ARBEXTRACT or not os.path.isfile(img):
        return None
    out = subprocess.run([ARBEXTRACT, img], capture_output=True, text=True).stdout
    m = re.search(r"ARB \(Anti-Rollback\):\s*(\d+)", out)
    return int(m.group(1)) if m else None


# --------------------------------------------------------------------------------------------
# The checks
# --------------------------------------------------------------------------------------------
def check_ids(loader_ids: dict, dev: dict) -> list[tuple[bool, str]]:
    res = []
    if "msm" not in dev:
        return [(False, "Phone did not report HWID (Sahara failed) - wrong cable/driver or not in 9008")]
    res.append((True, f"Phone HWID read: MSM 0x{dev['msm']:x}  OEM 0x{dev.get('oem', 0):04x}  "
                      f"MODEL 0x{dev.get('model', 0):04x}  {dev.get('cpu', '')}".rstrip()))
    if "msm" in loader_ids:
        ok = loader_ids["msm"] == dev["msm"]
        res.append((ok, f"SoC: loader 0x{loader_ids['msm']:x} vs phone 0x{dev['msm']:x}"))
    else:
        res.append((True, "Loader cert has no text HWID (newer MBN) - relying on Sahara/GPT checks"))
    if loader_ids.get("oem"):
        res.append((loader_ids["oem"] == dev.get("oem"), f"OEM: loader 0x{loader_ids['oem']:04x} vs phone "
                                                          f"0x{dev.get('oem', 0):04x}"))
    if loader_ids.get("model"):
        res.append((loader_ids["model"] == dev.get("model"), f"MODEL_ID: loader 0x{loader_ids['model']:04x} vs "
                                                              f"phone 0x{dev.get('model', 0):04x}"))
    return res


def is_gpt_entry(e: dict) -> bool:
    """PrimaryGPT / BackupGPT rows write the partition table itself - they are not partitions."""
    return e["label"].lower() in GPT_LABELS or re.match(r"gpt_(main|backup)\d*\.bin$", e["filename"], re.I) is not None


def parse_gpt_offsets(text: str) -> dict[tuple[int, str], int]:
    """(lun, partition) -> start offset in bytes, from `edl printgpt` output."""
    offs: dict[tuple[int, str], int] = {}
    lun = 0
    for line in text.splitlines():
        m = re.search(r"Parsing Lun (\d+)", line)
        if m:
            lun = int(m.group(1))
            continue
        m = re.match(r"\s*([\w.\-]+):\s+Offset 0x([0-9a-f]+), Length", line, re.I)
        if m:
            offs[(lun, m.group(1))] = int(m.group(2), 16)
    return offs


def check_gpt(entries: list[dict], gpt: dict, offsets: dict | None = None) -> list[tuple[bool, str]]:
    if not gpt:
        return [(False, "Could not read the phone's partition table (loader rejected / auth needed?)")]
    missing, wrong, moved = [], [], []
    for e in entries:
        if not e["filename"] or not e["label"] or e["sectors"] == 0 or is_gpt_entry(e):
            continue
        key = (e["lun"], e["label"])
        if key not in gpt:
            missing.append(f"{e['label']}(lun{e['lun']})")
            continue
        if e["label"] in NO_SIZE_CHECK:
            continue
        want = e["sectors"] * e["sector_size"]
        if gpt[key] != want:
            wrong.append(f"{e['label']}: fw {want // 1024}K vs phone {gpt[key] // 1024}K")
        start = e["start"].strip().rstrip(".")
        if offsets and key in offsets and start.isdigit() and int(start) * e["sector_size"] != offsets[key]:
            moved.append(f"{e['label']}: fw @{int(start) * e['sector_size']:#x} vs phone @{offsets[key]:#x}")
    res = [(True, f"Phone GPT read: {len(gpt)} partitions")]
    res.append((not missing, "All firmware partitions exist on phone" if not missing
                else f"Missing on phone: {', '.join(missing[:8])}{' ...' if len(missing) > 8 else ''}"))
    res.append((not wrong, "Partition sizes match (same model/layout)" if not wrong
                else f"Size mismatch: {'; '.join(wrong[:6])}{' ...' if len(wrong) > 6 else ''}"))
    if offsets:
        # The OFP rewrites the GPT. If layouts differ, the partitions we did NOT flash (persist, modemst)
        # would end up pointing at the wrong place = lost IMEI even though they were unticked.
        res.append((not moved, "Partition start offsets match (unticked partitions stay where they are)"
                    if not moved else f"Layout differs: {'; '.join(moved[:5])}{' ...' if len(moved) > 5 else ''}"))
    return res


def check_arb(fw_arb: int | None, dev_arb: int | None, legacy: bool = False) -> tuple[bool, str]:
    if legacy:
        return (True, "ARB: older chip (sbl1, no xbl_config) - not checkable here; flash same or newer build only")
    if fw_arb is None or dev_arb is None:
        return (True, "ARB: not checked (arbextract missing or xbl_config not found) - don't downgrade blind")
    return (fw_arb >= dev_arb, f"ARB: firmware {fw_arb} vs phone {dev_arb}"
            + ("" if fw_arb >= dev_arb else "  -> DOWNGRADE WOULD HARD-BRICK"))


# --------------------------------------------------------------------------------------------
# Running edl
# --------------------------------------------------------------------------------------------
def run(cmd: list[str], log=print) -> tuple[int, str]:
    log("$ " + " ".join(f'"{c}"' if " " in c else c for c in cmd))
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                         cwd=DATA, creationflags=NO_WINDOW)
    lines = []
    for line in p.stdout:
        line = line.rstrip()
        lines.append(line)
        if line:
            log(line)
    return p.wait(), "\n".join(lines)


def edl(args: list[str], loader: str | None, opts: dict, log=print) -> tuple[int, str]:
    cmd = EDL_ARGV + args
    if loader:
        cmd.append(f"--loader={loader}")
    if opts.get("memory"):
        cmd.append(f"--memory={opts['memory']}")
    if opts.get("serial"):
        cmd.append("--serial")
    if opts.get("projid"):
        cmd.append(f"--devicemodel={opts['projid']}")  # Oplus project id for setprojmodel auth (old OnePlus)
    if opts.get("dryrun") and args and args[0] in ("qfil", "w", "wl", "e"):
        cmd.append("--skipwrite")
    return run(cmd, log)


class Session:
    """Holds everything for one phone + one firmware (Qualcomm EDL)."""
    platform = "qualcomm"

    def __init__(self, log=print):
        self.log = log
        self.ofp = self.fwdir = self.loader = None
        self.entries: list[dict] = []
        self.profile: dict = {}
        self.loader_ids: dict = {}
        self.dev: dict = {}
        self.gpt: dict = {}
        self.gpt_offsets: dict = {}
        self.checks: list[tuple[bool, str]] = []
        self.opts = {"serial": os.name == "nt", "dryrun": False, "projid": None, "memory": None}

    # step 1
    def load(self, ofp: str):
        self.ofp = ofp
        self.fwdir = decrypt_ofp(ofp, self.log)
        self.profile = read_profile(self.fwdir)
        self.entries = parse_rawprograms(self.fwdir)
        self.loader = find_loader(self.fwdir)
        self.loader_ids = parse_loader_ids(self.loader) if self.loader else {}
        luns = {e["lun"] for e in self.entries}
        self.opts["memory"] = "ufs" if len(luns) > 1 or max(luns, default=0) > 0 else "emmc"
        pid = next((v for k, v in self.profile.items() if re.search(r"proj", k, re.I) and v.isdigit()), None)
        self.opts["projid"] = pid
        if not self.loader:
            raise RuntimeError("No firehose loader (prog_firehose*) inside the OFP.")

    def fw_info(self) -> dict:
        return {"name": os.path.basename(self.ofp), "code": model_from_name(self.ofp), "storage": self.opts["memory"],
                "loader": os.path.basename(self.loader), "info": self.profile,
                "parts": [{"label": e["label"], "file": e["filename"], "lun": e["lun"],
                           "mb": round(e["sectors"] * e["sector_size"] / 1048576, 1)}
                          for e in self.entries if e["filename"] and not is_gpt_entry(e)]}

    def fw_summary(self) -> str:
        model = model_from_name(self.ofp) or "?"
        lines = [f"Model (from file name): {model}",
                 f"Loader: {os.path.basename(self.loader)}  "
                 f"{'(HWID ' + self.loader_ids['hw_id'] + ')' if 'hw_id' in self.loader_ids else ''}",
                 f"Storage: {self.opts['memory'].upper()}   rawprogram entries: {len(self.entries)}"]
        lines += [f"{k}: {v}" for k, v in list(self.profile.items())[:6]]
        return "\n".join(lines)

    # step 3
    def verify(self) -> bool:
        self.checks = []
        rc, out = edl(["printgpt"], self.loader, self.opts, self.log)
        dev = parse_edl_info(out)
        if "msm" not in dev and self.dev.get("msm") and re.search(r"firehose", out, re.I):
            # Phone already in Firehose from the last run: Sahara (and its HWID) is skipped. Same session -> reuse.
            self.log("[verify] phone already in Firehose mode - reusing HWID from the first read")
            dev = self.dev
        self.dev = dev
        self.gpt = parse_gpt(out)
        self.gpt_offsets = parse_gpt_offsets(out)
        if re.search(r"auth|signature|vip|not allowed|NAK", out, re.I) and not self.gpt:
            self.checks.append((False, "Phone wants Oplus server auth / VIP signing - open-source edl can't "
                                       "write this one. Use UnlockTool for this model."))
        self.checks += check_ids(self.loader_ids, self.dev)
        self.checks += check_gpt(self.entries, self.gpt, self.gpt_offsets)
        self.checks.append(self._arb())
        if not any(e["filename"] and is_gpt_entry(e) for e in self.entries):
            self.log("[verify] note: OFP has no PrimaryGPT entry - phone's own partition table is kept")
        return all(ok for ok, _ in self.checks)

    def _arb(self) -> tuple[bool, str]:
        labels = {e["label"] for e in self.entries}
        if not labels & {"xbl_config", "xbl_config_a"} and labels & {"sbl1", "sbl1bak"}:
            return check_arb(None, None, legacy=True)  # e.g. MSM8953 / SD450 (Oppo A3s)
        if not ARBEXTRACT:
            return check_arb(None, None)
        fw_img = next((os.path.join(os.path.dirname(e["xml"]), e["filename"]) for e in self.entries
                       if e["label"] in ("xbl_config_a", "xbl_config") and e["filename"]), None)
        names = {k[1] for k in self.gpt}
        slot = next((n for n in ("xbl_config_a", "xbl_config") if n in names), None)
        if not fw_img or not slot:
            return check_arb(None, None)
        tmp = os.path.join(self.fwdir, "_phone_xbl_config.img")
        edl(["r", slot, tmp], self.loader, self.opts, self.log)
        return check_arb(arb_index(fw_img) if fw_img else None, arb_index(tmp))

    # step 5 + 6
    def backup(self, labels: list[str]) -> str | None:
        present = [l for l in labels if any(k[1] == l for k in self.gpt)]
        if not present:
            return None
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        bdir = os.path.join(DATA, "backups", f"{self.dev.get('serial', 'phone')}_{stamp}")
        os.makedirs(bdir, exist_ok=True)
        files = [os.path.join(bdir, l + ".img") for l in present]
        rc, out = edl(["r", ",".join(present), ",".join(files)], self.loader, self.opts, self.log)
        missing = [f for f in files if not os.path.isfile(f) or os.path.getsize(f) == 0]
        if missing:
            raise RuntimeError(f"Backup failed for {missing} - NOT flashing.")
        return bdir

    def restore(self, bdir: str, labels: list[str]) -> bool:
        """Write backed-up partitions (persist / modemst / fsg ...) back to the phone."""
        ok = True
        for l in labels:
            img = os.path.join(bdir, l + ".img")
            if not os.path.isfile(img):
                continue
            rc, out = edl(["w", l, img], self.loader, self.opts, self.log)
            if rc != 0 or re.search(r"\bfailed\b|ERROR|NAK", out, re.I):
                ok = False
        return ok

    def flash(self, skip: set[str]) -> bool:
        xmls = sorted({e["xml"] for e in self.entries})
        imagedir = os.path.dirname(xmls[0])
        safe = [os.path.basename(write_safe_xml(x, skip)) for x in xmls]
        patches = [os.path.basename(p) for p in patch_files(self.fwdir) if os.path.dirname(p) == imagedir]
        if not patches:  # qfil needs one; an empty one patches nothing
            with open(os.path.join(imagedir, "patch_empty_safe.xml"), "w") as f:
                f.write("<?xml version='1.0' encoding='utf-8'?>\n<patches />\n")
            patches = ["patch_empty_safe.xml"]
        self.log(f"[flash] skipping: {', '.join(sorted(skip)) or 'nothing'}")
        rc, out = edl(["qfil", ",".join(safe), ",".join(patches), imagedir],
                      self.loader, self.opts, self.log)
        # edl's qfil keeps going after a failed write and still prints "raw programming ok",
        # so judge by every line, not by the summary.
        bad = [l for l in out.splitlines()
               if re.search(r"doesn't exist|not found|\bfailed\b|ERROR|NAK|Couldn't", l, re.I)]
        ok = rc == 0 and not bad
        if not ok:
            self.log("[flash] PROBLEMS - phone NOT rebooted, stays in EDL so you can re-flash:\n  "
                     + "\n  ".join(bad[:10]))
        elif not self.opts["dryrun"]:
            edl(["reset"], self.loader, self.opts, self.log)
        return ok


def list_backups(serial: str | None = None) -> list[dict]:
    root = os.path.join(DATA, "backups")
    out = []
    for d in sorted(glob.glob(os.path.join(root, "*")), reverse=True):
        if not os.path.isdir(d):
            continue
        name = os.path.basename(d)
        if serial and not name.startswith(serial + "_"):
            continue
        parts = sorted(os.path.splitext(f)[0] for f in os.listdir(d) if f.endswith(".img"))
        out.append({"path": d, "name": name, "parts": parts})
    return out
