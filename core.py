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

import atexit
import datetime
import glob
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

FROZEN = getattr(sys, "frozen", False)  # running from the packaged .exe
HERE = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("CONDUIT_DATA") or HERE  # backups/ and models.json live here
NO_WINDOW = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW: no console flashes on Windows


def engine_argv(name: str, env: str, dev_default: list[str]) -> list[str]:
    """How to start an engine. Packaged: conduit-engine.exe <name>. Dev: env override or the installed tool."""
    if os.environ.get(env):
        return shlex.split(os.environ[env], posix=(os.name != "nt"))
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
PROTECT_ALL = set(PROTECT_CORE + PROTECT_EXTRA)
# other device-unique partitions seen on Oplus phones: always backed up too, whatever the model profile says
UNIQUE_RE = re.compile(r"^(oppostanvbk|oppodycnvbk|(?:oppo|oplus)reserve\d*|devinfo|nvdata|nvram|nvcfg|sec|cdt)$", re.I)
NO_SIZE_CHECK = {"userdata"}                            # last partition: size depends on storage variant
GPT_LABELS = {"primarygpt", "backupgpt"}
QC_VID, QC_EDL_PID = 0x05C6, 0x9008

MODEL_RE = re.compile(r"\b((?:RMX|CPH|PH[A-Z]|PG[A-Z]|PJ[A-Z]|PK[A-Z]|PL[A-Z]|NE|LE|KB|IN|MT|BE|DN)\d{3,4})",
                      re.I)


# --------------------------------------------------------------------------------------------
# Firmware side
# --------------------------------------------------------------------------------------------
EXTRACT_MARK = "_conduit_extract.json"


def _ofp_stamp(ofp_path: str) -> dict:
    st = os.stat(ofp_path)
    return {"size": st.st_size, "mtime": int(st.st_mtime)}


def write_extract_mark(outdir: str, ofp_path: str) -> None:
    with open(os.path.join(outdir, EXTRACT_MARK), "w") as f:
        json.dump(_ofp_stamp(ofp_path), f)


def extract_cache_ok(outdir: str, ofp_path: str) -> bool:
    """A cached extraction is trusted only if it was finished (marker) for this very .ofp (size + mtime)."""
    try:
        with open(os.path.join(outdir, EXTRACT_MARK)) as f:
            return json.load(f) == _ofp_stamp(ofp_path)
    except (OSError, ValueError):
        return False


def check_extract_output(rc: int, out: str) -> None:
    """oppo_decrypt always exits 0 and only prints 'error on hashes' for a bad file - so look for it."""
    if rc != 0 or re.search(r"error on hashes|might be broken", out, re.I):
        raise RuntimeError("OFP extraction reported errors (damaged or incomplete .ofp, or disk full) - "
                           "re-copy the .ofp and load it again.")


def commit_extraction(part: str, outdir: str, ofp_path: str) -> None:
    """Swap the finished .partial folder into place and stamp it. A crash before this leaves no cache."""
    shutil.rmtree(outdir, ignore_errors=True)
    if os.path.exists(outdir):
        raise RuntimeError(f"Cannot replace the old extraction {outdir} - close programs using it and retry.")
    os.rename(part, outdir)
    write_extract_mark(outdir, ofp_path)


def decrypt_ofp(ofp_path: str, log=print) -> str:
    """Decrypt once; reuse the folder next time (only if it was finished for this exact .ofp)."""
    outdir = os.path.splitext(os.path.abspath(ofp_path))[0] + "_extracted"
    if extract_cache_ok(outdir, ofp_path) and glob.glob(os.path.join(outdir, "**", "rawprogram*.xml"), recursive=True):
        log(f"[ofp] using cached extraction: {outdir}")
        return outdir
    if not FROZEN and not os.path.isfile(OFP_DECRYPT):
        raise FileNotFoundError(f"ofp_qc_decrypt.py not found at {OFP_DECRYPT} (set SAFEOFP_OFPDEC)")
    log("[ofp] decrypting (takes a few minutes for big ROMs)...")
    part = outdir + ".partial"
    shutil.rmtree(part, ignore_errors=True)
    rc, out = run(OFP_QC_ARGV + [ofp_path, part], log)
    if "Unknown key" in out:
        raise RuntimeError("OFP key unknown - this may be a MediaTek OFP (use ofp_mtk_decrypt / mtkclient), "
                           "or a new key oppo_decrypt does not have yet.")
    check_extract_output(rc, out)
    if not glob.glob(os.path.join(part, "**", "rawprogram*.xml"), recursive=True):
        raise RuntimeError("Decryption finished but no rawprogram*.xml found - not a Qualcomm EDL OFP.")
    commit_extraction(part, outdir, ofp_path)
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
        except ET.ParseError as e:
            raise RuntimeError(f"{os.path.basename(xml)} is corrupt ({e}) - re-extract the firmware") from e
        for el in root.iter("program"):
            label = el.get("label", "")
            try:
                entries.append({
                    "xml": xml,
                    "label": label,
                    "filename": el.get("filename", ""),
                    "lun": int(el.get("physical_partition_number", "0") or 0),
                    "sectors": int(el.get("num_partition_sectors", "0") or 0),
                    "sector_size": int(el.get("SECTOR_SIZE_IN_BYTES", "4096") or 4096),
                    "start": el.get("start_sector", ""),
                })
            except ValueError as e:
                raise RuntimeError(f"{os.path.basename(xml)}: unreadable number in partition '{label}' ({e})") from e
    return entries


def patch_files(fwdir: str) -> list[str]:
    return sorted(p for p in glob.glob(os.path.join(fwdir, "**", "patch*.xml"), recursive=True)
                  if not p.endswith("patch_empty_safe.xml"))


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


def detect_edl_ports() -> list[str]:
    """Descriptions of every 9008 device on the bench (edl would pick one at random if there are two)."""
    found: list[str] = []
    try:
        from serial.tools import list_ports  # pyserial - Windows QDLoader COM port
        found = [f"{p.device} - {p.description}" for p in list_ports.comports()
                 if (p.vid == QC_VID and p.pid == QC_EDL_PID) or "9008" in (p.description or "")]
    except Exception:
        pass
    if found:
        return found
    try:
        import usb.core  # pyusb - libusb / UsbDk
        found = ["USB 05c6:9008"] * len(list(usb.core.find(find_all=True, idVendor=QC_VID, idProduct=QC_EDL_PID)))
    except Exception:
        pass
    if found:
        return found
    if shutil.which("lsusb"):
        out = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=15).stdout.lower()
        found = ["USB 05c6:9008 (lsusb)"] * out.count("05c6:9008")
    return found


def detect_edl_port() -> str | None:
    """Return a description of the first 9008 device, or None."""
    ports = detect_edl_ports()
    return ports[0] if ports else None


def arb_index(img: str) -> int | None:
    if not ARBEXTRACT or not os.path.isfile(img):
        return None
    try:
        out = subprocess.run([ARBEXTRACT, img], capture_output=True, text=True, timeout=60,
                             creationflags=NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return None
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
        if not e["label"] or e["sectors"] == 0 or is_gpt_entry(e):
            continue
        if not e["filename"] and e["label"] not in PROTECT_ALL:
            continue
        key = (e["lun"], e["label"])
        if key not in gpt:
            if e["filename"]:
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


def check_arb(fw_arb: int | None, dev_arb: int | None, legacy: bool = False, accept: bool = False) -> tuple[bool, str]:
    if legacy:
        return (True, "ARB: older chip (sbl1, no xbl_config) - not checkable here; flash same or newer build only")
    if fw_arb is None or dev_arb is None:
        return (accept, "ARB: NOT CHECKED (arbextract missing, xbl_config unreadable or unparsable)"
                + (" - risk accepted by you" if accept else " - blocked: a downgrade can hard-brick. "
                   "Tick 'I accept the ARB risk' only if you know the build is same or newer"))
    return (fw_arb >= dev_arb, f"ARB: firmware {fw_arb} vs phone {dev_arb}"
            + ("" if fw_arb >= dev_arb else "  -> DOWNGRADE WOULD HARD-BRICK"))


# --------------------------------------------------------------------------------------------
# Running edl
# --------------------------------------------------------------------------------------------
class _Job:
    def __init__(self, p, readonly: bool):
        self.p, self.readonly, self.last, self.why = p, readonly, time.monotonic(), None

    def kill(self, why: str) -> None:
        self.why = why
        try:
            self.p.kill()
        except OSError:
            pass


_JOBS: list[_Job] = []
_JOBS_LOCK = threading.Lock()


def cancel_readonly() -> int:
    """Stop running read-only commands (printgpt / r / BROM wait). Never touches a write in progress."""
    with _JOBS_LOCK:
        jobs = [j for j in _JOBS if j.readonly]
    for j in jobs:
        j.kill("cancelled")
    return len(jobs)


atexit.register(cancel_readonly)  # release the COM port if the window is closed during a read


def run(cmd: list[str], log=print, cwd: str | None = None, readonly: bool = False, idle: int | None = None,
        on_line=None) -> tuple[int, str]:
    """Run a child, stream its output to log. idle = kill after that many silent seconds (read-only use).
    on_line(line) may return an int: the child is killed and that code returned."""
    log("$ " + " ".join(f'"{c}"' if " " in c else c for c in cmd))
    env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         text=True, encoding="utf-8", errors="replace", cwd=cwd or DATA,
                         creationflags=NO_WINDOW, env=env)
    job = _Job(p, readonly)
    with _JOBS_LOCK:
        _JOBS.append(job)
    if idle:
        def watchdog():
            while p.poll() is None:
                time.sleep(1)
                if time.monotonic() - job.last > idle:
                    job.kill("timeout")
                    return
        threading.Thread(target=watchdog, daemon=True).start()
    lines, forced = [], None
    try:
        for line in p.stdout:
            job.last = time.monotonic()
            line = line.rstrip()
            lines.append(line)
            if line:
                log(line)
            if on_line and forced is None:
                forced = on_line(line)
                if forced is not None:
                    job.kill("guard")
        rc = p.wait()
    finally:
        with _JOBS_LOCK:
            _JOBS.remove(job)
    if forced is not None:
        return forced, "\n".join(lines)
    if job.why == "timeout":
        log(f"[timeout] phone not responding (no output for {idle}s) - reconnect it in 9008/BROM and try again")
        return 124, "\n".join(lines)
    if job.why == "cancelled":
        log("[cancelled]")
        return 130, "\n".join(lines)
    return rc, "\n".join(lines)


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
    ro = bool(args) and args[0] in ("printgpt", "r")
    return run(cmd, log, readonly=ro, idle=(120 if args[0] == "printgpt" else 600) if ro else None)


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
        self.opts = {"serial": os.name == "nt", "dryrun": False, "projid": None, "memory": None, "arb_risk": False}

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
            # Phone already in Firehose mode from the last run: Sahara (and its HWID) is skipped. Same session -> reuse.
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
        dirs = {os.path.dirname(e["xml"]) for e in self.entries}
        self.checks.append((len(dirs) <= 1, "Firmware has one image folder" if len(dirs) <= 1 else
                            "Firmware has rawprogram files in several folders - not supported, flash would be partial"))
        missing = missing_files(self.entries, PROTECT_ALL)
        self.checks.append((not missing, "All firmware image files are present" if not missing
                            else f"Firmware files missing/empty: {', '.join(missing[:6])}"))
        self.checks.append(self._arb())
        if not any(e["filename"] and is_gpt_entry(e) for e in self.entries):
            self.log("[verify] note: OFP has no PrimaryGPT entry - phone's own partition table is kept")
        return all(ok for ok, _ in self.checks)

    def reconfirm(self, strict_gpt: bool = True) -> None:
        """Re-read the phone right before touching it: it must be the phone that passed Read."""
        if len(detect_edl_ports()) > 1:
            raise RuntimeError("More than one phone in 9008 - unplug the others (edl would pick one at random).")
        rc, out = edl(["printgpt"], self.loader, self.opts, self.log)
        dev, gpt = parse_edl_info(out), parse_gpt(out)
        if not gpt:
            raise RuntimeError("Phone did not answer - is it still in 9008? Read the phone again.")
        for k in ("serial", "pkhash", "msm", "hwid"):
            if k in dev and k in self.dev and dev[k] != self.dev[k]:
                raise RuntimeError(f"This is a DIFFERENT phone than the one that was checked ({k} differs) - "
                                   "nothing was written. Read the phone again.")
        if strict_gpt and gpt != self.gpt:
            raise RuntimeError("The phone's partition table changed since Read - nothing was written. Read again.")

    def _arb(self) -> tuple[bool, str]:
        accept = bool(self.opts.get("arb_risk"))
        labels = {e["label"] for e in self.entries}
        if not labels & {"xbl_config", "xbl_config_a"} and labels & {"sbl1", "sbl1bak"}:
            return check_arb(None, None, legacy=True)  # e.g. MSM8953 / SD450 (Oppo A3s)
        if not ARBEXTRACT:
            return check_arb(None, None, accept=accept)
        fw_img = next((os.path.join(os.path.dirname(e["xml"]), e["filename"]) for e in self.entries
                       if e["label"] in ("xbl_config_a", "xbl_config") and e["filename"]), None)
        names = {k[1] for k in self.gpt}
        slots = [n for n in ("xbl_config_a", "xbl_config_b", "xbl_config") if n in names]
        if not fw_img or not slots:
            return check_arb(None, None, accept=accept)
        dev_arbs = []
        for slot in slots:  # which slot is active is unknown here, so read all and take the highest
            tmp = os.path.join(self.fwdir, f"_phone_{slot}.img")
            if os.path.exists(tmp):
                os.remove(tmp)
            rc, _ = edl(["r", slot, tmp], self.loader, self.opts, self.log)
            ok = rc == 0 and os.path.isfile(tmp) and os.path.getsize(tmp) > 0
            dev_arbs.append(arb_index(tmp) if ok else None)
            if os.path.exists(tmp):
                os.remove(tmp)
        dev_arb = None if any(a is None for a in dev_arbs) else max(dev_arbs)
        return check_arb(arb_index(fw_img), dev_arb, accept=accept)

    # step 5 + 6
    def backup(self, labels: list[str]) -> str | None:
        names = {k[1] for k in self.gpt}
        present = [l for l in labels if l in names]
        present += sorted(n for n in names if UNIQUE_RE.match(n) and n not in present)  # device-unique extras
        if not present:
            self.log("[backup] WARNING: none of the protected partitions exist on this phone - nothing backed up")
            return None
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        bdir = os.path.join(DATA, "backups", f"{self.dev.get('serial', 'phone')}_{stamp}")
        if "," in bdir:
            raise RuntimeError("The data folder path contains a comma - edl cannot take it. Move the data folder.")
        os.makedirs(bdir, exist_ok=True)
        files = [os.path.join(bdir, l + ".img") for l in present]
        rc, out = edl(["r", ",".join(present), ",".join(files)], self.loader, self.opts, self.log)
        bad = []
        for l, f in zip(present, files):
            sizes = {v for (lun, n), v in self.gpt.items() if n == l}
            if not os.path.isfile(f) or os.path.getsize(f) == 0 or os.path.getsize(f) not in sizes:
                bad.append(l)
        if rc != 0 or bad:
            raise RuntimeError(f"Backup failed or incomplete for {bad or present} - NOT flashing.")
        write_manifest(bdir, self.dev, self.platform, self.ofp)
        return bdir

    def restore(self, bdir: str, labels: list[str]) -> bool:
        """Write backed-up partitions (persist / modemst / fsg ...) back to the phone."""
        self.opts["dryrun"] = False
        ok = True
        for l in labels:
            img = os.path.join(bdir, l + ".img")
            if not os.path.isfile(img):
                continue
            room = max((v for (lun, n), v in self.gpt.items() if n == l), default=None)
            if room is not None and os.path.getsize(img) > room:
                self.log(f"[restore] {l}.img is bigger than the partition on the phone - skipped")
                ok = False
                continue
            rc, out = edl(["w", l, img], self.loader, self.opts, self.log)
            if rc != 0 or re.search(r"\bfailed\b|ERROR|NAK", out, re.I):
                ok = False
        return ok

    def flash(self, skip: set[str], allow_protected: bool = False) -> bool:
        skip = set(skip)
        if not allow_protected:
            skip |= set(PROTECT_CORE)  # the engine, not only the UI, keeps IMEI/persist safe
        xmls = sorted({e["xml"] for e in self.entries})
        dirs = {os.path.dirname(x) for x in xmls}
        if len(dirs) > 1:
            raise RuntimeError("Firmware has rawprogram files in several folders - refusing a partial flash.")
        imagedir = dirs.pop()
        missing = missing_files(self.entries, skip)
        if missing:
            raise RuntimeError(f"Firmware files missing/empty: {', '.join(missing[:6])} - NOT flashing.")
        safe = [os.path.basename(write_safe_xml(x, skip)) for x in xmls]
        written = {e["label"] for e in self.entries if e["filename"] and e["label"] not in skip}
        unsaved = sorted(l for l in written if UNIQUE_RE.match(l) or l in PROTECT_ALL)
        if unsaved:
            self.log(f"[flash] WARNING: device-unique partitions will be overwritten: {', '.join(unsaved)}")
        self.log(f"[flash] skipping: {', '.join(sorted(skip)) or 'nothing'}")
        if self.opts["dryrun"]:  # honest dry run: checked everything, never talks to the writer
            self.log(f"[dry run] checks only - NOTHING was sent to the phone. Would run qfil with: {', '.join(safe)}")
            return True
        patches = [os.path.basename(p) for p in patch_files(self.fwdir) if os.path.dirname(p) == imagedir]
        if not patches:  # qfil needs one; an empty one patches nothing
            with open(os.path.join(imagedir, "patch_empty_safe.xml"), "w") as f:
                f.write("<?xml version='1.0' encoding='utf-8'?>\n<patches />\n")
            patches = ["patch_empty_safe.xml"]
        rc, out = edl(["qfil", ",".join(safe), ",".join(patches), imagedir],
                      self.loader, self.opts, self.log)
        # edl's qfil keeps going after a failed write and still prints "raw programming ok",
        # so judge by every line, and require a "programming <file> to partition" line per expected file.
        bad = [l for l in out.splitlines()
               if re.search(r"doesn't exist|not found|\bfailed\b|ERROR|NAK|Couldn't", l, re.I)]
        seen = {re.split(r"[\\/]", m.group(1))[-1]
                for m in re.finditer(r"\[qfil\] programming (.+?) to partition\(", out)}
        expected = {e["filename"] for e in self.entries if e["filename"] and e["label"] not in skip}
        unconfirmed = sorted(expected - seen)
        if unconfirmed:
            bad.append(f"no programming confirmation for: {', '.join(unconfirmed[:8])}")
        ok = rc == 0 and not bad
        if not ok:
            self.log("[flash] PROBLEMS - phone NOT rebooted, stays in EDL so you can re-flash:\n  "
                     + "\n  ".join(bad[:10]))
        else:
            edl(["reset"], self.loader, self.opts, self.log)
        return ok


def missing_files(entries: list[dict], skip) -> list[str]:
    """Firmware image files that a flash (minus skip) needs but that are absent or empty."""
    out = []
    for e in entries:
        if not e["filename"] or e["label"] in skip:
            continue
        f = os.path.join(os.path.dirname(e["xml"]), e["filename"])
        if not os.path.isfile(f) or os.path.getsize(f) == 0:
            out.append(e["filename"])
    return sorted(set(out))


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(bdir: str, dev: dict, platform: str, firmware: str | None) -> None:
    """<backup>.manifest.json next to the folder: who it belongs to + sha256 of every image."""
    files = {f: {"bytes": os.path.getsize(os.path.join(bdir, f)), "sha256": _sha256(os.path.join(bdir, f))}
             for f in sorted(os.listdir(bdir)) if f.endswith(".img")}
    m = {"platform": platform, "serial": dev.get("serial", ""), "hwid": dev.get("hwid", ""),
         "pkhash": dev.get("pkhash", ""), "hwcode": dev.get("hwcode"),
         "firmware": os.path.basename(firmware or ""), "date": datetime.datetime.now().isoformat(), "files": files}
    with open(bdir + ".manifest.json", "w") as f:
        json.dump(m, f, indent=1)


def check_backup_owner(path: str, dev: dict, labels: list[str]) -> str | None:
    """None if this backup may be restored to the connected phone, else the reason it may not."""
    root = os.path.normcase(os.path.realpath(os.path.join(DATA, "backups")))
    real = os.path.normcase(os.path.realpath(path))
    if os.path.dirname(real) != root or not os.path.isdir(real):
        return "That is not a backup folder of this app"
    for l in labels:
        if not re.fullmatch(r"[\w.\-]+", l) or not os.path.isfile(os.path.join(path, l + ".img")):
            return f"Backup has no usable image for '{l}'"
    serial = dev.get("serial")
    if not serial:
        return "This phone's serial is unknown - cannot prove the backup is from this phone, restore blocked"
    man = path + ".manifest.json"
    if not os.path.isfile(man):  # backups made by v0.4.0: folder name carries the serial
        return None if os.path.basename(path).startswith(serial + "_") else \
            "That backup is from a different phone - IMEI must not be cloned"
    try:
        with open(man) as f:
            m = json.load(f)
    except (OSError, ValueError):
        return "Backup manifest is unreadable"
    if m.get("serial") != serial:
        return "That backup is from a different phone - IMEI must not be cloned"
    for l in labels:
        want = m.get("files", {}).get(l + ".img")
        if not want or _sha256(os.path.join(path, l + ".img")) != want["sha256"]:
            return f"Backup image '{l}' is damaged or was changed since it was made"
    return None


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
