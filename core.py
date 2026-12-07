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
import struct
import subprocess
import sys
import tempfile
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
    import chipdb  # lazy, like core_mtk elsewhere in this file
    chip = chipdb.qc_name(dev["msm"])
    res.append((True, f"Phone HWID read: MSM 0x{dev['msm']:x}{f' = {chip}' if chip else ''}  OEM 0x{dev.get('oem', 0):04x}  "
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
# v0.7 downgrade check: boot image security patch level + AVB rollback index, firmware vs phone
#
# Header layouts, fetched and checked 2026-12-07 (AC0):
#   bootimg.h  platform/system/tools/mkbootimg @ d2bb0af5ba6d3198a3e99529c97eda1be0b5a093,
#              include/bootimg/bootimg.h: boot_img_hdr_v0 (magic 0, header_version @40 :97, os_version @44 :103;
#              v1/v2 only append), boot_img_hdr_v3 (magic 0, kernel_size 8, ramdisk_size 12, os_version @16 :274,
#              header_size 20, reserved[4] 24-39, header_version @40 :293), v4 extends v3. Packing :102 / :113:
#              A[31:25] B[24:18] C[17:11] (Y-2000)[10:4] M[3:0].
#   vbmeta     platform/external/avb @ 761178607206f4cb2af79ed9eec52d8cbd814adb,
#              libavb/avb_vbmeta_image.h: magic "AVB0" @0, rollback_index u64 @112, flags u32 @120,
#              rollback_index_location u32 @124; all fields big-endian ("network byte order").
#   sparse     platform/system/core @ a3b721a32242006b59cb12bd62c9133632af3a2d, libsparse/sparse_format.h:39
#              SPARSE_HEADER_MAGIC 0xed26ff3a (little-endian on disk: 3A FF 26 ED); also edlclient/Library/sparse.py:89.
# --------------------------------------------------------------------------------------------
BOOT_LABELS = ("boot", "boot_a", "boot_b")
VBMETA_LABELS = ("vbmeta", "vbmeta_a", "vbmeta_b")
HDR_BYTES = 4096
SPARSE_MAGIC = b"\x3a\xff\x26\xed"


def boot_patch(data: bytes | None) -> tuple[int, int] | None:
    """(year, month) of the boot image header's os_version, or None when it cannot be read with certainty.
    Unknown on purpose: CAF/QCDT images (dt_size at offset 40), header_version > 4, os_version 0, month outside 1..12."""
    if not data or len(data) < 48 or data[0:8] != b"ANDROID!":
        return None
    hv = struct.unpack_from("<I", data, 40)[0]
    if hv in (0, 1, 2):
        ov = struct.unpack_from("<I", data, 44)[0]
    elif hv in (3, 4):
        ov = struct.unpack_from("<I", data, 16)[0]
    else:
        return None
    if ov == 0:
        return None
    month = ov & 0xF
    if not 1 <= month <= 12:
        return None
    return (((ov >> 4) & 0x7F) + 2000, month)


def vbmeta_rollback(data: bytes | None) -> tuple[int, int] | None:
    """(rollback_index, rollback_index_location) from an AVB vbmeta header (big-endian), or None."""
    if not data or len(data) < 128 or data[0:4] != b"AVB0":
        return None
    return (struct.unpack_from(">Q", data, 112)[0], struct.unpack_from(">I", data, 124)[0])


def read_head(path: str, n: int = HDR_BYTES) -> bytes | None:
    """First n bytes of a file; None if missing, empty or an Android sparse image (not un-sparsed here)."""
    try:
        with open(path, "rb") as f:
            data = f.read(n)
    except OSError:
        return None
    if not data or data[:4] == SPARSE_MAGIC:
        return None
    return data


def is_blank(data: bytes) -> bool:
    return len(data) > 0 and (data.count(0) == len(data) or data.count(0xFF) == len(data))


def fw_marker(paths: list[str], parser, log=print) -> tuple | None:
    """Lowest value over all firmware images of one marker; any image that cannot be read makes it unknown (None)."""
    vals = []
    for p in paths:
        v = parser(read_head(p))
        if v is None:
            log(f"[downgrade] firmware {os.path.basename(p)}: not readable - unknown")
            return None
        vals.append(v)
    if not vals:
        return None
    if parser is vbmeta_rollback and len({v[1] for v in vals}) > 1:
        log("[downgrade] firmware vbmeta images disagree on the rollback index location - unknown")
        return None
    return min(vals)


def phone_marker(reads: dict, parser, log=print) -> tuple | None:
    """Phone value of one marker from its slot reads {name: bytes | None (read failed)}: the highest parsed value, but
    only when every slot was read and is either blank (all 0x00 / all 0xFF) or parsed. Anything else is unknown."""
    vals, unknown = [], False
    for name, data in sorted(reads.items()):
        if data is None:
            log(f"[downgrade] phone {name}: read failed")
            unknown = True
        elif is_blank(data):
            log(f"[downgrade] phone {name}: blank slot - ignored")
        else:
            v = parser(data)
            if v is None:
                log(f"[downgrade] phone {name}: unrecognised header - unknown")
                unknown = True
            else:
                vals.append(v)
    if unknown or not vals:
        return None
    if parser is vbmeta_rollback and len({v[1] for v in vals}) > 1:
        log("[downgrade] phone vbmeta slots disagree on the rollback index location - unknown")
        return None
    return max(vals)


def _ym(p: tuple[int, int]) -> str:
    return f"{p[0]:04d}-{p[1]:02d}"


def check_downgrade(fw: dict, phone: dict, accept: bool = False) -> tuple[bool, str]:
    """fw / phone = {"patch": (y, m) | None, "rb": (index, location) | None}; phone may carry "cancelled": True.
    RED (older) blocks unless accepted; AMBER (something unknown) never blocks and never claims safety."""
    if phone.get("cancelled"):
        return (False, "Downgrade check: phone read cancelled or timed out - Read the phone again")
    fp, pp, frb, prb = fw.get("patch"), phone.get("patch"), fw.get("rb"), phone.get("rb")
    loc_diff = frb is not None and prb is not None and frb[1] != prb[1]
    rb_cmp = frb is not None and prb is not None and not loc_diff
    red = []
    if fp is not None and pp is not None and fp < pp:
        red.append(f"firmware patch {_ym(fp)} is older than phone {_ym(pp)}")
    if rb_cmp and frb[0] < prb[0]:
        red.append(f"firmware rollback index {frb[0]} is lower than phone {prb[0]} - with verified boot on, a phone "
                   "refuses to boot an image whose rollback index is lower than the one it has stored (soft brick)")
    if red:
        msg = "DOWNGRADE: " + "; ".join(red)
        if accept:
            return (True, msg + " - risk accepted by you")
        return (False, msg + " - blocked: tick 'I accept the downgrade risk' only if you are sure")
    missing = [n for n, bad in (("firmware patch level", fp is None), ("phone patch level", pp is None),
                                ("firmware rollback index", frb is None), ("phone rollback index", prb is None),
                                ("rollback index (locations differ)", loc_diff)) if bad]
    if missing:
        msg = ("WARNING: downgrade check incomplete - could not read " + ", ".join(missing)
               + "; flash same or newer build only")
        if fp is not None and pp is not None:
            msg += f"; checked: patch {_ym(fp)} >= {_ym(pp)}"
        if rb_cmp:
            msg += f"; checked: rollback index {frb[0]} >= {prb[0]}"
        return (True, msg)
    return (True, f"Downgrade check: firmware patch {_ym(fp)} >= phone {_ym(pp)}; "
                  f"firmware rollback index {frb[0]} >= phone {prb[0]}")


def downgrade_state(ok: bool, msg: str) -> dict:
    """The session's record of the last downgrade check (shown in the report and History)."""
    state = ("red" if msg.startswith("DOWNGRADE:") else "amber" if msg.startswith("WARNING:")
             else "error" if "cancelled or timed out" in msg else "green")
    return {"state": state, "line": msg, "accepted": state == "red" and ok}


def downgrade_reset() -> dict:
    """Value before a Read has finished: never 'accepted', so a Read that raises cannot leave a stale tick behind."""
    return {"state": "error", "line": "", "accepted": False}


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
        on_line=None, stdin_text: str | None = None) -> tuple[int, str]:
    """Run a child, stream its output to log. idle = kill after that many silent seconds (read-only use).
    on_line(line) may return an int: the child is killed and that code returned.
    stdin_text: None (default) = stdin is DEVNULL. Otherwise it is written and stdin is CLOSED before the output
    is read, so an upstream input() gets that text once and then EOF (used only by the MTK seccfg call)."""
    log("$ " + " ".join(f'"{c}"' if " " in c else c for c in cmd))
    env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL if stdin_text is None else subprocess.PIPE,
                         text=True, encoding="utf-8", errors="replace", cwd=cwd or DATA,
                         creationflags=NO_WINDOW, env=env)
    job = _Job(p, readonly)
    with _JOBS_LOCK:
        _JOBS.append(job)
    if stdin_text is not None:
        try:
            p.stdin.write(stdin_text)
            p.stdin.flush()
        except OSError:
            pass  # child already exited; its output and rc tell the story
        finally:
            try:
                p.stdin.close()
            except OSError:
                pass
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


def edl(args: list[str], loader: str | None, opts: dict, log=print, cwd: str | None = None) -> tuple[int, str]:
    cmd = EDL_ARGV + args
    if loader:
        cmd.append(f"--loader={loader}")
    if opts.get("memory"):
        cmd.append(f"--memory={opts['memory']}")
    if opts.get("serial"):
        cmd.append("--serial")
    if opts.get("projid"):
        cmd.append(f"--devicemodel={opts['projid']}")  # Oplus project id for setprojmodel auth (old OnePlus)
    ro = bool(args) and args[0] in ("printgpt", "r", "rs")
    return run(cmd, log, cwd=cwd, readonly=ro, idle=(120 if args[0] == "printgpt" else 600) if ro else None)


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
        self.opts = {"serial": os.name == "nt", "dryrun": False, "projid": None, "memory": None, "arb_risk": False,
                     "downgrade_risk": False}
        self.downgrade: dict = downgrade_reset()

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
        self.downgrade = downgrade_reset()
        rc, out = edl(["printgpt"], self.loader, self.opts, self.log)
        dev = parse_edl_info(out)
        if "msm" not in dev and self.dev.get("msm") and re.search(r"firehose", out, re.I):
            # Phone already in Firehose mode from the last run: Sahara (and its HWID) is skipped. Same session -> reuse.
            self.log("[verify] phone already in Firehose mode - reusing HWID from the first read")
            dev = self.dev
        self.dev = dev
        self.gpt = parse_gpt(out)
        self.gpt_offsets = parse_gpt_offsets(out)
        if not self.gpt and "Error on EDL Authentification" in out:  # edl FH:1082; checked before the Oplus wording
            self.checks.append((False, "Phone wants Xiaomi EDL auth and edl's built-in signatures were refused - "
                                       "open-source edl can't read or write this one."))
        elif re.search(r"auth|signature|vip|not allowed|NAK", out, re.I) and not self.gpt:
            self.checks.append((False, "Phone wants Oplus server auth / VIP signing - open-source edl can't "
                                       "write this one. Use UnlockTool for this model."))
        self.checks += check_ids(self.loader_ids, self.dev)
        self.checks += check_gpt(self.entries, self.gpt, self.gpt_offsets)
        dirs = {os.path.dirname(e["xml"]) for e in self.entries}
        self.checks.append((len(dirs) <= 1, "Firmware has one image folder" if len(dirs) <= 1 else
                            "Firmware has rawprogram files in several folders - not supported, flash would be partial"))
        missing = missing_files(self.entries, PROTECT_ALL)
        # advisory only: the user may untick more at flash time; flash() keeps the hard stop with the real skip set
        self.checks.append((True, "All firmware image files are present" if not missing
                            else f"WARNING: firmware files missing/empty (blocks flash unless unticked): "
                                 f"{', '.join(missing[:6])}"))
        self.checks.append(self._arb())
        self.checks.append(self._downgrade())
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

    def _fw_images(self, labels) -> list[str]:
        return [os.path.join(os.path.dirname(e["xml"]), e["filename"]) for e in self.entries
                if e["label"] in labels and e["filename"]]

    def _read_headers(self, labels) -> tuple[dict, bool]:
        """Read the first 4096 bytes of every GPT slot named in labels with `edl rs` (a pure read).
        Returns ({(lun, name): bytes | None}, cancelled). None = the read did not positively succeed."""
        reads: dict = {}
        for lun, name in sorted(self.gpt):
            if name not in labels:
                continue
            sizes = {e["sector_size"] for e in self.entries if e["lun"] == lun}
            ss = next(iter(sizes)) if len(sizes) == 1 else None
            off = self.gpt_offsets.get((lun, name))
            reads[(lun, name)] = None
            if not ss or off is None or off % ss:
                continue
            start, count, fname = off // ss, max(1, HDR_BYTES // ss), f"{name}.hdr"
            wd = make_workdir()
            try:
                rc, out = edl(["rs", str(start), str(count), fname, f"--lun={lun}"], self.loader, self.opts,
                              self.log, cwd=wd)
                if rc in (124, 130):
                    self.log("[downgrade] phone reads stopped: cancelled")
                    return reads, True
                path = os.path.join(wd, fname)
                done = re.search(rf"^\s*Dumped sector {start} with sector count {count} as {re.escape(fname)}\.",
                                 out, re.M)  # FC:571
                if (done and not EDL_ERROR_RE.search(out) and os.path.isfile(path)
                        and os.path.getsize(path) == count * ss):
                    with open(path, "rb") as f:
                        reads[(lun, name)] = f.read(HDR_BYTES)
            finally:
                remove_workdir(wd, self.log)
        return reads, False

    def _downgrade(self) -> tuple[bool, str]:
        accept = bool(self.opts.get("downgrade_risk"))
        fw = {"patch": fw_marker(self._fw_images(BOOT_LABELS), boot_patch, self.log),
              "rb": fw_marker(self._fw_images(VBMETA_LABELS), vbmeta_rollback, self.log)}
        phone: dict = {"patch": None, "rb": None, "cancelled": False}
        # only markers whose firmware side is known are read from the phone; nothing to compare = no engine call
        labels = (BOOT_LABELS if fw["patch"] else ()) + (VBMETA_LABELS if fw["rb"] else ())
        if labels and self.gpt:
            reads, phone["cancelled"] = self._read_headers(labels)
            if not phone["cancelled"]:
                for key, labs, parser in (("patch", BOOT_LABELS, boot_patch), ("rb", VBMETA_LABELS, vbmeta_rollback)):
                    sub = {f"{n}(lun{l})": d for (l, n), d in reads.items() if n in labs}
                    phone[key] = phone_marker(sub, parser, self.log) if sub else None
        res = check_downgrade(fw, phone, accept)
        self.downgrade = downgrade_state(*res)
        self.log(f"[downgrade] {res[1]}")
        return res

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
        bdir = new_dir(bdir)  # never reuse (and so overwrite) an earlier backup made in the same second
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
        # That line confirms the write was ATTEMPTED, not that it succeeded; failures are caught by `bad` above.
        bad = [l for l in out.splitlines()
               if re.search(r"doesn't exist|not found|\bfailed\b|ERROR|NAK|Couldn't", l, re.I)]
        seen = {re.split(r"[\\/]", m.group(1))[-1]
                for m in re.finditer(r"\[qfil\] programming (.+?) to partition\(", out)}
        expected = {os.path.basename(e["filename"]) for e in self.entries if e["filename"] and e["label"] not in skip}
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


# --------------------------------------------------------------------------------------------
# v0.6 Tools: erase rules, work directories, Qualcomm tools session
#
# Public engine API (documented for the app/UI layer)
#   erase_refusal(label) -> str | None      None = may be erased; else the reason (fail-closed allow-list, no override)
#   never_erase_reason(label) -> str | None second, independent deny check
#   make_workdir() -> str / remove_workdir(path, log)   per-run empty cwd, never contains a space or comma
#   tool_result(action, ...) -> dict        {"ok","action","rc","labels","lines","error","folder"} (+ "info" for identify)
#   ToolsSession(log)  - Qualcomm tools session, separate from Session (never shares dev/gpt/loader/opts with it)
#       .identify() -> result          no loader; stores anchor {serial, hwid?, pkhash?} from the Sahara banner;
#                                      result["info"] = chip/vendor/serial/hwid/pkhash + raw ids
#       .attach_loader(path, projid=None)  RAISES RuntimeError on no banner / different phone / no GPT; stores gpt
#       .labels() -> list[str]         partition names read by attach_loader
#       .reconfirm()                   RAISES unless it is provably the identified phone (called before every
#                                      destructive/reboot/dump engine call)
#       .dump(labels) -> result        read-only; files -> DATA/dumps/<serial>_<stamp>/ + manifest
#       .erase(labels, allow_beta=False) / .factory_reset(allow_beta=False) -> result  (RuntimeError if beta off)
#       .reboot(mode) -> result        mode in reset | off | edl; needs attach_loader first (firehose command)
#   Refusals before any subprocess return ok=False results (rc None); they do not raise (except allow_beta=False).
# --------------------------------------------------------------------------------------------
ERASE_ALLOWED = frozenset({"userdata", "metadata", "md_udc", "cache", "misc"})
NEVER_ERASE_LITERAL = frozenset({
    # account lock
    "frp", "config", "persistent", "persistdata",
    # identity / IMEI / calibration
    "persist", "modemst1", "modemst2", "fsg", "fsc", "nvram", "nvdata", "nvcfg", "protect1", "protect2", "proinfo",
    "efs", "sec_efs", "oeminfo", "hw", "utags", "prodpersist", "cid", "oplusstanvbk", "oplusdycnvbk", "spunvm",
    # security state / anti-theft
    "seccfg", "devinfo", "mdtp", "secdata", "keystore",
    # one-time / device-unique
    "sec1", "secro", "otp", "efuse", "ocdt", "oppostanvbk", "oppodycnvbk"})
BOOT_CHAIN = frozenset({
    "sbl1", "sbl1bak", "xbl", "xbl_config", "abl", "aboot", "tz", "rpm", "hyp", "keymaster", "devcfg", "cmnlib",
    "cmnlib64", "pmic", "aop", "qupfw", "storsec", "uefisecapp",
    "preloader", "lk", "lk1", "lk2", "tee", "tee1", "tee2", "scp", "sspm", "spmfw", "mcupm", "gz", "gz1", "gz2",
}) | frozenset(GPT_LABELS)


def never_erase_reason(label: str) -> str | None:
    import core_mtk  # lazy: core_mtk imports core at top level
    raw = label.strip().lower()
    norm = re.sub(r"_[ab]$", "", raw)
    names = {raw, norm}
    if (names & NEVER_ERASE_LITERAL or names & PROTECT_ALL or names & set(core_mtk.PROTECT_MTK)
            or UNIQUE_RE.match(norm) or UNIQUE_RE.match(raw)):
        return f"{label} is never erasable (account lock / identity / device-unique data)"
    if names & BOOT_CHAIN:
        return f"{label} is part of the boot chain"
    return None


def erase_refusal(label: str) -> str | None:
    reason = never_erase_reason(label)
    if reason:
        return reason
    if re.sub(r"_[ab]$", "", label.strip().lower()) not in ERASE_ALLOWED:
        return f"{label} is not on the erasable list (userdata, metadata, md_udc, cache, misc)"
    return None


# a short no-space root as the last resort (e.g. C:\conduit_work) for benches whose DATA and TEMP paths have spaces
SHORT_ROOT = os.path.join(os.path.splitdrive(os.path.abspath(HERE))[0] + os.sep, "conduit_work")


def _clean(path: str) -> bool:
    return " " not in path and "," not in path


def make_workdir() -> str:
    """Fresh empty cwd for one engine run. Prefers DATA/work; falls back to the temp dir, then to SHORT_ROOT."""
    last = None
    for base in (os.path.join(DATA, "work"), os.path.join(tempfile.gettempdir(), "conduit_work"), SHORT_ROOT):
        if not _clean(base):
            continue
        try:
            os.makedirs(base, exist_ok=True)
            wd = tempfile.mkdtemp(prefix="conduit_", dir=base)
        except OSError as e:
            last = e
            continue
        if _clean(wd):
            return wd
    raise RuntimeError(f"No work folder without a space or comma in its path could be created ({last}) - "
                       "move the data folder.")


def remove_workdir(path: str, log=print) -> None:
    try:
        shutil.rmtree(path)
    except OSError as e:
        log(f"[warn] could not delete work folder {path}: {e}")


def tool_result(action: str, ok: bool = False, rc: int | None = None, labels: dict | None = None,
                lines: list[str] | None = None, error: str | None = None, folder: str | None = None, **extra) -> dict:
    return {"ok": ok, "action": action, "rc": rc, "labels": labels or {}, "lines": lines or [], "error": error,
            "folder": folder, **extra}


# erase success text. edl's `e` prints "Erased <name> ..." and returns True even when the phone refused: FC:910 ignores
# cmd_erase's return value and FC:911-914 print the line unconditionally; FH:714 / FH:748-756 log "Error:" first.
# FC:915-916 is the "no such partition" failure.
EDL_ERROR_RE = re.compile(r"Error:")
EDL_ERASE_FAIL_RE = re.compile(r"Couldn't erase partition")
EDL_RESET_FAIL_RE = re.compile(r"Reset failed:")  # FH:432


def qc_erase_ok(label: str, rc: int, out: str) -> bool:
    done = re.findall(rf"^\s*Erased (\S+) starting at sector", out, re.M)
    return (rc == 0 and done == [label] and not EDL_ERROR_RE.search(out) and not EDL_ERASE_FAIL_RE.search(out))


def _fail_lines(out: str, rx=EDL_ERROR_RE) -> list[str]:
    return [l.strip() for l in out.splitlines() if rx.search(l) or "Couldn't" in l or "failed" in l.lower()][:8]


class ToolsSession:
    """Qualcomm tools session (Identify / dump / erase / reboot). Independent of Session (B1)."""
    platform = "qualcomm"

    def __init__(self, log=print):
        self.log = log
        self.dev: dict = {}
        self.gpt: dict = {}
        self.loader: str | None = None
        self.anchor: dict | None = None
        self.firehose_owned = False
        self.opts: dict = {"serial": True} if os.name == "nt" else {}

    # ---- plumbing
    def _edl(self, args: list[str], loader: str | None = None) -> tuple[int, str]:
        wd = make_workdir()
        try:
            return edl(args, loader, self.opts, self.log, cwd=wd)
        finally:
            remove_workdir(wd, self.log)

    def _one_port(self) -> None:
        n = len(detect_edl_ports())
        if n == 0:
            raise RuntimeError("No phone in 9008 / BROM mode")
        if n > 1:
            raise RuntimeError("More than one phone connected - unplug the others")

    def labels(self) -> list[str]:
        return sorted({k[1] for k in self.gpt})

    # ---- identify (no loader, never writes)
    def identify(self) -> dict:
        self.dev, self.gpt, self.loader, self.anchor, self.firehose_owned = {}, {}, None, None, False
        self.opts.pop("projid", None)
        try:
            self._one_port()
        except RuntimeError as e:
            return tool_result("identify", error=str(e))
        rc, out = self._edl(["printgpt"])
        dev = parse_edl_info(out)
        if "serial" not in dev:  # banner present means 'serial' in parse_edl_info (legacy and Sahara V3 forms)
            return tool_result("identify", rc=rc, error="No Sahara banner - re-plug the phone in 9008 and try again",
                               lines=_fail_lines(out))
        self.dev = dev
        self.anchor = {k: dev[k] for k in ("serial", "hwid", "pkhash") if k in dev}
        import chipdb
        info = dict(dev, chip=chipdb.qc_name(dev["msm"]) if "msm" in dev else None,
                    vendor=chipdb.qc_vendor(dev["oem"]) if "oem" in dev else None)
        lines = [f"SoC 0x{dev['msm']:06x} = {info['chip']}" if info["chip"] and "msm" in dev
                 else (f"SoC 0x{dev['msm']:06x}" if "msm" in dev else "SoC unknown"),
                 f"Serial {dev['serial']}", "Re-plug the phone before the next step"]
        return tool_result("identify", ok=True, rc=rc, lines=lines, info=info)

    # ---- loader
    def attach_loader(self, path: str, projid: str | None = None) -> None:
        self.firehose_owned, self.gpt = False, {}
        if not self.anchor:
            raise RuntimeError("Identify the phone first")
        if not os.path.isfile(path):
            raise RuntimeError(f"Loader file not found: {path}")
        self._one_port()
        self.loader = path
        if projid:
            self.opts["projid"] = projid
        else:
            self.opts.pop("projid", None)
        rc, out = self._edl(["printgpt"], loader=path)
        dev, gpt = parse_edl_info(out), parse_gpt(out)
        if "serial" not in dev:
            raise RuntimeError("Re-plug the phone in 9008 and try again")
        self._same_phone(dev)
        if not gpt:
            raise RuntimeError("The phone gave no partition table with that loader (wrong loader or auth needed)")
        self.gpt, self.firehose_owned = gpt, True

    def _same_phone(self, dev: dict) -> None:
        for k, v in self.anchor.items():  # fail closed: a key the anchor has must be present and equal
            if dev.get(k) != v:
                raise RuntimeError("DIFFERENT phone than the one identified")

    def reconfirm(self) -> None:
        try:
            self._one_port()
            if not (self.anchor and self.loader and self.gpt):
                raise RuntimeError("Identify the phone and attach a loader first")
            rc, out = self._edl(["printgpt"], loader=self.loader)
            dev, gpt = parse_edl_info(out), parse_gpt(out)
            if not gpt:
                raise RuntimeError("Phone did not answer - is it still in 9008? Identify again.")
            if "serial" in dev:
                self._same_phone(dev)
                if gpt != self.gpt:
                    raise RuntimeError("The phone's partition table changed since the loader was attached")
            elif not (self.firehose_owned and gpt == self.gpt):
                raise RuntimeError("Re-plug the phone in 9008 and Identify again")
        except Exception:
            self.firehose_owned = False
            raise

    def _need_loader(self) -> str | None:
        if not (self.anchor and self.loader and self.gpt):
            return "Attach a loader first (this is a firehose command)"
        return None

    def _guarded(self, action: str, fn, **kw) -> dict:
        """Run fn() after reconfirm; refusals and mismatches become ok=False results (no engine call ran)."""
        try:
            self.reconfirm()
        except RuntimeError as e:
            return tool_result(action, error=str(e), **kw)
        return fn()

    # ---- dump (read-only)
    def dump(self, labels: list[str]) -> dict:
        err = self._need_loader()
        names = {k[1] for k in self.gpt}
        bad = [l for l in labels if not re.fullmatch(r"[\w.\-]+", l) or l not in names]
        if err or bad or not labels:
            return tool_result("dump", error=err or f"Not on this phone: {', '.join(bad) or '(nothing selected)'}")
        res = {l: "failed" for l in labels}

        def go():
            wd = make_workdir()
            try:
                files = [f"{l}.img" for l in labels]
                rc, out = edl(["r", ",".join(labels), ",".join(files)], self.loader, self.opts, self.log, cwd=wd)
                good = []
                for l, f in zip(labels, files):
                    p = os.path.join(wd, f)
                    sizes = {v for (_, n), v in self.gpt.items() if n == l}
                    if os.path.isfile(p) and os.path.getsize(p) in sizes:  # size must equal the GPT length
                        good.append(l)
                if rc != 0 or EDL_ERROR_RE.search(out) or len(good) != len(labels):
                    return tool_result("dump", rc=rc, labels={l: ("read" if l in good else "failed") for l in labels},
                                       error="Dump incomplete or failed - nothing kept", lines=_fail_lines(out))
                folder = self._unique_dump_dir()  # created, never reused
                for f in files:
                    shutil.move(os.path.join(wd, f), os.path.join(folder, f))
                write_manifest(folder, self.dev, self.platform, None)
                return tool_result("dump", ok=True, rc=rc, labels={l: "read" for l in labels}, folder=folder)
            finally:
                remove_workdir(wd, self.log)
        return self._guarded("dump", go, labels=res)

    def _unique_dump_dir(self) -> str:
        return unique_dump_dir(self.dev.get("serial", "phone"))

    # ---- erase / factory reset (beta)
    def _erase_seq(self, action: str, labels: list[str]) -> dict:
        err = self._need_loader()
        names = {k[1] for k in self.gpt}
        res = {l: "not attempted" for l in labels}
        for l in labels:
            why = erase_refusal(l) or (None if l in names else f"{l} is not on this phone")
            if why:
                return tool_result(action, labels=res, error=f"refused: {why}")
        if err or not labels:
            return tool_result(action, labels=res, error=err or "Nothing selected")
        lines, rc = [], None
        for l in labels:
            try:
                self.reconfirm()
            except RuntimeError as e:
                return tool_result(action, rc=rc, labels=res, error=str(e), lines=lines)
            rc, out = self._edl(["e", l], loader=self.loader)
            if not qc_erase_ok(l, rc, out):
                res[l] = "failed"
                return tool_result(action, rc=rc, labels=res, error=f"Erase of {l} failed - sequence stopped",
                                   lines=_fail_lines(out))
            res[l] = "erased"
            lines.append(f"{l}: erased")
        return tool_result(action, ok=True, rc=rc, labels=res, lines=lines)

    def erase(self, labels: list[str], allow_beta: bool = False) -> dict:
        if not allow_beta:
            raise RuntimeError("Beta tools are off")
        return self._erase_seq("erase", list(labels))

    def factory_reset(self, allow_beta: bool = False) -> dict:
        if not allow_beta:
            raise RuntimeError("Beta tools are off")
        names = {k[1] for k in self.gpt}
        labels = [l for l in ("userdata", "metadata") if l in names]
        if not labels:
            return tool_result("factory_reset", error="Factory reset is not available: no userdata or metadata partition")
        return self._erase_seq("factory_reset", labels)

    # ---- reboot
    def reboot(self, mode: str = "reset") -> dict:
        extra = {"reset": [], "off": ["--resetmode=off"], "edl": ["--resetmode=edl"]}.get(mode)
        if extra is None:
            return tool_result("reboot", error=f"Unknown reboot mode: {mode}")
        err = self._need_loader()
        if err:
            return tool_result("reboot", error=err)

        def go():
            rc, out = self._edl(["reset"] + extra, loader=self.loader)
            ok = rc == 0 and "Reset succeeded." in out and not EDL_RESET_FAIL_RE.search(out)
            if ok:
                self.firehose_owned, self.gpt = False, {}
            return tool_result("reboot", ok=ok, rc=rc, lines=_fail_lines(out, EDL_RESET_FAIL_RE),
                               error=None if ok else "Reboot was not confirmed by the phone")
        return self._guarded("reboot", go)


def new_dir(base: str) -> str:
    """Create and return a NEW folder: base, else base_2, base_3 ... It never reuses an existing folder, so two
    jobs in the same second (fast PC, CI) cannot crash or overwrite each other's backup / dump."""
    os.makedirs(os.path.dirname(base), exist_ok=True)
    path, n = base, 1
    while True:
        try:
            os.makedirs(path)  # atomic: fails if it already exists
            return path
        except FileExistsError:
            n += 1
            path = f"{base}_{n}"


def unique_dump_dir(serial: str) -> str:
    """Creates the folder (see new_dir)."""
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return new_dir(os.path.join(DATA, "dumps", f"{serial}_{stamp}"))
