"""IT-Conduit Flash - chip database (read-only data from bkerler/edl and bkerler/mtkclient, GPL-3.0 projects).

Public API
  qc_name(msm: int) -> str | None       Qualcomm SoC name for an MSM_ID (exact, then low byte forced to 0xE1)
  qc_vendor(oem: int) -> str | None     Qualcomm OEM_ID -> vendor name (exact lookup)
  mtk_name(hwcode: int) -> str | None   MediaTek hw code -> chip name (exact lookup)
  suggest_models(info: dict, models: list[dict]) -> list[dict]
                                        profiles matching an identified phone: info = {"platform", "msm", "oem",
                                        "hwcode"}; msm/hwcode must match, oem must match when the profile sets it
"""
from __future__ import annotations

import functools
import json
import os
import sys

_BASE = getattr(sys, "_MEIPASS", None) or os.path.dirname(os.path.abspath(__file__))


@functools.lru_cache(maxsize=None)
def _load(name: str) -> dict:
    with open(os.path.join(_BASE, "data", name), encoding="utf-8") as f:
        return json.load(f)


def qc_name(msm: int) -> str | None:
    table = _load("chips_qc.json")["msm_id"]
    for key in (f"0x{msm:06x}", f"0x{(msm & 0xFFFF00) | 0xE1:06x}"):
        if key in table:
            return table[key]
    return None


def qc_vendor(oem: int) -> str | None:
    return _load("chips_qc.json")["oem_id"].get(f"0x{oem:04x}")


def mtk_name(hwcode: int) -> str | None:
    c = _load("chips_mtk.json")["chips"].get(f"0x{hwcode:04x}")
    return c["name"] if c else None


def _hex(v) -> int | None:
    try:
        return int(str(v), 16)
    except (TypeError, ValueError):
        return None


def suggest_models(info: dict, models: list[dict]) -> list[dict]:
    out = []
    for m in models:
        if m.get("platform", "qualcomm") != info.get("platform"):
            continue
        if info["platform"] == "mtk":
            want = _hex(m.get("hwcode"))
            if want is None or want != info.get("hwcode"):
                continue
        else:
            want, got = _hex(m.get("msm_id")), info.get("msm")
            if want is None or got is None or (want & 0xFFFF00) != (got & 0xFFFF00):
                continue
            oem = _hex(m.get("oem_id"))
            if oem is not None and oem != info.get("oem"):
                continue
        out.append(m)
    return out
