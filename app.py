#!/usr/bin/env python3
"""IT-Conduit Flash  -  desktop app (pywebview). UI in ui/index.html, engine in core.py.

Only models in models.json show up. A model starts as "testing"; the first real flash that
passes every check marks it "verified" and records the phone's SoC ID on the profile.
"""
from __future__ import annotations

import datetime
import json
import os
import queue
import re
import shutil
import sys
import threading
import time

import core
import core_mtk

APP_NAME = "IT-Conduit Flash"
VERSION = "0.4.0"
MODELS_PATH = os.path.join(core.DATA, "models.json")
_lock = threading.Lock()


# ------------------------------------------------------------------ model database
def tool_ok(argv: list[str]) -> bool:
    return bool(shutil.which(argv[0]) or os.path.isfile(argv[0]))


def load_models() -> list[dict]:
    try:
        with open(MODELS_PATH, encoding="utf-8") as f:
            return json.load(f).get("models", [])
    except FileNotFoundError:
        return []


def save_models(models: list[dict]) -> None:
    tmp = MODELS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"models": models}, f, indent=2)
    os.replace(tmp, MODELS_PATH)  # atomic: a crash never leaves a half-written file


def slug(brand: str, name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", f"{brand} {name}".lower()).strip("-")


def fw_code(path: str) -> str | None:
    """Model code from the firmware file name, else its folder (MT6765-style chip names are skipped)."""
    return core_mtk._code(path, {})


def model_checks(model: dict, s: core.Session) -> list[tuple[bool, str]]:
    """Checks that come from OUR tested profile, on top of the firmware-vs-phone checks."""
    res: list[tuple[bool, str]] = []
    code = fw_code(s.ofp or "")
    variants = [v.upper() for v in model.get("variants", [])]
    if code and variants:
        res.append((code in variants, f"Firmware code {code} " + ("is in" if code in variants else "is NOT in")
                    + f" this profile ({', '.join(variants)})"))
    elif not code:
        res.append((True, "Firmware file name has no model code - make sure it is the right variant"))
    if s.platform == "mtk":
        want = model.get("hwcode")
        if want and "hwcode" in s.dev:
            res.append((int(want, 16) == s.dev["hwcode"], f"Chip ID: profile {want} vs phone 0x{s.dev['hwcode']:x}"))
        elif "hwcode" in s.dev:
            res.append((True, f"Chip ID 0x{s.dev['hwcode']:x} will be saved to this profile after a good flash"))
        return res
    want = model.get("msm_id")
    if want and "msm" in s.dev:
        ok = int(want, 16) == s.dev["msm"]
        res.append((ok, f"SoC ID: profile {want} vs phone 0x{s.dev['msm']:06x}"))
    elif "msm" in s.dev:
        res.append((True, f"SoC ID 0x{s.dev['msm']:06x} will be saved to this profile after a good flash"))
    if model.get("storage") and s.opts.get("memory") and model["storage"] != s.opts["memory"]:
        res.append((False, f"Storage: profile {model['storage'].upper()} vs firmware {s.opts['memory'].upper()}"))
    return res


# ------------------------------------------------------------------ bridge
class Api:
    def __init__(self):
        self._window = None
        self._q: queue.Queue = queue.Queue()
        self.s = core.Session(log=self._log)
        self.busy = False
        self.passed = False
        threading.Thread(target=self._pump, daemon=True).start()

    # events -> UI, batched every 80 ms so a chatty edl run doesn't freeze the window
    def _emit(self, kind, data=None):
        self._q.put((kind, data))

    def _log(self, line):
        self._emit("log", line)
        m = re.search(r"programming (\S+\.(?:img|bin|mbn|elf))", line)
        if m:
            self._emit("step", os.path.basename(m.group(1)))

    def _pump(self):
        while True:
            batch = [self._q.get()]
            time.sleep(0.08)
            while not self._q.empty():
                batch.append(self._q.get_nowait())
            if self._window:
                try:
                    self._window.evaluate_js(f"window.onEvents({json.dumps(batch)})")
                except Exception:
                    pass

    def _job(self, name, fn):
        if self.busy:
            return {"ok": False, "error": "Busy - wait for the current job"}
        self.busy = True
        self._emit("busy", name)

        def run():
            try:
                fn()
            except Exception as e:  # noqa
                self._emit("error", str(e))
                self._log(f"[error] {e}")
            finally:
                self.busy = False
                self._emit("idle", name)
        threading.Thread(target=run, daemon=True).start()
        return {"ok": True}

    def _model(self, model_id):
        return next((m for m in load_models() if m["id"] == model_id), None)

    @staticmethod
    def _new_session(platform, log):
        if platform == "mtk":
            return core_mtk.MtkSession(log=log)
        s = core.Session(log=log)
        s.opts["serial"] = os.name == "nt"
        return s

    # ---- called from JS
    def init(self):
        return {
            "app": APP_NAME, "version": VERSION, "models": load_models(),
            "tools": {"edl": tool_ok(core.EDL_ARGV), "ofp": core.FROZEN or os.path.isfile(core.OFP_DECRYPT),
                      "arb": bool(core.ARBEXTRACT), "mtk": tool_ok(core_mtk.MTK_ARGV)},
        }

    def device(self):
        qc = core.detect_edl_port()
        if qc:
            return {"port": qc, "kind": "EDL", "busy": self.busy}
        mtk = core_mtk.detect_mtk_port()
        return {"port": mtk, "kind": "MTK" if mtk else None, "busy": self.busy}

    def pick_firmware(self):
        import webview
        r = self._window.create_file_dialog(webview.OPEN_DIALOG, file_types=("Firmware (*.ofp;*.txt)", "All files (*.*)"))
        return r[0] if r else None

    def load_firmware(self, path, model_id=None):
        self.passed = False
        platform = (self._model(model_id) or {}).get("platform", "qualcomm")
        if platform == "qualcomm" and path.lower().endswith(".txt"):
            return {"ok": False, "error": "Scatter files are MediaTek firmware - this model is Qualcomm"}

        def job():
            self.s = self._new_session(platform, self._log)
            self.s.load(path)
            self._emit("firmware", {"path": path, **self.s.fw_info()})
        return self._job("Loading firmware", job)

    def read_phone(self, model_id):
        model = self._model(model_id)
        if not self.s.fwdir:
            return {"ok": False, "error": "Load the firmware first"}

        def job():
            core_ok = self.s.verify()
            extra = model_checks(model, self.s) if model else []
            self.s.checks += extra
            self.passed = core_ok and all(ok for ok, _ in extra)
            self._emit("checks", {"passed": self.passed, "items": [{"ok": o, "msg": m} for o, m in self.s.checks],
                                  "dev": {k: (hex(v) if isinstance(v, int) and not isinstance(v, bool) else v)
                    for k, v in self.s.dev.items()}})
        return self._job("Reading phone", job)

    def flash(self, model_id, skip, dry):
        if not self.passed:
            return {"ok": False, "error": "Read the phone first - all checks must be green"}
        model = self._model(model_id)
        protect = (model or {}).get("protect", core.PROTECT_CORE + core.PROTECT_EXTRA)

        def job():
            self.s.opts["dryrun"] = bool(dry)
            if self.s.platform == "mtk":          # backup + write + reboot in one BROM handshake
                ok = self.s.flash(set(skip))
                bdir = self.s.last_backup
            else:
                bdir = self.s.backup(protect)      # always - no tick box for this
                ok = self.s.flash(set(skip))
            if bdir:
                self._log(f"[backup] {bdir}")
            if ok and not dry and model:
                self._mark_verified(model_id)
            self._emit("flashed", {"ok": ok, "dry": bool(dry), "backup": bdir})
        return self._job("Dry run" if dry else "Flashing", job)

    def _mark_verified(self, model_id):
        with _lock:
            models = load_models()
            for m in models:
                if m["id"] == model_id:
                    m["status"] = "verified"
                    if not m.get("msm_id") and "msm" in self.s.dev:
                        m["msm_id"] = f"0x{self.s.dev['msm']:06x}"
                    if not m.get("hwcode") and "hwcode" in self.s.dev:
                        m["hwcode"] = f"0x{self.s.dev['hwcode']:x}"
                    m.setdefault("log", []).append({
                        "date": datetime.date.today().isoformat(),
                        "firmware": os.path.basename(self.s.ofp or ""),
                        "serial": self.s.dev.get("serial", ""), "result": "ok"})
            save_models(models)
        self._emit("models", load_models())

    def backup_now(self, model_id):
        model = self._model(model_id) or {}
        if not self.passed:
            return {"ok": False, "error": "Read the phone first"}
        return self._job("Backing up", lambda: self._emit(
            "backups", {"made": self.s.backup(model.get("protect", core.PROTECT_CORE)),
                        "list": core.list_backups(self.s.dev.get("serial"))}))

    def backups(self):
        return core.list_backups(self.s.dev.get("serial") if self.s.dev else None)

    def restore(self, path, parts):
        if not self.passed:
            return {"ok": False, "error": "Read the phone first"}
        serial = self.s.dev.get("serial")
        if serial and not os.path.basename(path).startswith(serial + "_"):
            return {"ok": False, "error": "That backup is from a different phone - IMEI must not be cloned"}
        return self._job("Restoring", lambda: self._emit("restored", {"ok": self.s.restore(path, parts)}))

    def save_model(self, data):
        brand, name = data.get("brand", "").strip(), data.get("name", "").strip()
        if not brand or not name:
            return {"ok": False, "error": "Brand and model name are required"}
        with _lock:
            models = load_models()
            mid = data.get("id") or slug(brand, name)
            old = next((m for m in models if m["id"] == mid), None)
            platform = "mtk" if data.get("platform") == "mtk" else "qualcomm"
            entry = old or {"id": mid, "status": "testing", "log": [], "platform": platform,
                            "protect": core_mtk.SKIP_DEFAULT_MTK if platform == "mtk"
                            else core.PROTECT_CORE + core.PROTECT_EXTRA}
            entry.update({
                "brand": brand, "name": name,
                "variants": [v.strip().upper() for v in re.split(r"[,\s]+", data.get("variants", "")) if v.strip()],
                "chipset": data.get("chipset", "").strip(), "edl_entry": data.get("edl_entry", "").strip(),
                "notes": data.get("notes", "").strip(),
            })
            if data.get("use_phone") and "hwcode" in self.s.dev:
                entry["hwcode"] = f"0x{self.s.dev['hwcode']:x}"
            if data.get("use_phone") and "msm" in self.s.dev:
                entry["msm_id"] = f"0x{self.s.dev['msm']:06x}"
                entry["oem_id"] = f"0x{self.s.dev.get('oem', 0):04x}"
            if self.s.fwdir and not entry.get("storage"):
                entry["storage"] = self.s.opts.get("memory")
            if not old:
                models.append(entry)
            models.sort(key=lambda m: (m["brand"].lower(), m["name"].lower()))
            save_models(models)
        return {"ok": True, "models": load_models(), "id": mid}


def main():
    import webview
    api = Api()
    here = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))  # bundled files live in _MEIPASS
    win = webview.create_window(APP_NAME, os.path.join(here, "ui", "index.html"), js_api=api,
                                width=1220, height=800, min_size=(1000, 660), background_color="#141210")
    api._window = win
    webview.start()


if __name__ == "__main__":
    main()
