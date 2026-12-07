#!/usr/bin/env python3
"""IT-Conduit Flash  -  desktop app (pywebview). UI in ui/index.html, engine in core.py.

Only models in models.json show up. A model starts as "testing"; the first real flash that
passes every check marks it "verified" and records the phone's SoC ID on the profile.
"""
from __future__ import annotations

import datetime
import html
import json
import os
import platform
import queue
import re
import shutil
import sys
import tempfile
import threading
import time
import uuid
import webbrowser

import chipdb
import core
import core_mtk
import reports

APP_NAME = "IT-Conduit Flash"
VERSION = "0.7.0"
MODELS_PATH = os.path.join(core.DATA, "models.json")
SETTINGS_PATH = os.path.join(core.DATA, "settings.json")
REPORTS_DIR = os.path.join(core.DATA, "reports")
_lock = threading.Lock()


# ------------------------------------------------------------------ model database
def tool_ok(argv: list[str]) -> bool:
    return bool(shutil.which(argv[0]) or os.path.isfile(argv[0]))


MODELS_WARNING = ""  # shown to the user once by init() when models.json had to be repaired


def _normalize(m: dict) -> dict:
    """Fill defaults so an old or hand-edited entry can never silently lose its protection."""
    m.setdefault("platform", "qualcomm")
    m.setdefault("brand", "")
    m.setdefault("name", "")
    m.setdefault("variants", [])
    m.setdefault("log", [])
    m.setdefault("status", "testing")
    default = core_mtk.SKIP_DEFAULT_MTK if m["platform"] == "mtk" else core.PROTECT_CORE + core.PROTECT_EXTRA
    have = m["protect"] if isinstance(m.get("protect"), list) else []
    m["protect"] = have + [p for p in default if p not in have]  # the platform default can never be dropped
    for k in ("msm_id", "hwcode", "oem_id"):
        if k in m and not re.fullmatch(r"0x[0-9a-fA-F]+", str(m[k])):
            del m[k]  # malformed hex would crash the checks; it is relearned on the next good flash
    return m


def _read_models(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [_normalize(m) for m in json.load(f).get("models", []) if isinstance(m, dict) and m.get("id")]


def load_models() -> list[dict]:
    global MODELS_WARNING
    try:
        return _read_models(MODELS_PATH)
    except FileNotFoundError:
        return []
    except (ValueError, AttributeError, TypeError):
        bad = MODELS_PATH + ".bad"
        os.replace(MODELS_PATH, bad)
        try:
            models = _read_models(MODELS_PATH + ".bak")
            MODELS_WARNING = f"models.json was damaged - restored the previous copy (damaged file kept as {bad})"
        except (OSError, ValueError, AttributeError, TypeError):
            models = []
            MODELS_WARNING = f"models.json was damaged and no backup copy exists - list is empty (damaged file kept as {bad})"
        save_models(models)
        return models


def save_models(models: list[dict]) -> None:
    tmp = MODELS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"models": models}, f, indent=2)
    if os.path.isfile(MODELS_PATH):
        shutil.copy(MODELS_PATH, MODELS_PATH + ".bak")
    os.replace(tmp, MODELS_PATH)  # atomic: a crash never leaves a half-written file


def merge_shipped(bundled_path: str) -> int:
    """Add shipped models whose id is missing from the user's file; never changes or removes an existing entry.
    Saves only when something was added. Returns how many were added."""
    with _lock:
        shipped = _read_models(bundled_path)
        models = load_models()  # a damaged user file takes the .bad / .bak path here
        have = {m["id"] for m in models}
        new = [m for m in shipped if m["id"] not in have]
        if new:
            save_models(models + new)
        return len(new)


# ------------------------------------------------------------------ settings (beta switch, spec D1)
def load_settings() -> dict:
    try:
        with open(SETTINGS_PATH, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}  # absent or unreadable = defaults = beta tools off


def beta_on() -> bool:
    return load_settings().get("beta_tools") is True


def save_settings(d: dict) -> None:
    tmp = SETTINGS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2)
    os.replace(tmp, SETTINGS_PATH)


def _is_windows() -> bool:
    return os.name == "nt"


def _usbdk_path() -> str:
    """UsbDk.sys; a 32-bit process on 64-bit Windows must look under Sysnative (WOW64 redirection)."""
    wow = platform.architecture()[0] == "32bit" and bool(os.environ.get("PROCESSOR_ARCHITEW6432"))
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Sysnative" if wow else "System32", "drivers", "UsbDk.sys")


def slug(brand: str, name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", f"{brand} {name}".lower()).strip("-")


def fw_code(path: str) -> str | None:
    """Model code from the firmware file name, else its folder (MT6765-style chip names are skipped)."""
    return core_mtk._code(path, {})


def _chip_suffix(name: str | None) -> str:
    return f" = {name}" if name else ""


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
            res.append((int(want, 16) == s.dev["hwcode"],
                        f"Chip ID: profile {want} vs phone 0x{s.dev['hwcode']:x}{_chip_suffix(chipdb.mtk_name(s.dev['hwcode']))}"))
        elif "hwcode" in s.dev:
            res.append((True, f"Chip ID 0x{s.dev['hwcode']:x} will be saved to this profile after a good flash"
                              f"{_chip_suffix(chipdb.mtk_name(s.dev['hwcode']))}"))
        return res
    want = model.get("msm_id")
    if want and "msm" in s.dev:
        ok = int(want, 16) == s.dev["msm"]
        res.append((ok, f"SoC ID: profile {want} vs phone 0x{s.dev['msm']:06x}{_chip_suffix(chipdb.qc_name(s.dev['msm']))}"))
    elif "msm" in s.dev:
        res.append((True, f"SoC ID 0x{s.dev['msm']:06x} will be saved to this profile after a good flash"
                          f"{_chip_suffix(chipdb.qc_name(s.dev['msm']))}"))
    if model.get("storage") and s.opts.get("memory") and model["storage"] != s.opts["memory"]:
        res.append((False, f"Storage: profile {model['storage'].upper()} vs firmware {s.opts['memory'].upper()}"))
    return res


# ------------------------------------------------------------------ bridge
class Api:
    def __init__(self):
        self._window = None
        self._q: queue.Queue = queue.Queue()
        self.s = core.Session(log=self._log)
        self.t = None  # tools session (core.ToolsSession / core_mtk.MtkToolsSession); never shares state with self.s
        self.busy = False
        self.passed = False
        self.bound: dict | None = None  # (model, platform, firmware) the green checks were run for
        self._job_lock = threading.Lock()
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
            for attempt in range(3):  # a lost 'idle' event would leave the UI stuck busy
                if not self._window:
                    break
                try:
                    self._window.evaluate_js(f"window.onEvents({json.dumps(batch)})")
                    break
                except Exception as e:  # noqa
                    time.sleep(0.5)
                    if attempt == 2:
                        print(f"[pump] dropped {len(batch)} events: {e}", file=sys.stderr)

    def _job(self, name, fn):
        with self._job_lock:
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

    def _bound_error(self, model_id):
        """Why the green checks do not apply to this request (None = they do)."""
        if not self.passed or not self.bound:
            return "Read the phone first - all checks must be green"
        model = self._model(model_id)
        plat = (model or {}).get("platform", "qualcomm")
        if plat != self.s.platform or model_id != self.bound["model"] or self.s.ofp != self.bound["fw"]:
            return "The checks were run for another model/firmware - Read the phone again"
        return None

    def _dg(self):
        """Downgrade facts of the Read this flash is bound to, for the job report."""
        d = getattr(self.s, "downgrade", None) or {}
        return {"downgrade": d.get("line", ""), "downgrade_risk_accepted": "yes" if d.get("accepted") else "no"}

    # ---- reports (every flash / tool action / refusal leaves one on disk)
    def _ctx(self, model_id=None):
        src = self.t.dev if self.t else self.s.dev
        chip = (chipdb.mtk_name(src["hwcode"]) if "hwcode" in src
                else chipdb.qc_name(src["msm"]) if "msm" in src else None)
        m = self._model(model_id) if model_id else None
        return {"model": f"{m['brand']} {m['name']}" if m else "", "firmware": os.path.basename(self.s.ofp or ""),
                "chip": chip or "", "serial": src.get("serial", ""), "app version": VERSION}

    def _report(self, res, model_id=None):
        try:
            res["report"] = reports.write_report(res, self._ctx(model_id), REPORTS_DIR)
        except OSError as e:
            self._log(f"[warn] could not write the job report: {e}")
        return res

    def _refuse(self, action, err, model_id=None):
        self._report(core.tool_result(action, error=err), model_id)
        return {"ok": False, "error": err}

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
            "warning": MODELS_WARNING,
            "tools": {"edl": tool_ok(core.EDL_ARGV), "ofp": core.FROZEN or os.path.isfile(core.OFP_DECRYPT),
                      "arb": bool(core.ARBEXTRACT), "mtk": tool_ok(core_mtk.MTK_ARGV)},
        }

    def device(self):
        qc = core.detect_edl_port()
        if qc:
            return {"port": qc, "kind": "EDL", "busy": self.busy}
        mtk = core_mtk.detect_mtk_port()
        if not mtk and self.t is not None and hasattr(self.t, "firehose_owned"):
            self.t.firehose_owned = False  # a re-plug was seen: Firehose mode can no longer vouch for the phone
        return {"port": mtk, "kind": "MTK" if mtk else None, "busy": self.busy}

    def pick_firmware(self):
        import webview
        r = self._window.create_file_dialog(webview.OPEN_DIALOG, file_types=("Firmware (*.ofp;*.txt)", "All files (*.*)"))
        return r[0] if r else None

    def cancel(self):
        """Stop a running read-only command (Read phone / backup). Writes are never interrupted."""
        return {"ok": True, "stopped": core.cancel_readonly()}

    def load_firmware(self, path, model_id=None):
        platform = (self._model(model_id) or {}).get("platform", "qualcomm")
        if platform == "qualcomm" and path.lower().endswith(".txt"):
            return {"ok": False, "error": "Scatter files are MediaTek firmware - this model is Qualcomm"}

        def job():
            self.passed, self.bound, self.t = False, None, None
            self.s = self._new_session(platform, self._log)
            self.s.load(path)
            self._emit("firmware", {"path": path, **self.s.fw_info()})
        return self._job("Loading firmware", job)

    def read_phone(self, model_id, arb_risk=False, downgrade_risk=False):
        model = self._model(model_id)
        if not self.s.fwdir:
            return {"ok": False, "error": "Load the firmware first"}
        if (model or {}).get("platform", "qualcomm") != self.s.platform:
            return {"ok": False, "error": "This firmware was loaded for a different phone type - load it again"}

        def job():
            self.passed, self.bound, self.t = False, None, None  # a failed or crashed read must never leave the old green state
            self.s.opts["arb_risk"] = bool(arb_risk)
            self.s.opts["downgrade_risk"] = bool(downgrade_risk)  # separate from the ARB tick, valid for this Read only
            self.s.downgrade = core.downgrade_reset()
            core_ok = self.s.verify()
            extra = model_checks(model, self.s) if model else []
            self.s.checks += extra
            self.passed = core_ok and all(ok for ok, _ in extra)
            self.bound = {"model": model_id, "fw": self.s.ofp} if self.passed else None
            self._emit("checks", {"passed": self.passed, "items": [{"ok": o, "msg": m, "warn": bool(o and m.startswith(("WARNING:", "DOWNGRADE:")))}
                                             for o, m in self.s.checks],
                                  "dev": {k: (hex(v) if isinstance(v, int) and not isinstance(v, bool) else v)
                    for k, v in self.s.dev.items()}})
        return self._job("Reading phone", job)

    def flash(self, model_id, skip, dry, allow_protected=False):
        err = self._bound_error(model_id)
        if err:
            return self._refuse("flash", err, model_id)
        model = self._model(model_id)
        protect = (model or {}).get("protect", core.PROTECT_CORE + core.PROTECT_EXTRA)

        def job():
            self.s.opts["dryrun"] = bool(dry)
            try:
                self.s.reconfirm()
                if self.s.platform == "mtk":          # backup, then (after reconnect) write + reboot
                    ok = self.s.flash(set(skip), bool(allow_protected))
                    bdir = self.s.last_backup
                else:
                    bdir = self.s.backup(protect)      # always - no tick box for this
                    ok = self.s.flash(set(skip), bool(allow_protected))
            except Exception as e:
                if not dry:
                    self._report(core.tool_result("flash", error=str(e), **self._dg()), model_id)
                raise
            finally:
                self.s.opts["dryrun"] = False
            if bdir:
                self._log(f"[backup] {bdir}")
            if not dry:
                self._report(core.tool_result("flash", ok=bool(ok), folder=bdir,
                                              error=None if ok else "Flash had errors - see Console",
                                              **self._dg()), model_id)
            if ok and not dry:
                self.passed, self.bound = False, None  # phone changed: the next flash needs a fresh Read
            self._emit("flashed", {"ok": ok, "dry": bool(dry), "backup": bdir})
            if ok and not dry and model:
                try:
                    self._mark_verified(model_id)
                except Exception as e:  # noqa - the phone is already flashed; don't report that as a failure
                    self._log(f"[warn] flashed, but could not update models.json: {e}")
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
        err = self._bound_error(model_id)
        if err:
            return {"ok": False, "error": err}

        def job():
            self.s.reconfirm()
            made = self.s.backup(model.get("protect", core.PROTECT_CORE))
            self._emit("backups", {"made": made, "list": core.list_backups(self.s.dev.get("serial"))})
        return self._job("Backing up", job)

    def backups(self):
        return core.list_backups(self.s.dev.get("serial") if self.s.dev else None)

    def restore(self, path, parts):
        if not self.passed or not self.bound:
            return self._refuse("restore", "Read the phone first")
        err = core.check_backup_owner(path, self.s.dev, list(parts))
        if err:
            return self._refuse("restore", err)

        def job():
            try:
                self.s.reconfirm(strict_gpt=False)
                ok = self.s.restore(path, parts)
            except Exception as e:
                self._report(core.tool_result("restore", error=str(e)))
                raise
            self._report(core.tool_result("restore", ok=bool(ok), folder=path,
                                          lines=[", ".join(parts)],
                                          error=None if ok else "Restore had errors - see Console"))
            self._emit("restored", {"ok": ok})
        return self._job("Restoring", job)

    # ------------------------------------------------------------ tools (Identify / dump / erase / reset / reboot)
    @staticmethod
    def _scan():
        """(platform, error) from the USB scan, never from the model page (spec AC3)."""
        n_qc, n_mtk = len(core.detect_edl_ports()), len(core_mtk.detect_mtk_ports())
        if n_qc + n_mtk > 1:
            return None, "More than one phone connected - unplug the others"
        if n_qc:
            return "qualcomm", None
        if n_mtk:
            return "mtk", None
        return None, "No phone in 9008 / BROM mode"

    def _tool(self, action, fn, model_id=None, beta=False):
        """Run one tools action. Refusals come back at once (and leave a FAILED report); the engine call runs in
        the job thread, clears the Flash path's green state first, and ends in a 'tool' event + a job report."""
        if beta and not beta_on():
            return self._refuse(action, "Beta tools are off", model_id)
        if self.t is None:
            return self._refuse(action, "Identify the phone first", model_id)
        plat, err = self._scan()
        if err:
            return self._refuse(action, err, model_id)
        if plat != self.t.platform:
            return self._refuse(action, "The connected phone's platform changed - Identify again", model_id)
        mplat = (self._model(model_id) or {}).get("platform", "qualcomm") if model_id else plat
        if mplat != plat:
            return self._refuse(action, f"This phone is {plat}, the model page is {mplat}", model_id)

        def job():
            self.passed, self.bound = False, None  # B1: any Tools use means "Read the phone again" before a flash
            try:
                res = fn()
            except RuntimeError as e:
                res = core.tool_result(action, error=str(e))
            self._emit("tool", self._report(res, model_id))
        return self._job(action, job)

    def identify(self):
        plat, err = self._scan()
        if err:
            return {"ok": False, "error": err}

        def job():
            self.passed, self.bound, self.t = False, None, None
            t = self.t = core.ToolsSession(self._log) if plat == "qualcomm" else core_mtk.MtkToolsSession(self._log)
            res = t.identify()
            if res.get("info"):
                info = res["info"]
                res["suggested"] = [{"id": m["id"], "brand": m["brand"], "name": m["name"], "status": m["status"]}
                                    for m in chipdb.suggest_models({"platform": plat, **info}, load_models())]
            res["platform"] = plat
            self._emit("tool", res)
        return self._job("identify", job)

    def attach_loader(self, path=None, use_firmware=False):
        if self.t is None or self.t.platform != "qualcomm":
            return {"ok": False, "error": "Identify a Qualcomm phone first"}
        projid = None
        if use_firmware:
            path, projid = self.s.loader, self.s.opts.get("projid")  # copies the path string; self.s is never written
        if not path:
            return {"ok": False, "error": "No loader chosen"}

        def go():
            try:
                self.t.attach_loader(path, projid)
            except RuntimeError as e:
                return core.tool_result("attach_loader", error=str(e))
            return core.tool_result("attach_loader", ok=True, lines=[f"Loader attached - {len(self.t.labels())} partitions"])
        return self._tool("attach_loader", go)

    def read_partitions(self):
        if self.t is None or self.t.platform != "mtk":
            return {"ok": False, "error": "Identify a MediaTek phone first"}
        return self._tool("read_partitions", self.t.read_partitions)

    def tool_state(self):
        t = self.t
        if t is None:
            return {"has_t": False, "beta": beta_on()}
        sizes = {n: v for (_, n), v in t.gpt.items()}
        return {"has_t": True, "platform": t.platform, "beta": beta_on(), "anchor": bool(t.anchor),
                "attached": bool(t.gpt) and (t.platform == "mtk" or bool(t.loader)),
                "labels": t.labels(), "sizes": sizes, "erasable": self.erasable_labels()}

    def erasable_labels(self):
        """GPT labels the engine would erase (spec AC6a). The UI lists only these; the engine re-checks every one."""
        return [l for l in self.t.labels() if core.erase_refusal(l) is None] if self.t else []

    def dump(self, labels, model_id=None):
        return self._tool("dump", lambda: self.t.dump(list(labels)), model_id)

    def erase(self, labels, model_id=None):
        return self._tool("erase", lambda: self.t.erase(list(labels), allow_beta=beta_on()), model_id, beta=True)

    def factory_reset(self, model_id=None):
        return self._tool("factory_reset", lambda: self.t.factory_reset(allow_beta=beta_on()), model_id, beta=True)

    def seccfg(self, action, model_id=None):
        if beta_on() and self.t is not None and self.t.platform != "mtk":
            return self._refuse("seccfg", "Bootloader lock/unlock is for MediaTek phones", model_id)
        return self._tool("seccfg", lambda: self.t.seccfg(action, allow_beta=beta_on()), model_id, beta=True)

    def reboot(self, mode="reset", model_id=None):
        return self._tool("reboot", lambda: self.t.reboot(mode), model_id)

    def pick_loader(self):
        import webview
        r = self._window.create_file_dialog(webview.OPEN_DIALOG, file_types=("Loader (*.elf;*.mbn;*.melf;*.bin)", "All files (*.*)"))
        return r[0] if r else None

    # ------------------------------------------------------------ settings, history, doctor
    def settings(self):
        return {"beta_tools": beta_on()}

    def set_beta(self, on):
        d = load_settings()
        d["beta_tools"] = bool(on)
        save_settings(d)
        return {"ok": True, "beta_tools": d["beta_tools"]}

    def history(self):
        out = []
        try:
            names = os.listdir(REPORTS_DIR)
        except OSError:
            return out
        for n in names:
            p = os.path.join(REPORTS_DIR, n)
            if not n.lower().endswith(".html") or not os.path.isfile(p):
                continue
            try:
                with open(p, encoding="utf-8") as f:
                    head = f.read(2000)
                dg = re.search(r"<p class='dg'>(.*?)</p>", head, re.S)
                out.append({"name": n, "path": p, "mtime": os.path.getmtime(p), "ok": "class='s ok'" in head,
                            "downgrade": html.unescape(dg.group(1)) if dg else None})
            except OSError:
                continue
        return sorted(out, key=lambda r: r["mtime"], reverse=True)

    @staticmethod
    def _open(path):
        if hasattr(os, "startfile"):
            os.startfile(path)  # noqa - Windows only
        else:
            webbrowser.open("file://" + path)

    def open_report(self, path):
        real, root = os.path.realpath(path), os.path.realpath(REPORTS_DIR)
        if os.path.dirname(real) != root or not real.lower().endswith(".html") or not os.path.isfile(real):
            return {"ok": False, "error": "Not a report file"}
        self._open(real)
        return {"ok": True}

    def open_folder(self, kind):
        if kind not in ("reports", "dumps", "backups"):
            return {"ok": False, "error": "Unknown folder"}
        d = os.path.join(core.DATA, kind)
        os.makedirs(d, exist_ok=True)
        self._open(d)
        return {"ok": True}

    def doctor(self):
        """Health check rows. Never runs an engine command and never writes outside a temp file in the data folder."""
        rows = []

        def add(name, state, detail):
            rows.append({"name": name, "state": state, "detail": detail})

        def guard(name, fn):
            try:
                fn()
            except Exception as e:  # noqa - one broken check must not hide the others
                add(name, "red", f"check failed: {e}")

        for name, ok, need in (("edl engine", tool_ok(core.EDL_ARGV), True), ("mtkclient engine", tool_ok(core_mtk.MTK_ARGV), True),
                               ("ofp decrypt", bool(core.FROZEN or os.path.isfile(core.OFP_DECRYPT)), True),
                               ("arbextract", bool(core.ARBEXTRACT), False)):
            add(name, "green" if ok else ("red" if need else "amber"), "found" if ok else "not found")

        def disk():
            os.makedirs(core.DATA, exist_ok=True)
            try:
                with tempfile.NamedTemporaryFile(dir=core.DATA):
                    pass
                add("Data folder", "green", f"{core.DATA} is writable")
            except OSError as e:
                add("Data folder", "red", f"{core.DATA} is NOT writable: {e}")
            free = shutil.disk_usage(core.DATA).free / 2**30
            add("Free space", "green" if free >= 5 else "amber", f"{free:.1f} GB free on the data drive")
        guard("Data folder", disk)

        def devices():
            qc, mtk = core.detect_edl_ports(), core_mtk.detect_mtk_ports()
            for d in qc:
                add("Qualcomm device", "green", f"VID:PID 05C6:9008 (EDL) - {d}")
            for d in mtk:
                da = d["pid"] == 0x2001
                add("MediaTek device", "amber" if da else "green",
                    f"VID:PID 0E8D:{d['pid']:04X} - {d['desc']}" + (" - in DA mode, unplug and re-enter BROM" if da else ""))
            if not qc and not mtk:
                add("Phone", "n/a", "No Qualcomm / MediaTek phone connected")
        guard("Phone", devices)

        if not _is_windows():
            add("UsbDk driver", "n/a", "Windows only")
            add("QDLoader / MTK driver", "n/a", "Windows only")
        else:
            def usbdk():
                p = _usbdk_path()
                add("UsbDk driver", "green" if os.path.exists(p) else "red", p + (" found" if os.path.exists(p) else " missing"))
            guard("UsbDk driver", usbdk)

            def drv():
                from serial.tools import list_ports
                seen = [p.description for p in list_ports.comports() if re.search(r"QDLoader|MediaTek|MTK", p.description or "", re.I)]
                add("QDLoader / MTK driver", "green" if seen else "n/a", ", ".join(seen) or "no phone connected to show it")
            guard("QDLoader / MTK driver", drv)
        return rows

    def save_model(self, data):
        brand, name = data.get("brand", "").strip(), data.get("name", "").strip()
        if not brand or not name:
            return {"ok": False, "error": "Brand and model name are required"}
        with _lock:
            models = load_models()
            mid = data.get("id") or slug(brand, name) or uuid.uuid4().hex[:8]
            old = next((m for m in models if m["id"] == mid), None)
            if old and not data.get("id"):
                return {"ok": False, "error": f"{old['brand']} {old['name']} is already on the list - edit it instead"}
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
            same = bool(self.bound) and self.bound["model"] == mid and self.s.platform == entry["platform"]
            if data.get("use_phone") and same:  # only the phone these checks were run for, and only into empty fields
                if "hwcode" in self.s.dev and not entry.get("hwcode"):
                    entry["hwcode"] = f"0x{self.s.dev['hwcode']:x}"
                if "msm" in self.s.dev and not entry.get("msm_id"):
                    entry["msm_id"] = f"0x{self.s.dev['msm']:06x}"
                    entry["oem_id"] = f"0x{self.s.dev.get('oem', 0):04x}"
            if self.s.fwdir and same and not entry.get("storage"):
                entry["storage"] = self.s.opts.get("memory")
            if not old:
                models.append(entry)
            models.sort(key=lambda m: (m.get("brand", "").lower(), m.get("name", "").lower()))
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
