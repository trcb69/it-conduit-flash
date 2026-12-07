"""ITConduitFlash.exe entry point (windowed).

Sets up the user's data folder (Documents\\IT-Conduit Flash) the first time it runs.
That folder holds models.json, backups\\ and edl_config.json. Program Files is read-only for normal users.
"""
import os
import shutil
import sys


def _local() -> str:
    return os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "IT-Conduit Flash")


def data_dir() -> str:
    """Documents\\IT-Conduit Flash, remembered in LOCALAPPDATA so a later Documents change never orphans backups."""
    mem = os.path.join(_local(), "datadir.txt")
    try:
        with open(mem, encoding="utf-8") as f:
            d = f.read().strip()
        if d and os.path.isdir(d):
            return d
    except OSError:
        pass
    base = os.path.join(os.path.expanduser("~"), "Documents")
    if not os.path.isdir(base):
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    d = os.path.join(base, "IT-Conduit Flash")
    os.makedirs(os.path.join(d, "backups"), exist_ok=True)
    try:
        os.makedirs(_local(), exist_ok=True)
        with open(mem, "w", encoding="utf-8") as f:
            f.write(d)
    except OSError:
        pass
    return d


def report_crash(text: str) -> None:
    """Windowed exe: show the failure instead of vanishing, and keep a log."""
    try:
        os.makedirs(_local(), exist_ok=True)
        with open(os.path.join(_local(), "crash.log"), "a", encoding="utf-8") as f:
            f.write(text + "\n")
    except OSError:
        pass
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, text[-900:] + "\n\n(also saved to crash.log)", "IT-Conduit Flash", 0x10)
    except Exception:  # not Windows
        print(text, file=sys.stderr)


def main():
    d = os.environ.get("CONDUIT_DATA") or data_dir()
    os.environ["CONDUIT_DATA"] = d
    bundled = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "models.json")
    if not os.path.isfile(os.path.join(d, "models.json")) and os.path.isfile(bundled):
        shutil.copy(bundled, d)  # first run: start with the shipped tested-model list
    os.chdir(d)
    import app  # after CONDUIT_DATA is set: core reads it at import
    app.main()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        report_crash(traceback.format_exc())
        sys.exit(1)
