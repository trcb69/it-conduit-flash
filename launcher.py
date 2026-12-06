"""ITConduitFlash.exe entry point (windowed).

Sets up the user's data folder (Documents\\IT-Conduit Flash) the first time it runs.
That folder holds models.json, backups\\ and edl_config.json. Program Files is read-only for normal users.
"""
import os
import shutil
import sys


def data_dir() -> str:
    base = os.path.join(os.path.expanduser("~"), "Documents")
    if not os.path.isdir(base):
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    d = os.path.join(base, "IT-Conduit Flash")
    os.makedirs(os.path.join(d, "backups"), exist_ok=True)
    return d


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
    main()
