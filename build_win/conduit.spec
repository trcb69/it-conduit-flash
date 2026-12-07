# PyInstaller spec - builds dist/ITConduitFlash/ with two programs sharing one runtime:
#   ITConduitFlash.exe  (windowed app)     conduit-engine.exe  (console engines, started hidden by the app)
# Run from the repo root:  pyinstaller build_win/conduit.spec --noconfirm
import os, sys
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
VENDOR = os.path.join(SPECPATH, "vendor")          # mtk_cli.py + ofp_*_decrypt.py, copied by build.ps1
WIN = sys.platform == "win32"
ICON = os.path.join(SPECPATH, "conduit.ico")

datas, binaries, hidden = [], [], []
for pkg in ("edlclient", "mtkclient", "webview", "keystone", "capstone"):
    d, b, h = collect_all(pkg)
    datas += d; binaries += b; hidden += h
hidden += collect_submodules("serial") + collect_submodules("usb")
if WIN:
    hidden += ["clr_loader", "pythonnet", "webview.platforms.edgechromium", "webview.platforms.winforms"]
# ui/ carries ui/fonts/ (fonts.css + woff2 + OFL texts). data/ carries chips_qc.json / chips_mtk.json for chipdb.py.
# A missing folder fails the build here instead of shipping an app that cannot name chips or load its fonts.
for need in (os.path.join("ui", "fonts", "fonts.css"), os.path.join("data", "chips_qc.json"),
             os.path.join("data", "chips_mtk.json")):
    if not os.path.isfile(os.path.join(ROOT, need)):
        raise SystemExit(f"conduit.spec: {need} is missing - it must be bundled")
datas += [(os.path.join(ROOT, "ui"), "ui"), (os.path.join(ROOT, "data"), "data"),
          (os.path.join(ROOT, "models.json"), ".")]

EXCLUDE = ["PySide6", "shiboken6", "tkinter", "matplotlib", "IPython", "pytest", "mtkclient.gui"]

app = Analysis([os.path.join(ROOT, "launcher.py")], pathex=[ROOT], datas=datas, binaries=binaries,
               hiddenimports=hidden + ["app", "core", "core_mtk", "chipdb", "reports"], excludes=EXCLUDE)
eng = Analysis([os.path.join(ROOT, "engine.py")], pathex=[ROOT, VENDOR], datas=[], binaries=[],
               hiddenimports=["mtk_cli", "ofp_qc_decrypt", "ofp_mtk_decrypt", "edlclient.edl"]
               + collect_submodules("edlclient") + collect_submodules("mtkclient.Library"), excludes=EXCLUDE)

app_pyz = PYZ(app.pure)
eng_pyz = PYZ(eng.pure)
app_exe = EXE(app_pyz, app.scripts, [], exclude_binaries=True, name="ITConduitFlash", console=False,
              icon=ICON if os.path.isfile(ICON) else None, version=None, upx=False)
eng_exe = EXE(eng_pyz, eng.scripts, [], exclude_binaries=True, name="conduit-engine", console=True,
              icon=ICON if os.path.isfile(ICON) else None, upx=False)
COLLECT(app_exe, app.binaries, app.datas, eng_exe, eng.binaries, eng.datas,
        name="ITConduitFlash", upx=False)
