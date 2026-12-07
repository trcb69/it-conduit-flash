# IT-Conduit Flash · By TRCB

Free bench flasher for Qualcomm and MediaTek phones. It runs on open-source engines: bkerler/edl (Qualcomm), bkerler/mtkclient (MediaTek), bkerler/oppo_decrypt and koaaN/arbextract.
Only models we have tested on the bench show up in the app.

## Run
1. Install Python 3.10+ and Git.
2. `pip install -r requirements.txt`
3. Install the EDL engine: `git clone https://github.com/bkerler/edl` → `cd edl` → `pip install .`
4. Install the OFP decrypter: `git clone https://github.com/bkerler/oppo_decrypt tools/oppo_decrypt` → `pip install -r tools/oppo_decrypt/requirements.txt`
5. Optional: put `arbextract-x86_64-windows.exe` in `tools/`.
6. For MediaTek, install mtkclient: `git clone https://github.com/bkerler/mtkclient` → `cd mtkclient` → `pip install .` (this gives the `mtk` command).
   - Then install **UsbDk** (64-bit .msi from github.com/daynix/UsbDk/releases) and the normal MediaTek USB port driver.
7. Double-click **Start IT-Conduit Flash.bat**.

Keep the normal Qualcomm QDLoader 9008 driver. The app uses the COM port, so UnlockTool keeps working.

## Flow
Pick a model on the left (search with Ctrl+K) → **Flash** tab →
1. **Choose .ofp**
2. **Read phone**. Every check must be green.
3. **Flash**. Before writing anything, it backs up persist, modemst1, modemst2, fsg, fsc and ocdt to `backups/`.

If a write fails, the phone is left in EDL so you can flash it again.

## MediaTek flow
1. Pick an MTK model, then **Choose .ofp / scatter**. You can pick an Oppo/Realme MTK `.ofp`, or the `MTxxxx_Android_scatter.txt` inside any SP Flash Tool firmware folder (Infinix, Tecno, Xiaomi and so on).
2. Press **Read phone**. Then power the phone off, hold Vol+ and Vol− (on some phones only Vol−) and plug in the USB.
3. Press **Flash**. Then reconnect the phone the same way. One connection does the backup, the flash and the reboot.
   - If a different phone is plugged in at this step, the run stops before anything is written.

These are off by default: nvram, nvdata, nvcfg, protect1, protect2, proinfo, persist, seccfg (IMEI and calibration), plus **preloader**.
If the phone needs SLA/DAA auth (patched BROM, mostly newer Dimensity chips), the app says so and you use UnlockTool for that phone.

## Adding a phone (how the list grows)
1. Put the new phone on the bench, then click **＋ Add model** (top right). Pick **Qualcomm** or **MediaTek**, then enter the brand, model, variant codes from the back of the phone, chipset and how to enter EDL or BROM. It saves as **Testing**.
2. Load its firmware and press **Read phone**. You can then edit the profile and tick *Save SoC / OEM ID from the phone*.
3. The first good flash (not a dry run) marks the model **Verified**, learns its SoC ID and adds a line to its bench log.
4. From then on, that SoC ID and the variant list block wrong firmware for that model.

All models live in `models.json`. Copy that file to share the list with another PC.

## Tests (offline, fake phone)
`python tests/test_safeofp.py` · `python tests/test_a3s.py` · `python tests/test_app.py` · `python tests/test_mtk.py`
Run each file on its own. They need `pyserial` and `pyusb`; GitHub runs all four before every build.

## Build the .exe + installer (Windows)
**Option A: on any Windows 10/11 PC**
1. Install Python 3.12 (64-bit), Git and the Visual Studio C++ Build Tools (edl's `pylzma` has no Windows wheel and is compiled during the build). You also need internet access: the build clones three engine repos and downloads UsbDk, arbextract and WebView2. NSIS is installed with choco or winget if it is missing.
2. Put the driver folders in `build_win\drivers\qualcomm` and `build_win\drivers\mediatek` (see `README.txt` there). The `.inf` must sit directly in that folder.
3. Double-click `build_win\build.bat`.
4. You get `ITConduitFlash-Setup-<version>.exe` (version 0.5.0 is read from `app.py`). Any failing step stops the build, including the engine smoke test.

The engines are pinned to exact commits at the top of `build_win\build.ps1` (edl, mtkclient, oppo_decrypt), and UsbDk and arbextract are checked against a SHA-256. To update an engine, change its SHA there, rebuild and bench-test. The WebView2 bootstrapper and the pip packages are not pinned.

**Option B: GitHub builds it for free.** Push this folder to a private repo. Then either:
- press *Actions → Build Windows installer → Run workflow*, or
- push a tag like `v0.5.0`.

The workflow has three jobs: **test** (the four offline tests on Ubuntu, plus a check that the tag equals `v` + `VERSION` in `app.py`), **build** (Windows; runs only if the tests pass) and **release** (tags only). The setup .exe and its `.sha256` file appear under the run's artifacts. On a tag, both are also attached to the Release. Check a download with `certutil -hashfile ITConduitFlash-Setup-<version>.exe SHA256`.
A GitHub build ships no Qualcomm/MediaTek driver unless you commit the driver folders (keep the repo private if you do); WebView2 and UsbDk are still included.

**To cut a release** (you do this, not the build):
1. Set `VERSION` in `app.py`, commit, and push.
2. `git tag v<version>` (same number) and `git push origin v<version>`.
3. Wait for the green run, then check the Release has the installer and the `.sha256`.

**What the setup installs** (each item can be unticked, like UnlockTool's setup):
- IT-Conduit Flash: the app plus all engines inside it. No Python is needed on the shop PC.
- Microsoft Edge WebView2: only if the PC doesn't have it already.
- Qualcomm HS-USB QDLoader 9008 driver, from `drivers\qualcomm`.
- MediaTek USB VCOM driver, from `drivers\mediatek`.
- UsbDk 1.0.22: lets mtkclient reach MediaTek BROM without replacing the normal driver.
- arbextract: for the anti-rollback (ARB) check. If it is missing or its output cannot be read, the check passes with "not checked" (core.py), so do not flash an older build blind.

Uninstalling leaves the drivers in place, since UnlockTool uses them too. It also keeps your models and backups in `Documents\IT-Conduit Flash`.
