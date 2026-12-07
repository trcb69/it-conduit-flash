# IT-Conduit Flash 0.7.0 · By TRCB

Free bench flasher for Qualcomm and MediaTek phones. It runs on open-source engines: bkerler/edl (Qualcomm), bkerler/mtkclient (MediaTek), bkerler/oppo_decrypt and koaaN/arbextract.
The model list ships with 54 phones: the Oppo A3s (status Testing - no recorded bench flash yet) plus 53 profiles built from open-source data (including 12 Xiaomi phones from edl's Xiaomi list). Those 53 are marked **Untested** until someone flashes one on the bench.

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

## What is new in 0.7
- **Downgrade check** on **Read phone** (Qualcomm and MediaTek): compares the firmware with the phone on two markers, the boot image security patch level (month and year) and the AVB rollback index in vbmeta. Both come from the first 4096 bytes of `boot*` and `vbmeta*`, which are read from the phone (a read only; nothing is written) and compared with the firmware's own images.
  - **Green**: the firmware is the same or newer on both markers.
  - **Amber** (never blocks, never claims safety): something could not be read or compared (sparse or unreadable image, a slot with an unrecognised header, a failed read, different rollback index locations). The line says what, and to flash the same or a newer build only.
  - **Red** (blocks): the firmware is older than the phone on either marker. Tick **I accept the downgrade risk** before **Read phone** to go on. The tick is separate from the ARB tick, counts for that one Read only, and the report and History record it.
  - Green compares image with image; the phone's stored rollback index can be higher than its current image, so green is not a guarantee. A Cancel during the header reads stops them and the check asks you to Read again.
- **Xiaomi**: 12 phones that edl's own Xiaomi EDL-auth module names are listed (untested; Tools only, because Flash needs an `.ofp` and Xiaomi does not ship one). edl applies Xiaomi EDL auth by itself with two built-in signatures; a phone that needs more stops at "Error on EDL Authentification", and Read now says so instead of showing the Oplus message. Nothing is read or written in that case.
- Not supported: Samsung Exynos / Download-mode (Odin/Heimdall) phones and Unisoc - no reliable open-source engine (Heimdall is unreliable on 2019+ Galaxy phones). MediaTek-based Samsung devices are listed as untested via mtkclient.

## What is new in 0.6
- **Identify phone** (top bar): works with no firmware loaded. It reads the chip, vendor, serial and secure-boot flags from a phone in 9008 (Qualcomm) or BROM (MediaTek) mode and suggests matching models. It never writes. After a Qualcomm Identify, re-plug the phone before the next step.
- **Tools tab** on each model page: read/dump partitions and reboot (reboot to normal, power off, or to EDL; on MediaTek, reboot or boot to fastboot). Dumps go to `Documents\IT-Conduit Flash\dumps` with a manifest of sizes and SHA-256 hashes. `userdata` is not ticked by default.
  - Qualcomm dump and reboot need a loader: the one from the loaded firmware, or a file you choose (`.elf`, `.mbn`, `.melf`, `.bin`). **Reboot needs a loader attached first**, and the Reboot buttons stay disabled until one is. Loaders are never downloaded.
  - Tools work on their own session. Using any tool clears the green checks on the Flash tab, so you must **Read phone** again before flashing.
- **Beta tools** (erase, factory reset, MediaTek bootloader unlock/lock) are built and tested against a fake phone but not yet on a real one. They are behind a **Settings** switch that is off by default.
- **Reports and History**: every flash and every tool run, including refused ones, writes an HTML report showing exactly `OK` or `FAILED`. The History view lists them newest first and opens them or their folder.
- **Doctor**: a health check of the engines, the data folder, free disk space, connected 9008/BROM devices and, on Windows, UsbDk and the USB drivers. It never runs an engine command.
- **Models**: status chips *All / Verified / Testing / Untested*. Untested behaves exactly like Testing (every check runs); the first good flash marks it Verified. On upgrade, new shipped models are added to your `models.json`; your own entries are never changed.
- **Brand**: the IT Conduit mark, palette and bundled fonts. The app makes no network request for its look.

## Erase rules
Erase is beta and off by default. The rules are fail-closed and have no override:
- Only labels on the allow-list can ever be erased. The allow-list is exactly: `cache`, `md_udc`, `metadata`, `misc`, `userdata`. A slot suffix (`_a` / `_b`) is ignored.
- Everything else is refused, including the labels below, which are never erasable (listed from the code; a test keeps this in sync). Labels are matched case-insensitively with any `_a` / `_b` suffix ignored, and any label matching the pattern `^(oppostanvbk|oppodycnvbk|(?:oppo|oplus)reserve\d*|devinfo|nvdata|nvram|nvcfg|sec|cdt)$` is also never erasable.
  - Never-erasable labels: `abl`, `aboot`, `aop`, `backupgpt`, `cid`, `cmnlib`, `cmnlib64`, `config`, `devcfg`, `devinfo`, `efs`, `efuse`, `frp`, `fsc`, `fsg`, `gz`, `gz1`, `gz2`, `hw`, `hyp`, `keymaster`, `keystore`, `lk`, `lk1`, `lk2`, `mcupm`, `mdtp`, `modemst1`, `modemst2`, `nvcfg`, `nvdata`, `nvram`, `ocdt`, `oeminfo`, `oplusdycnvbk`, `oplusstanvbk`, `oppodycnvbk`, `oppostanvbk`, `otp`, `persist`, `persistdata`, `persistent`, `pmic`, `preloader`, `primarygpt`, `prodpersist`, `proinfo`, `protect1`, `protect2`, `qupfw`, `rpm`, `sbl1`, `sbl1bak`, `scp`, `sec1`, `sec_efs`, `seccfg`, `secdata`, `secro`, `spmfw`, `spunvm`, `sspm`, `storsec`, `tee`, `tee1`, `tee2`, `tz`, `uefisecapp`, `utags`, `xbl`, `xbl_config`
- Factory reset erases `userdata` and, if present, `metadata` (MediaTek also `md_udc`) and nothing else, so an existing Google/OEM account lock stays in force.

## Not in this tool, on purpose
No FRP / Google / Mi-account or any account-lock bypass; no IMEI write, repair or edit; no carrier/network unlock; no RPMB/key extraction; no bundled OEM loaders; no erase of anything off the allow-list; no code signing or auto-update. The tool cannot verify who owns a phone, and several of these are illegal in many places.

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
`for t in tests/test_*.py; do python3 "$t" || break; done`
Run each file in `tests/` on its own. They need `pyserial` and `pyusb`; GitHub runs all of them before every build.

## Build the .exe + installer (Windows)
**Option A: on any Windows 10/11 PC**
1. Install Python 3.12 (64-bit), Git and the Visual Studio C++ Build Tools (edl's `pylzma` has no Windows wheel and is compiled during the build). You also need internet access: the build clones three engine repos and downloads UsbDk, arbextract and WebView2. NSIS is installed with choco or winget if it is missing.
2. Put the driver folders in `build_win\drivers\qualcomm` and `build_win\drivers\mediatek` (see `README.txt` there). The `.inf` must sit directly in that folder.
3. Double-click `build_win\build.bat`.
4. You get `ITConduitFlash-Setup-<version>.exe` (the version, 0.7.0, is read from `app.py`). Any failing step stops the build, including the engine smoke test.

The engines are pinned to exact commits at the top of `build_win\build.ps1` (edl, mtkclient, oppo_decrypt), and UsbDk and arbextract are checked against a SHA-256. To update an engine, change its SHA there, rebuild and bench-test. The WebView2 bootstrapper and the pip packages are not pinned.

**Option B: GitHub builds it for free.** Push this folder to a private repo. Then either:
- press *Actions → Build Windows installer → Run workflow*, or
- push a tag like `v0.7.0`.

The workflow has three jobs: **test** (every offline test in `tests/` on Ubuntu, plus a check that the tag equals `v` + `VERSION` in `app.py`), **build** (Windows; runs only if the tests pass) and **release** (tags only). The setup .exe and its `.sha256` file appear under the run's artifacts. On a tag, both are also attached to the Release. Check a download with `certutil -hashfile ITConduitFlash-Setup-<version>.exe SHA256`.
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
- arbextract: for the anti-rollback (ARB) check. If it is missing or its output cannot be read, the ARB check reports "NOT CHECKED" and blocks the flash unless you tick **I accept the ARB risk** (core.py:404-406). Tick it only if you know the build is the same or newer.
- `THIRD_PARTY_NOTICES.md`, installed next to the exe: licences of the bundled engines (GPL-3.0, so source is on offer), UsbDk, arbextract, pywebview and the fonts.

Uninstalling leaves the drivers in place, since UnlockTool uses them too. It also keeps your models and backups in `Documents\IT-Conduit Flash`.
