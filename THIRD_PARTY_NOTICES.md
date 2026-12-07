# Third-party notices - IT-Conduit Flash

IT-Conduit Flash (By TRCB) bundles and runs the open-source components below. Each keeps its own licence.

## GPL-3.0 engines

These run as the bundled `conduit-engine.exe` and are the flashing engines of the app (oppo_decrypt is bundled in the same exe but is MIT, see below). They are licensed under the
GNU General Public License, version 3. **Distributing this installer means offering their complete source code.**
That source is available, free, at the exact commits this build was made from:

| component | source (pinned commit) | licence |
|---|---|---|
| bkerler/edl (Qualcomm EDL / Firehose) | https://github.com/bkerler/edl at `2ce7cf2d8e7767e0d7f1bba9b25905a5095f85c4` | GPL-3.0 |
| bkerler/mtkclient (MediaTek BROM / DA) | https://github.com/bkerler/mtkclient at `f591dcffa90684ea6e6973c373dd06a8a0a5c640` | GPL-3.0 |

The only change made to edl at that commit is a one-line import fix in `edlclient/Library/Connection/seriallib.py`
(`from types import ModuleType`), applied by `build_win/build.ps1`. The chip tables in `data/chips_qc.json` and
`data/chips_mtk.json` are data extracted from edl and mtkclient (same commits).
To receive the source of any of the above on request, ask the publisher (TRCB). The GPL-3.0 text is at
https://www.gnu.org/licenses/gpl-3.0.html.

## Other components

| component | used for | licence |
|---|---|---|
| bkerler/oppo_decrypt (OFP decrypt, https://github.com/bkerler/oppo_decrypt at `3456e850fb408f4dfab43e9788970c9be2caa743`) | decrypting .ofp firmware | MIT (stated in `ofp_qc_decrypt.py`, `ofp_mtk_decrypt.py`, `opscrypto.py` at that commit; its README only asks to credit the author, B. Kerler) |
| UsbDk 1.0.22 (daynix/UsbDk) | USB access for MediaTek BROM (optional install step) | Apache-2.0 |
| arbextract (koaaN/arbextract) | anti-rollback (ARB) check | MIT |
| pywebview | the app window | BSD-3-Clause |
| pyserial, pyusb | COM and USB access | BSD-3-Clause |
| Archivo (variable) | interface font | SIL OFL 1.1 |
| JetBrains Mono (variable) | interface font | SIL OFL 1.1 |
| Chakra Petch 600 / 700 | brand wordmark font | SIL OFL 1.1 |

The font licence texts are in `_internal\ui\fonts\` (`OFL-Archivo.txt`, `OFL-JetBrainsMono.txt`,
`OFL-ChakraPetch.txt`). The fonts are bundled unmodified.

## Not bundled

Qualcomm Firehose loaders (bkerler/Loaders) are **not** included: they are OEM-signed binaries whose redistribution
rights are unclear. Users supply their own loader or use the one inside the firmware they load.
Qualcomm and MediaTek USB drivers are supplied by the person building the installer.
