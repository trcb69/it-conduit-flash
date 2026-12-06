# Builds ITConduitFlash-Setup-<version>.exe on Windows 10/11 (x64).
#   Right-click build.bat > Run, or:  powershell -ExecutionPolicy Bypass -File build_win\build.ps1
# Needs: Python 3.12 x64 and Git on PATH. NSIS is installed with winget if missing.
$ErrorActionPreference = "Stop"
$Root = Split-Path $PSScriptRoot -Parent
Set-Location $Root
$Version = (Select-String -Path app.py -Pattern 'VERSION = "(.+)"').Matches[0].Groups[1].Value
Write-Host "== IT-Conduit Flash $Version build ==" -ForegroundColor Red

$B = "$Root\build_win"; $Src = "$B\src"; $Vendor = "$B\vendor"; $Redist = "$B\redist"
New-Item -ItemType Directory -Force $Src, $Vendor, $Redist | Out-Null

# 1. isolated Python env
if (-not (Test-Path "$B\.venv")) { py -3.12 -m venv "$B\.venv" }
$Py = "$B\.venv\Scripts\python.exe"
& $Py -m pip install -q --upgrade pip
& $Py -m pip install -q pyinstaller==6.* pywebview pythonnet pyserial pyusb pycryptodome pycryptodomex docopt colorama `
    capstone keystone-engine unicorn lxml requests passlib

# 2. engines (pinned to whatever is checked out; delete build_win\src to update them)
function Get-Repo($url, $dir) { if (-not (Test-Path "$Src\$dir")) { git clone -q --depth 1 $url "$Src\$dir" } }
Get-Repo https://github.com/bkerler/edl edl
Get-Repo https://github.com/bkerler/mtkclient mtkclient
Get-Repo https://github.com/bkerler/oppo_decrypt oppo_decrypt
# edl master (2ce7cf2, 26-Nov-2026) uses ModuleType before importing it -> every `edl` run crashes. Fix in place.
$Sl = "$Src\edl\edlclient\Library\Connection\seriallib.py"
$T = Get-Content $Sl -Raw
if ($T.IndexOf("from types import ModuleType") -gt $T.IndexOf("termios: ModuleType")) {
  $T = [regex]::Replace($T, "(?m)^import sys\r?\n", "import sys`r`nfrom types import ModuleType`r`n", 1)
  Set-Content $Sl $T -NoNewline; Write-Host "patched edl seriallib import bug" }
& $Py -m pip install -q "$Src\edl"
& $Py -m pip install -q --no-deps "$Src\mtkclient"          # --no-deps: skip PySide6 (its GUI), we have our own
Copy-Item "$Src\mtkclient\mtk.py" "$Vendor\mtk_cli.py" -Force
Copy-Item "$Src\oppo_decrypt\ofp_qc_decrypt.py", "$Src\oppo_decrypt\ofp_mtk_decrypt.py" $Vendor -Force

# 3. redistributables: UsbDk (Apache-2.0), arbextract (MIT), WebView2 bootstrapper (Microsoft, redistributable)
function Get-File($url, $name) { if (-not (Test-Path "$Redist\$name")) { Write-Host "download $name"; Invoke-WebRequest $url -OutFile "$Redist\$name" } }
Get-File https://github.com/daynix/UsbDk/releases/download/v1.00-22/UsbDk_1.0.22_x64.msi UsbDk_1.0.22_x64.msi
Get-File https://github.com/koaaN/arbextract/releases/latest/download/arbextract-x86_64-windows.exe arbextract-x86_64-windows.exe
Get-File "https://go.microsoft.com/fwlink/p/?LinkId=2124703" MicrosoftEdgeWebview2Setup.exe

# 4. app -> dist\ITConduitFlash
& $Py -m PyInstaller "$B\conduit.spec" --noconfirm --clean --distpath "$Root\dist" --workpath "$B\work"
& "$Root\dist\ITConduitFlash\conduit-engine.exe" edl --help | Select-Object -First 1   # smoke test
& "$Root\dist\ITConduitFlash\conduit-engine.exe" mtk --help | Select-Object -First 1

# 5. drivers you supply (see build_win\drivers\README.txt), then the installer
foreach ($d in "qualcomm", "mediatek") {
  if (-not (Get-ChildItem "$B\drivers\$d" -Filter *.inf -Recurse -ErrorAction SilentlyContinue)) {
    Write-Warning "No $d driver .inf in build_win\drivers\$d - setup will skip it" }
}
$Nsis = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
if (-not (Test-Path $Nsis)) { winget install -e --id NSIS.NSIS --silent --accept-package-agreements --accept-source-agreements }
& $Nsis /V2 /NOCD "/DVERSION=$Version" "$B\installer.nsi"   # /NOCD: paths in the .nsi are from the repo root
Write-Host "`nDONE -> $Root\ITConduitFlash-Setup-$Version.exe" -ForegroundColor Green
