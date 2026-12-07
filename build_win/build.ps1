# Builds ITConduitFlash-Setup-<version>.exe on Windows 10/11 (x64).
#   Right-click build.bat > Run, or:  powershell -ExecutionPolicy Bypass -File build_win\build.ps1
# Needs: Python 3.12 x64, Git, and the Visual Studio C++ Build Tools (edl's pylzma has no Windows wheel and is
# compiled from source; GitHub's windows-latest runner already has them). NSIS is installed with choco/winget if missing.
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # Invoke-WebRequest is very slow on PowerShell 5.1 otherwise
$Root = Split-Path $PSScriptRoot -Parent
Set-Location $Root
$VerMatch = Select-String -Path app.py -Pattern '^VERSION = "(.+)"'
if (-not $VerMatch) { throw "could not read VERSION from app.py" }
$Version = $VerMatch.Matches[0].Groups[1].Value
Write-Host "== IT-Conduit Flash $Version build ==" -ForegroundColor Red

# Engine pins. To update an engine: change its SHA here (git ls-remote <url> HEAD), rebuild, bench-test, commit.
$EdlRef        = "2ce7cf2d8e7767e0d7f1bba9b25905a5095f85c4"   # bkerler/edl, 26-Nov-2026 (needs the seriallib patch below)
$MtkclientRef  = "f591dcffa90684ea6e6973c373dd06a8a0a5c640"   # bkerler/mtkclient
$OppoRef       = "3456e850fb408f4dfab43e9788970c9be2caa743"   # bkerler/oppo_decrypt

# Native commands do not stop a PowerShell script on failure: run them through this and check the exit code.
function Invoke-Native([string]$What, [scriptblock]$Cmd) {
  $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"   # PS 5.1 turns native stderr text into errors
  try { & $Cmd } finally { $ErrorActionPreference = $old }
  if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)" }
}

# files the app and installer need from the repo itself (the .spec checks the same ones inside PyInstaller)
foreach ($f in "data\chips_qc.json", "data\chips_mtk.json", "chipdb.py", "reports.py", "ui\fonts\fonts.css",
               "THIRD_PARTY_NOTICES.md", "build_win\conduit.ico", "build_win\installer-welcome.bmp", "build_win\installer-header.bmp") {
  if (-not (Test-Path "$Root\$f")) { throw "required file missing: $f" }
}

$B = "$Root\build_win"; $Src = "$B\src"; $Vendor = "$B\vendor"; $Redist = "$B\redist"
New-Item -ItemType Directory -Force $Src, $Vendor, $Redist | Out-Null

# 1. isolated Python env
if (-not (Test-Path "$B\.venv")) { Invoke-Native "create venv" { py -3.12 -m venv "$B\.venv" } }
$Py = "$B\.venv\Scripts\python.exe"
Invoke-Native "upgrade pip" { & $Py -m pip install -q --upgrade pip }
Invoke-Native "pip install build deps" { & $Py -m pip install -q pyinstaller==6.* pywebview pythonnet pyserial pyusb pycryptodome pycryptodomex docopt colorama `
    capstone keystone-engine unicorn lxml requests passlib }

# 2. engines, each checked out at the pinned commit (an existing build_win\src\<name> must already be at that commit)
function Get-Repo($url, $dir, $sha) {
  $p = "$Src\$dir"
  if (-not (Test-Path $p)) {
    New-Item -ItemType Directory -Force $p | Out-Null
    Invoke-Native "git init $dir" { git -C $p init -q }
    Invoke-Native "git remote $dir" { git -C $p remote add origin $url }
    Invoke-Native "git fetch $dir@$sha" { git -C $p fetch -q --depth 1 origin $sha }
    Invoke-Native "git checkout $dir" { git -C $p checkout -q FETCH_HEAD }
  }
  $head = (& git -C $p rev-parse HEAD).Trim()
  if ($head -ne $sha) { throw "$dir is at $head but the pin is $sha - delete build_win\src\$dir and rebuild" }
}
Get-Repo https://github.com/bkerler/edl edl $EdlRef
Get-Repo https://github.com/bkerler/mtkclient mtkclient $MtkclientRef
Get-Repo https://github.com/bkerler/oppo_decrypt oppo_decrypt $OppoRef
# edl at the pin uses ModuleType before importing it -> every `edl` run crashes. Fix in place; fail loudly if the file changed.
$Sl = "$Src\edl\edlclient\Library\Connection\seriallib.py"
$T = [IO.File]::ReadAllText($Sl)
$Ann = $T.IndexOf("termios: ModuleType"); $Imp = $T.IndexOf("from types import ModuleType")
if ($Ann -ge 0 -and $Imp -gt $Ann) {
  $T2 = [regex]::Replace($T, "(?m)^import sys(\r?\n)", 'import sys$1from types import ModuleType$1', 1)
  if ($T2 -eq $T) { throw "edl seriallib patch did not apply: 'import sys' line not found (upstream layout changed)" }
  [IO.File]::WriteAllText($Sl, $T2, (New-Object Text.UTF8Encoding $false)); Write-Host "patched edl seriallib import bug"
} elseif ($Ann -ge 0) { Write-Host "edl seriallib already patched" }
Invoke-Native "pip install edl" { & $Py -m pip install "$Src\edl" }
Invoke-Native "pip install mtkclient" { & $Py -m pip install --no-deps "$Src\mtkclient" }   # --no-deps: skip PySide6 (its GUI), we have our own
Invoke-Native "import edl seriallib" { & $Py -c "import edlclient.Library.Connection.seriallib" }
Copy-Item "$Src\mtkclient\mtk.py" "$Vendor\mtk_cli.py" -Force
Copy-Item "$Src\oppo_decrypt\ofp_qc_decrypt.py", "$Src\oppo_decrypt\ofp_mtk_decrypt.py" $Vendor -Force

# 3. redistributables: UsbDk (Apache-2.0), arbextract (MIT), WebView2 bootstrapper (Microsoft, redistributable)
# SHA-256 is verified when given. UsbDk publishes no checksum: its value was computed from the v1.00-22 asset when pinned.
# arbextract is pinned to release 1.0 (value = GitHub's published digest). The WebView2 bootstrapper is a moving
# Microsoft download with no published checksum, so it cannot be pinned.
function Get-File($url, $name, $sha256) {
  $f = "$Redist\$name"
  if (-not (Test-Path $f)) { Write-Host "download $name"; Invoke-WebRequest $url -OutFile $f -UseBasicParsing }
  if ($sha256) {
    $got = (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()
    if ($got -ne $sha256) { Remove-Item $f -Force; throw "$name SHA-256 mismatch (got $got, expected $sha256)" }
  }
}
Get-File https://github.com/daynix/UsbDk/releases/download/v1.00-22/UsbDk_1.0.22_x64.msi UsbDk_1.0.22_x64.msi 91f6f695e1e13c656024e6d3b55620bf08d8835ef05ee0496935ba6bb62466a5
Get-File https://github.com/koaaN/arbextract/releases/download/1.0/arbextract-x86_64-windows.exe arbextract-x86_64-windows.exe 47ac9455426d7980d408985cd1a1c7d80f0f6034a007a64dbfd599a0ed48fcfd
Get-File "https://go.microsoft.com/fwlink/p/?LinkId=2124703" MicrosoftEdgeWebview2Setup.exe $null

# 4. app -> dist\ITConduitFlash
Invoke-Native "PyInstaller" { & $Py -m PyInstaller "$B\conduit.spec" --noconfirm --clean --distpath "$Root\dist" --workpath "$B\work" }
# the packaged app must carry the chip tables and the fonts (read from _internal by chipdb.py and the UI)
foreach ($f in "data\chips_qc.json", "data\chips_mtk.json", "ui\fonts\fonts.css", "ui\fonts\Archivo.woff2") {
  if (-not (Test-Path "$Root\dist\ITConduitFlash\_internal\$f")) { throw "packaged app is missing $f" }
}
# smoke test: edl/mtk --help must exit 0 without a traceback; the OFP helpers get bad arguments, so only import errors count
$Eng = "$Root\dist\ITConduitFlash\conduit-engine.exe"
function Test-Engine($engArgs, [bool]$ExpectOk) {
  $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  try { $out = (& $Eng @engArgs 2>&1 | Out-String); $code = $LASTEXITCODE } finally { $ErrorActionPreference = $old }
  $bad = if ($ExpectOk) { $code -ne 0 -or $out -match "Traceback" } else { $out -match "ModuleNotFoundError|ImportError" }
  if ($bad) { throw "engine smoke test failed: conduit-engine $engArgs (exit $code)`n$out" }
  Write-Host "smoke ok: conduit-engine $engArgs"
}
Test-Engine @("edl", "--help") $true
Test-Engine @("mtk", "--help") $true
Test-Engine @("ofpqc", "missing.ofp", "missing_out") $false
Test-Engine @("ofpmtk", "missing.ofp", "missing_out") $false

# 5. drivers you supply (see build_win\drivers\README.txt), then the installer. installer.nsi only sees a top-level .inf.
foreach ($d in "qualcomm", "mediatek") {
  if (-not (Get-ChildItem "$B\drivers\$d" -Filter *.inf -ErrorAction SilentlyContinue)) {
    if (Get-ChildItem "$B\drivers\$d" -Filter *.inf -Recurse -ErrorAction SilentlyContinue) {
      Write-Warning "$d driver .inf is in a subfolder - move it to build_win\drivers\$d (top level) or setup will skip it" }
    else { Write-Warning "No $d driver .inf in build_win\drivers\$d - setup will skip it" } }
}
$Nsis = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
if (-not (Test-Path $Nsis)) {
  if (Get-Command choco -ErrorAction SilentlyContinue) { Invoke-Native "choco install nsis" { choco install nsis -y --no-progress } }
  else { Invoke-Native "winget install NSIS" { winget install -e --id NSIS.NSIS --silent --accept-package-agreements --accept-source-agreements } }
  if (-not (Test-Path $Nsis)) { throw "makensis.exe not found at $Nsis after installing NSIS" }
}
Invoke-Native "makensis" { & $Nsis /V2 /NOCD "/DVERSION=$Version" "$B\installer.nsi" }   # /NOCD: paths in the .nsi are from the repo root
if (-not (Test-Path "$Root\ITConduitFlash-Setup-$Version.exe")) { throw "installer was not produced" }
Write-Host "`nDONE -> $Root\ITConduitFlash-Setup-$Version.exe" -ForegroundColor Green
