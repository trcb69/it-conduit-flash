; IT-Conduit Flash installer  -  makensis /DVERSION=<version from app.py> build_win\installer.nsi
; Installs the app and, like UnlockTool's setup, the USB drivers it needs (each one can be unticked).
Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

!ifndef VERSION
  !error "pass /DVERSION=<version from app.py> (build_win\build.ps1 does this)"
!endif
!define APP "IT-Conduit Flash"
!define EXE "ITConduitFlash.exe"
!define DIST "dist\ITConduitFlash"
!define REDIST "build_win\redist"
!define DRV "build_win\drivers"
!define UNINST "Software\Microsoft\Windows\CurrentVersion\Uninstall\ITConduitFlash"

Name "${APP}"
OutFile "ITConduitFlash-Setup-${VERSION}.exe"
InstallDir "$PROGRAMFILES64\IT-Conduit Flash"
RequestExecutionLevel admin          ; drivers need admin
SetCompressor /SOLID lzma
BrandingText "${APP} ${VERSION}  ·  By TRCB"
ShowInstDetails show

!if /FileExists "build_win\conduit.ico"
  !define MUI_ICON "build_win\conduit.ico"
  !define MUI_UNICON "build_win\conduit.ico"
!endif
!if /FileExists "build_win\installer-welcome.bmp"
  !define MUI_WELCOMEFINISHPAGE_BITMAP "build_win\installer-welcome.bmp"
  !define MUI_UNWELCOMEFINISHPAGE_BITMAP "build_win\installer-welcome.bmp"
!endif
!if /FileExists "build_win\installer-header.bmp"
  !define MUI_HEADERIMAGE
  !define MUI_HEADERIMAGE_BITMAP "build_win\installer-header.bmp"
  !define MUI_HEADERIMAGE_UNBITMAP "build_win\installer-header.bmp"
!endif
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "${APP} ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "Free bench flasher for Qualcomm (EDL 9008) and MediaTek (BROM) phones.$\r$\n$\r$\nSetup installs the app and the USB drivers it needs. Untick any driver you already have.$\r$\n$\r$\nBy TRCB"
!define MUI_COMPONENTSPAGE_SMALLDESC
!define MUI_FINISHPAGE_RUN "$INSTDIR\${EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Start ${APP}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; ---------------------------------------------------------------- helpers
!macro InstallInfDir dir label
  ; pnputil adds + installs every .inf in the folder (and subfolders) to the driver store
  DetailPrint "Installing ${label}..."
  ${DisableX64FSRedirection}
  nsExec::ExecToLog '"$WINDIR\System32\pnputil.exe" /add-driver "${dir}\*.inf" /subdirs /install'
  Pop $0
  ${EnableX64FSRedirection}
  ${If} $0 == 0
  ${OrIf} $0 == 3010
    DetailPrint "${label}: installed"
  ${ElseIf} $0 == 259
    DetailPrint "${label}: already up to date"
  ${Else}
    DetailPrint "${label}: pnputil returned $0 (install it by hand from $INSTDIR\drivers if the phone isn't seen)"
  ${EndIf}
!macroend

; ---------------------------------------------------------------- sections
Section "!${APP} (required)" SecApp
  SectionIn RO
  ; an open app/engine (maybe mid-flash) locks its exe: ask the user to close it instead of half-updating
  locked:
  ClearErrors
  ${If} ${FileExists} "$INSTDIR\conduit-engine.exe"
    FileOpen $0 "$INSTDIR\conduit-engine.exe" a
    ${IfNot} ${Errors}
      FileClose $0
    ${EndIf}
  ${EndIf}
  ${IfNot} ${Errors}
    ${If} ${FileExists} "$INSTDIR\${EXE}"
      FileOpen $0 "$INSTDIR\${EXE}" a
      ${IfNot} ${Errors}
        FileClose $0
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ${If} ${Errors}
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "${APP} is running. Close it (finish any flash first), then press Retry." IDRETRY locked
    Abort
  ${EndIf}
  SetOutPath "$INSTDIR"
  RMDir /r "$INSTDIR\_internal"   ; upgrade: drop files the new build no longer ships
  File /r "${DIST}\*.*"
  File "THIRD_PARTY_NOTICES.md"   ; licences of the bundled engines, driver and fonts (GPL-3.0 source offer)
  !if /FileExists "${REDIST}\arbextract-x86_64-windows.exe"
    SetOutPath "$INSTDIR\tools"
    File "${REDIST}\arbextract-x86_64-windows.exe"
  !endif
  SetOutPath "$INSTDIR"
  CreateDirectory "$SMPROGRAMS\${APP}"
  CreateShortcut "$SMPROGRAMS\${APP}\${APP}.lnk" "$INSTDIR\${EXE}"
  CreateShortcut "$SMPROGRAMS\${APP}\Uninstall.lnk" "$INSTDIR\uninstall.exe"
  CreateShortcut "$DESKTOP\${APP}.lnk" "$INSTDIR\${EXE}"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "Software\ITConduitFlash" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${UNINST}" "DisplayName" "${APP}"
  WriteRegStr HKLM "${UNINST}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST}" "Publisher" "TRCB"
  WriteRegStr HKLM "${UNINST}" "DisplayIcon" "$INSTDIR\${EXE}"
  WriteRegStr HKLM "${UNINST}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST}" "NoModify" 1
SectionEnd

!if /FileExists "${REDIST}\MicrosoftEdgeWebview2Setup.exe"
Section "Microsoft Edge WebView2 (app window)" SecWv2
  ; Windows 10/11 usually have it already - only installs when missing
  ReadRegStr $1 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${If} $1 != ""
  ${AndIf} $1 != "0.0.0.0"
    DetailPrint "WebView2 $1 already installed"
  ${Else}
    SetOutPath "$PLUGINSDIR"
    File "${REDIST}\MicrosoftEdgeWebview2Setup.exe"
    DetailPrint "Installing WebView2 (needs internet)..."
    ExecWait '"$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe" /silent /install' $0
    DetailPrint "WebView2 setup returned $0"
  ${EndIf}
SectionEnd
!endif

!if /FileExists "${DRV}\qualcomm\*.inf"
Section "Qualcomm HS-USB QDLoader 9008 driver" SecQc
  SetOutPath "$INSTDIR\drivers\qualcomm"
  File /r "${DRV}\qualcomm\*.*"
  !insertmacro InstallInfDir "$INSTDIR\drivers\qualcomm" "Qualcomm QDLoader 9008 driver"
SectionEnd
!else
  !warning "No Qualcomm driver in build_win\drivers\qualcomm - installer will not include it"
!endif

!if /FileExists "${DRV}\mediatek\*.inf"
Section "MediaTek USB VCOM / Preloader driver" SecMtk
  SetOutPath "$INSTDIR\drivers\mediatek"
  File /r "${DRV}\mediatek\*.*"
  !insertmacro InstallInfDir "$INSTDIR\drivers\mediatek" "MediaTek VCOM driver"
SectionEnd
!else
  !warning "No MediaTek driver in build_win\drivers\mediatek - installer will not include it"
!endif

!if /FileExists "${REDIST}\UsbDk_1.0.22_x64.msi"
Section "UsbDk 1.0.22 (USB access for MediaTek, keeps UnlockTool working)" SecUsbDk
  SetOutPath "$INSTDIR\drivers"
  File "${REDIST}\UsbDk_1.0.22_x64.msi"
  DetailPrint "Installing UsbDk..."
  ExecWait 'msiexec /i "$INSTDIR\drivers\UsbDk_1.0.22_x64.msi" /qn /norestart' $0
  ${If} $0 == 0
  ${OrIf} $0 == 3010
  ${OrIf} $0 == 1638
    DetailPrint "UsbDk: OK ($0)"
  ${Else}
    DetailPrint "UsbDk: msiexec returned $0"
  ${EndIf}
SectionEnd
!endif

; ---------------------------------------------------------------- descriptions
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecApp} "The app and its flashing engines. No Python needed."
  !if /FileExists "${REDIST}\MicrosoftEdgeWebview2Setup.exe"
    !insertmacro MUI_DESCRIPTION_TEXT ${SecWv2} "The app's window engine. Skipped automatically if Windows already has it."
  !endif
  !if /FileExists "${DRV}\qualcomm\*.inf"
    !insertmacro MUI_DESCRIPTION_TEXT ${SecQc} "Lets Windows see Qualcomm phones in EDL (9008) as a COM port. The same driver UnlockTool uses."
  !endif
  !if /FileExists "${DRV}\mediatek\*.inf"
    !insertmacro MUI_DESCRIPTION_TEXT ${SecMtk} "Lets Windows see MediaTek phones in BROM / preloader mode."
  !endif
  !if /FileExists "${REDIST}\UsbDk_1.0.22_x64.msi"
    !insertmacro MUI_DESCRIPTION_TEXT ${SecUsbDk} "Filter driver mtkclient uses to talk to MediaTek BROM without replacing the normal driver."
  !endif
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "${APP} needs 64-bit Windows 10 or 11."
    Abort
  ${EndIf}
  SetRegView 64
  ReadRegStr $0 HKLM "Software\ITConduitFlash" "InstallDir"   ; upgrade: reuse the folder chosen last time
  ${If} $0 != ""
    StrCpy $INSTDIR $0
  ${EndIf}
FunctionEnd

Function un.onInit
  SetRegView 64   ; the installer wrote its keys in the 64-bit registry view
FunctionEnd

; ---------------------------------------------------------------- uninstall
Section "Uninstall"
  ; Drivers stay installed (other tools like UnlockTool use them). Backups in Documents\IT-Conduit Flash are kept.
  Delete "$DESKTOP\${APP}.lnk"
  RMDir /r "$SMPROGRAMS\${APP}"
  ; only what we installed: $INSTDIR may be a folder the user picked that holds other files
  RMDir /r "$INSTDIR\_internal"
  RMDir /r "$INSTDIR\tools"
  RMDir /r "$INSTDIR\drivers"
  Delete "$INSTDIR\${EXE}"
  Delete "$INSTDIR\conduit-engine.exe"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINST}"
  DeleteRegKey HKLM "Software\ITConduitFlash"
SectionEnd
