Put the USB driver packages here before building. Setup installs every .inf it finds, using pnputil.
The .inf must be directly in qualcomm\ or mediatek\ (not only in a subfolder), or the build leaves that driver out.

  qualcomm\   Qualcomm HS-USB QDLoader 9008 driver: the folder with qcser.inf (and its .cat/.sys files).
              You can take it from the Qualcomm USB Driver package the shop already uses with UnlockTool:
              install it once, then copy C:\Program Files (x86)\Qualcomm\Driver\... (the folder with the .inf).
  mediatek\   MediaTek USB VCOM / Preloader driver: the folder with the .inf (for example cdc-acm.inf or usb2ser*.inf).
              This comes from the "MediaTek SP Driver" / "MTK USB All" package.

These two are made by Qualcomm and MediaTek and can't be downloaded automatically.
Keep this repo PRIVATE if you commit them.
If a folder is empty, the build still works and setup leaves that driver out.

These are downloaded automatically by build.ps1 into ..\redist:
  UsbDk 1.0.22 (Apache-2.0), arbextract (MIT), Microsoft Edge WebView2 bootstrapper.
