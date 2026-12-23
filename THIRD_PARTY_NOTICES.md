# Third-Party Notices

TurboFlash is original Python source code released under the MIT License (see `LICENSE`).
It does not bundle or redistribute UMT/Ultimate Multi Tool binaries, Hacktivator binaries, Apple
firmware/ramdisk images, vendor Firehose loaders, or the GPL packages embedded in Hacktivator.
The frozen PyInstaller build does bundle `libusb-1.0.dll` (LGPL-2.1) collected from the build
environment by PyInstaller's PyUSB hook; source runs use the local copy configured in Settings.
The DLL is not stored in this source repository; its license text is included at
`packaging/libusb-1.0.COPYING` and copied into `_internal/licenses/` in the packaged one-folder app.

## Runtime dependencies (installed separately via pip)

| Package | Purpose | License |
|---|---|---|
| PySide6 / Qt 6 | Desktop UI (Qt Widgets, QtSvg) | LGPL-3.0 (Qt Company); PySide6 LGPL-3.0 |
| pyserial | Samsung modem COM access | BSD-3-Clause |
| paramiko | Apple ramdisk SSH | LGPL-2.1 |
| pyusb | Native USB ADB/Fastboot, Qualcomm EDL, MediaTek BROM/DA, Unisoc transport, and Apple DFU/recovery access (uses system/bundled libusb) | BSD-3-Clause |
| cryptography | Android-compatible ADB RSA key generation/signing (PKCS#1 v1.5/SHA-1) | Apache-2.0 / BSD-3-Clause |
| libusb-1.0.dll | USB backend for PyUSB native USB protocols; bundled in the PyInstaller one-folder build from the build environment (source runs load a locally installed copy). LGPL-2.1 license text: `packaging/libusb-1.0.COPYING` / `licenses/libusb-1.0.COPYING` in the build. | LGPL-2.1 |

PySide6/Qt are dynamically linked in the PyInstaller one-folder build; the Qt DLLs remain
replaceable in the application directory. When redistributing binaries built with PySide6, include
the applicable Qt/PySide6 license texts and allow relinking/replacement of the LGPL libraries as
required by their licenses.

## Development / build dependencies (not shipped in runtime app)

| Tool | Purpose | License |
|---|---|---|
| pytest, pytest-qt, pytest-cov | Tests | MIT / MIT / MIT |
| ruff | Linting/formatting | MIT |
| mypy | Static typing | MIT |
| PyInstaller | Packaging | GPL-2.0 with bootloader exception |
| Pillow | Icon generation | MIT-CMU |
| Inno Setup | Windows installer (if used) | Inno Setup License (freeware) |

## Native Apple implementations and user-supplied local tools

TurboFlash implements the Apple normal-mode protocol stack natively in Python
(`device/apple_mux.py`: usbmux, lockdown/TLS, AFC, diagnostics relay,
installation_proxy, mobileactivation), the DFU/recovery USB transport natively
via PyUSB (`device/apple_usb.py`), and the SSH port forwarder natively over
usbmux (`device/apple_tunnel.py`). It does not require, invoke or redistribute
the UMT ramdisk module, Hacktivator helpers/DLLs, or the reference activation
helper folder; external fallback launchers (including `adb.exe` and
`fastboot.exe` paths) are not used, and ADB/Fastboot are native over USB.

Users may optionally point Settings at user-supplied Apple ramdisk firmware
images (`apple_ramdisk_dir`) or runtime-fetched jailbreak/sideload tools
(`apple_tools_dir`). Those local files remain under their own licenses and are
not part of this repository. Source runs may load a user-installed
`libusb-1.0.dll` from a system/configured folder; frozen builds use the bundled
copy described above.

## Native checkm8 / unlock-flow attribution

The native activation-lock unlock flow in `device/apple_unlock.py` and the
checkm8 implementation in `device/apple_checkm8.py` are Python ports of the
tr4mpass project (`https://github.com/tr4m0ryp/tr4mpass`) flow (Path A checkm8
+ ramdisk/SSH/activation/deletescript; Path B identity + session activation).
The chip offset table in `device/apple_chip_db.py` and the embedded checkm8
payload blobs in `device/apple_payloads.py` originate from gaster
(`https://github.com/0x7ff/gaster`, Apache License 2.0) via tr4mpass; the
gaster-derived table and payload bytes retain their upstream notices here.
No Apple firmware, ramdisk images or signing certificates are bundled.

Reverse-engineering evidence files under `reverse-engineering/extracts/` are generated analysis
artifacts and are excluded from source distributions by `.gitignore`; only reports and scripts are
tracked.

## Bundled Apple activation helpers/data

- `assets/apple_bypass/hacktiv8_payload.sql`, the iCloud-fix SQL template
  `assets/apple_bypass/icloud_fix_payload.sql` (same schema and data, with the
  activation asset row prepared for the local `checkm8wifi.php` URL/target),
  and the 238 per-ProductType/BuildVersion `patched.plist` files in
  `assets/apple_bypass/patched_plists.zip` are derived from
  [overcast302/hacktiv8](https://github.com/overcast302/hacktiv8), MIT License
  (see `assets/apple_bypass/HACKTIV8_LICENSE.txt`).
- `assets/apple_bypass/sliver_record.json` contains the static activation-record blobs
  (FairPlayKeyData, account/device certificates, wildcard ticket and account-token RSA key)
  from the public [gothrave/sliver](https://github.com/gothrave/sliver) `sliverPHP/sliver.php`
  project, used to serve a compatible localhost `sliver.php` response for A4 devices.
  The upstream repository does not declare a license; the data is included for
  interoperability with the native local A4 activation exchange.

- The IC-Info.sisv extraction behavior in `device/apple_icinfo.py` follows the documented double-base64 conversion from [j4nf4b3l/AR2SISV](https://github.com/j4nf4b3l/AR2SISV) (no upstream code copied; no license declared upstream).

## Brand logo assets

`assets/brands/` contains SVG marks from [Simple Icons](https://simpleicons.org/) (CC0 1.0
Universal) for Samsung, Qualcomm, Apple, MediaTek, Xiaomi, Huawei and Honor, plus the UNISOC
wordmark PNG from Wikimedia Commons (`File:Unisoc_Logo.png`, public-domain text logo). Brand
names and logos are trademarks of their respective owners and are used only for device/vendor
identification; see `assets/brands/README.txt`.

## Runtime-fetched Apple jailbreak/sideload tools (not bundled)

`apple fetch-tools` / `apple jailbreak-prepare` download these artifacts only on explicit
user request into `%LOCALAPPDATA%\TurboFlash\apple_tools` (or the Settings override) and
verify pinned SHA-256/size values before use. No binaries are stored in the TurboFlash
repository or packaging:

- **PlumeSign** (`plumesign-windows-x86_64.exe` v2.7.3) from
  [claration/impactor](https://github.com/claration/impactor) — MIT License. Used for
  Apple-ID-based IPA signing; requires the user's own PlumeSign account login.
- **primepwn Windows release** from [LukeZGD/primepwn](https://github.com/LukeZGD/primepwn)
  — GPL-3.0. Used for A4-era BootROM pwn and pwned A5/A6 image upload.
- **Cydia Webview Modifier** deb v1.0 from
  [LukeZGD/CydiaWebviewModifier](https://github.com/LukeZGD/CydiaWebviewModifier) — MIT License.
- **EverPwnage IPA** v2.0.3 from [LukeZGD/EverPwnage](https://github.com/LukeZGD/EverPwnage)
  — GPL-3.0, with an untether component based on
  [staturnzz/iocaste](https://github.com/staturnzz/iocaste) /
  [EverUntether](https://github.com/LukeZGD/EverUntether). Sideloaded only by explicit user
  action; TurboFlash does not redistribute the IPA.
- **Dopamine IPA** v3.0.13 from [opa334/Dopamine](https://github.com/opa334/Dopamine) — MIT.
  Rootless semi-untethered jailbreak for supported iOS 15+ devices; downloaded only on explicit
  `fetch-tools` / `jailbreak-prepare` request and verified by pinned SHA-256/size. TurboFlash does
  not redistribute the IPA.
- **Carbon** web jailbreak (`http://carbon.sep.lol/`) — not downloaded, hosted, or bundled
  by TurboFlash; the user opens the site in the device's Safari when choosing the Carbon
  flow (site source is closed/unversioned at commit `8a7b36d`).

Users are responsible for complying with the licenses of any runtime-fetched tools and for
using jailbreak/untether flows only on devices they own or are authorized to service.
