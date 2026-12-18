# Apple Deep-Dive (Hacktivator, SSH ramdisk, bootra1n)

Date: 2026-12-17
Scope:
- `G:\Hacktivator`
- `C:\UMT\iphone_ramdisk_module`
- `D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso`

Method: .NET metadata/triage, ILSpy decompilation attempt, PDB inspection, PE export inspection, PowerShell script review, ISO extraction/inspection.

## Artifact inventory

| Artifact | Size | SHA-256 | Notes |
|---|---:|---|---|
| `G:\Hacktivator\Hackt1vator.exe` | 590,848 | `d0849de61cfa21552d12d4fe8dd60707777a013c7560a0a07469157b6c415c58` | .NET Framework 4.8, x64, assembly `Hackt1vator 1.6.1.1`, obfuscated |
| `Hackt1vator.pdb` | 210,432 | see `inventory.json` | Native MSF 7.00 PDB, **not** a portable managed PDB; does not match obfuscated assembly |
| `iMobileDevice-net.dll` | 181,248 | see `inventory.json` | .NET wrapper with PDB |
| `win-x64\imobiledevice.dll` | 184,320 | see `inventory.json` | 287 exports including `mobileactivation_*`, `idevice_*`, `lockdownd_*` |
| `win-x64\imobiledevice-net-lighthouse.dll` | see inventory | see `inventory.json` | Native shim for the .NET wrapper |
| `win-x64\ios.exe` | 17,510,912 | `a0bfd29f3128dd082cf62ebc2f3ede8ce1845ca8a51ef7813ad838474ae0f81a` | Go binary, strings identify `go-ios-1.0.0` |
| `win-x64\python-3.12.9-embed-amd64` | directory | — | Embedded Python 3.12.9 with Apple packages |
| `G:\Hacktivator\backup` | directory | — | iOS backup with `Info.plist`, `Manifest.plist`, `Manifest.mbdb`, `Status.plist`, hashed files |
| `G:\Hacktivator\a5.sql` | 17,911 | `2bc2bc270c113e2dc2ad97eb3cbcdabf2acc8790ac8307c2cc60b3832ae15544` | SQLite schema resembling iOS backup/asset database |
| `com.apple.purplebuddy.plist` | 1,077 | `b5b6b868fba1ae6702ed91f9d782b7d837f330b408b06fa21c234de2c437692e` | Binary plist; Setup Assistant / `purplebuddy` domain |
| `RaptorActivation.pem` | 1,241 | `f26ff19de5519b02ae5f6d26221b80db743adfed24817c1bf60a45784d96dded` | PEM X.509 certificate |
| `C:\UMT\iphone_ramdisk_module\UMT_iostool.exe` | 2,739,712 | `c85e14c13067ae885a344b6b8e916b8edce71dabf9a89ccbc82f9a2f1ce29e20` | .NET x64, assembly `UMT_IPHONE 3.0.0.0`, obfuscated |
| `bootra1n-x86_64-0.10.1-20200408.iso` | 430,964,736 | `846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef` | Hybrid ISO, Void Linux live + checkra1n 0.10.1 |

## Hacktivator triage

### Obfuscation and decompilation attempt

- `Hackt1vator.exe` is an x64 .NET Framework 4.8 assembly (`v4.0.30319`): **81 types, 1,234 methods, 7 manifest resources**.
- Sections include a 317,952-byte high-entropy section (`7.999`) and a 266,752-byte `.text` section.
- Obfuscation markers:
  - `ConfusedByAttribute` type.
  - Invalid method headers and bad local signatures (`Invalid method header: 0x3F 0x09`, `Invalid method header: 0x04`, etc.).
  - Invalid IL such as unknown opcode `0xC5` and stack underflow in constructor bodies.
  - Types/methods named with unprintable Unicode and invalid identifiers.
- These are consistent with **ConfuserEx-style obfuscation with method-body encryption/anti-tamper**. The ILSpy project decompilation (`ilspycmd 9.1.0.7988`) aborted with `BadImageFormatException` on encrypted methods; only attribute/placeholder classes and a few empty type shells were emitted (`extracts/Hacktivator/decompiled/`).
- The supplied `Hackt1vator.pdb` starts with `Microsoft C/C++ MSF 7.00`, i.e. it is a native PDB emitted by the obfuscator/protector pass, not a portable managed PDB. ILSpy rejects it (`SymbolsNotMatchingException`). Its path strings still reveal the original source layout:
  - `Program.cs`, `Form1.cs`, `Form2.cs`, `Form3.cs`, `Form4.cs`, `Form5.cs`, `Form7.cs`, `Properties\Resources.Designer.cs`, `Properties\Settings.Designer.cs` under `C:\Users\laurin\Desktop\code\Hackt1vator\Hackt1vator\`.

**Gap:** full C# source recovery is not available from static ILSpy on this obfuscated build. Evidence below comes from .NET metadata (type/member references), strings, embedded resources, bundled files, and helper exports.

### External APIs referenced by Hacktivator metadata

`extracts/Hacktivator/metadata.txt` lists the assembly's MemberRefs. Key references (observed):

| Area | Referenced APIs |
|---|---|
| Apple device discovery | `iMobileDevice.NativeLibraries.Load`, `LibiMobileDevice.Instance`, `idevice_get_device_list`, `idevice_new`, `iDeviceHandle` |
| Lockdown/plist | `lockdownd_client_new_with_handshake`, `lockdownd_get_value`, `plist_get_uint_val`, `plist_get_string_val` |
| Activation service | `mobileactivation_client_start_service`, `mobileactivation_deactivate` |
| SSH/SCP | `Renci.SshNet.SshClient`, `SshCommand`, `ScpClient`, `PasswordAuthenticationMethod` |
| Network | `System.Net.WebClient.DownloadData`, `HttpClient`, `FormUrlEncodedContent`, `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator` (TLS validation disabled) |
| Local process/registry | `Process.Start`, `Process.Kill`, `ProcessStartInfo` with redirected stdout/stderr, `Registry.GetValue` |

**Inferred workflow:** Hacktivator enumerates a USB-connected iPhone through libimobiledevice, reads lockdown values, starts the `com.apple.mobileactivationd` service, calls `mobileactivation_deactivate`, interacts with remote HTTP services (with certificate validation disabled), and uses SSH/SCP (likely to a booted SSH ramdisk) plus a prepared backup containing `com.apple.purplebuddy.plist` and `RaptorActivation.pem`. The exact sequence and remote endpoints cannot be recovered from static metadata because method bodies are encrypted.

### Embedded Python environment

`win-x64\python-3.12.9-embed-amd64` is a full embedded Python 3.12.9 with `site-packages`. Apple-relevant packages (versions from `.dist-info`):

| Package | Version | License (from METADATA) |
|---|---|---|
| `pymobiledevice3` | 7.0.5 | **GPL-3.0-or-later** |
| `ipsw-parser` | 1.5.0 | **GPL** |
| `pyimg4` | 0.8.8 | MIT |
| `bpylist2` | 4.1.1 | MIT |
| `construct` | 2.10.70 | MIT |
| `lzfse` | 0.4.2 | MIT |
| `pyusb` | 1.3.1 | (not declared in metadata header; check package license before redistribution) |
| `pywin32` | 311 | PSF |
| `fastapi`, `uvicorn`, `httpx`, `typer`, `rich`, `xonsh` | various | available for helper CLIs/HTTP |

**Licensing consequence:** `pymobiledevice3` and `ipsw-parser` are GPL. TurboFlash should **not copy or bundle** Hacktivator's embedded Python tree. For v1, use `libimobiledevice` helper executables/`imobiledevice.dll` already present on the machine and our own Python code; if a GPL package is ever added as a dependency, the project's distribution model must be reviewed first.

### Helper binaries in `win-x64` / `win-x86`

- `idevice*` CLI tools (`idevice_id`, `ideviceinfo`, `idevicepair`, `idevicebackup2`, `ideviceactivation`, `idevicerestore`, etc.), `irecovery.exe`, `iproxy.exe`, `usbmuxd.exe`.
- `imobiledevice.dll` exports `mobileactivation_get_activation_state`, `mobileactivation_deactivate`, `mobileactivation_activate`, `lockdownd_*`, etc. These exports make a small Python `ctypes` binding feasible.
- `ios.exe` is `go-ios-1.0.0` (Go, open source) with device/developer/backup/tunnel commands; not needed for v1.

## `C:\UMT\iphone_ramdisk_module`

- `UMT_iostool.exe` is .NET x64 (`UMT_IPHONE 3.0.0.0`) with obfuscated section layout (raw-size-zero `.text`, high-entropy 2.7 MB section). `ilspycmd -l c` lists ~804 types with hex/obfuscated names plus `IosRamdisk.Properties.Settings`. Static recovery of the GUI is not practical.
- `README_RAMDISK.md` documents that the GUI requires a physical UMT smart-card dongle + EMMC/HST add-on, which is absent; no licensing was bypassed. It also documents the standalone offline helper added for this machine.
- **Verified hardware result (from README):** iPhone 6 (`iPhone7,2`, A8 T7000, iOS 12.5.8) was pwned with `gaster`, booted the complete SSH ramdisk chain, and accepted an SSH connection (`root`/`alpine`) on `127.0.0.1:2222`. iPad mini 2 (`iPad4,4/4,5/4,6`, A7) ramdisks were built from the same flow but not hardware-tested.
- Supported devices and ramdisk sets (`ramdisks\<ProductType>\`): `iBSS.img4`, `iBEC.img4`, `devicetree.img4`, `ramdisk.img4`, `trustcache.img4`, `kernelcache.img4`, `logo.img4` (iOS 12.0 build 16A366).

### Verified helper chain (`ramdisk.ps1`, 40,254 bytes)

1. **Detect:** `tools\irecovery\irecovery.exe -q` (libirecovery 1.2.1) returns `PRODUCT`, `MODEL`, `CPID`, `ECID`, `PWND`, `MODE`, `SRTM`, `SERIAL`. If libirecovery cannot open the DFU device (bound to libusbK), fall back to PnP metadata.
2. **Driver to libusbK:** `tools\SetDfuDriver.exe "USB\VID_05AC&PID_1227" "<published inf>"` using the staged `drivers\libusbK` INF. Required for `gaster` on Windows.
3. **checkm8:** run `drivers\gaster\win64\gaster.exe pwn` with `USB_TIMEOUT=1000`; poll PnP metadata for `PWND:[gaster]`; stop gaster when the pwned device re-enumerates.
4. **Driver back to Apple WinUSB:** locate `appleusb.inf` and call `SetDfuDriver.exe` again so libirecovery can talk to the pwned DFU device.
5. **Boot chain (libirecovery, `-v -v`):**
   - upload `iBSS.img4`, wait 2 s
   - upload `iBEC.img4`, wait 4 s (A7) or 10 s (A8)
   - optional `logo.img4` + `setpicture 0x1`
   - upload `ramdisk.img4` + command `ramdisk`
   - upload `devicetree.img4` + command `devicetree`
   - upload `trustcache.img4` + command `firmware`
   - upload `kernelcache.img4` + command `bootx`
6. **SSH tunnel:** start `Library\iproxy.exe <port>:22` (default 2222), poll SSH via `Renci.SshNet` to `127.0.0.1:<port>` with `root`/`alpine` until timeout (default 150 s).
7. **Shell shortcuts:** `mount` → `/usr/bin/mount_filesystems`; `reboot` → `/sbin/reboot`.

Key helper hashes:

- `tools\irecovery\irecovery.exe` — `5e0da541660296bbd519d772cc05abb0b4f2bb38abc66dd5362f219d298a3ab6` (63,507 bytes)
- `drivers\gaster\win64\gaster.exe` — `69a9bf83b334bbcd0c5bebcc9dbedff5194887160ca1c77fa8772a1aa0a53c37` (73,432 bytes)

## bootra1n ISO

- Path: `D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso`
- Size: 430,964,736 bytes (`0x19B00000`)
- SHA-256: `846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef`
- ISO9660 with El Torito and BIOS/EFI boot entries:
  - `boot\isolinux\isolinux.bin`, `isolinux.cfg` (Void Linux 5.4.30_1 x86_64, "USB Safe", "Graphics Safe", "RAM", chainload first HD)
  - `boot\grub\grub.cfg` → `boot\grub\grub_void.cfg`
  - `boot\vmlinuz` (7,334,272 bytes), `boot\initrd` (48,544,608 bytes), `LiveOS\squashfs.img` (337,608,704 bytes)
- SquashFS contains `LiveOS\ext3fs.img` (866,123,776 bytes) with Void Linux root filesystem; `/etc/os-release` is `NAME="void"`.
- Ext3 image contains:
  - `/usr/bin/checkra1n` — 20,762,720 bytes
  - `/usr/share/licenses/checkra1n/LICENSE`
  - `/var/db/xbps/.checkra1n-files.plist`
  - default Void `/etc/rc.local` (no custom commands)
- **Write mode:** hybrid MBR image:
  - bytes `0x1FE..0x1FF` = `55 AA`
  - partition entry 0: bootable `0x80`, type `0x00`, start LBA 0, sectors 841,728
  - partition entry 1: type `0xEF` (EFI System), start LBA 156, sectors 65,536
- **Conclusion:** raw whole-disk write of the ISO to a USB drive is the correct write mode (not file-copy). BIOS and UEFI boot support are present. `checkra1n 0.10.1` supports checkm8-class A7-A11 devices under its own compatibility rules; this app only writes/boots the user-supplied ISO and does not modify it.

Evidence files: `extracts/bootra1n/mbr.json`, `extracts/bootra1n/iso/boot/...`, `extracts/bootra1n/rootfs/...`, `extracts/bootra1n/squashfs.img`, `extracts/bootra1n/ext3fs.img`.

## Python implementation spec (v1)

### 1. Apple device detection

- **DFU/recovery:** run `irecovery.exe -q` (prefer `C:\UMT\iphone_ramdisk_module\tools\irecovery\irecovery.exe`, fallback `C:\UMT\iphone_ramdisk_module\Library\irecovery.exe`); parse key/value lines. Mode `DFU` or `RECOVERY`.
- **Normal mode:** run `G:\Hacktivator\win-x64\ideviceinfo.exe -k <key>` for `DeviceName`, `ProductType`, `ProductVersion`, `BuildVersion`, `SerialNumber`, `UniqueDeviceID`, `InternationalMobileEquipmentIdentity` (optional), `ActivationState`; or use `idevice_id -l` to enumerate UDIDs.
- Report: normal mode, DFU, recovery, or none; include ECID, CPID, model, iOS version, activation state when available.

### 2. SSH ramdisk boot (Python reimplementation of the verified PowerShell flow)

- Requires administrator rights; verify and warn otherwise.
- Supported products only: `iPhone7,2` (iPhone 6), `iPad4,4`, `iPad4,5`, `iPad4,6` (iPad mini 2 variants).
- Steps:
  1. Validate ramdisk directory contains all 7 required `.img4` files.
  2. Wait for DFU via `irecovery -q` (timeout 180 s, cancellable).
  3. Validate `CPID` against selected product (A8 `0x7000`, A7 `0x8960`); warn on board mismatch.
  4. If not already pwned (`PWND` empty), switch DFU to libusbK via `SetDfuDriver.exe`, run `gaster.exe pwn` with `USB_TIMEOUT=1000`, poll PnP for `PWND:[gaster]`, terminate gaster once pwned.
  5. Switch pwned DFU device back to Apple WinUSB via `SetDfuDriver.exe` + `appleusb.inf`.
  6. Upload images and send commands in the verified order (steps listed above) with progress events; parse `100.0%` from irecovery output to confirm uploads.
  7. Start `iproxy.exe <port>:22` and poll SSH on `127.0.0.1:<port>` using `paramiko` (`root`/`alpine`) until ready (timeout 150 s).
  8. Enable SSH command execution and reboot; keep `iproxy` process tracked and stoppable.
- Log every helper command, exit code, and summarized output to the audit log.

### 3. Normal-mode activation state (owner-authorized servicing)

- Reimplement the API path evidenced by Hacktivator metadata using Python `ctypes` against `G:\Hacktivator\win-x64\imobiledevice.dll` exported functions (loaded with `os.add_dll_directory`):
  - `idevice_get_device_list` / `idevice_new` (discovery)
  - `lockdownd_client_new_with_handshake` + `lockdownd_get_value` for `ActivationState`, `DeviceName`, `ProductType`, `ProductVersion`, `SerialNumber` (preferred via `ideviceinfo.exe` for v1)
  - `mobileactivation_client_start_service` + `mobileactivation_deactivate` for the explicit "Deactivate activation" action (destructive/high-risk confirmation; no credential handling).
  - `mobileactivation_get_activation_state` is available in the DLL for a safer state query if needed.
- Do **not** auto-run, do **not** call remote activation endpoints, and do **not** disable TLS validation. Every action is user-triggered with a confirmation gate and audit entry.
- Hacktivator's backup resource set (`backup/`, `com.apple.purplebuddy.plist`, `RaptorActivation.pem`) and its remote HTTP calls are **not** replicated in v1; static analysis could not recover their exact use, and remote activation services are outside scope.

### 4. bootra1n USB writer

- Manifest entry: path, size 430,964,736, pinned SHA-256 `846f3c99...1348ef`, write mode `raw`, hybrid MBR validated.
- Verification before writing: file exists, size matches, SHA-256 matches pinned value (or display computed hash and require explicit `unverified` opt-in if another ISO is chosen).
- Validate image header (MBR boot signature `0x55AA`, EFI/ISO9660 boot entries present).
- Enumerate physical USB disks only; show model, serial, size, bus type, current volumes; refuse system/boot disk and non-USB disks.
- Require typed confirmation (target disk serial or `ERASE`), lock/dismount volumes on the disk, write in 1 MiB chunks, flush, read back and verify SHA-256 of the written prefix (full read-back), report both hashes.
- See `reverse-engineering/reports/implementation-spec.md` for the shared writer contract.

## Open gaps

- Hacktivator method bodies are encrypted; exact remote endpoints, backup restore steps, and activation sequence beyond the observed API references are unknown.
- `RaptorActivation.pem` and `com.apple.purplebuddy.plist` usage is not established.
- iPad mini 2 ramdisk flow was built but not hardware-tested in the supplied README.
- Apple device operations cannot be verified on this machine without a connected test device.
- `pymobiledevice3` / `ipsw-parser` are GPL; not used in v1 runtime.

## Evidence map

| Claim | Evidence |
|---|---|
| Hacktivator is .NET 4.8 x64, 81 types/1,234 methods/7 resources | `inventory.json`; `extracts/Hacktivator/metadata.txt` |
| ConfuserEx-style obfuscation; ILSpy fails on encrypted bodies | `extracts/Hacktivator/ilspy.log`; decompiled placeholder files |
| PDB is native MSF, reveals `Form1..7` sources | `extracts/Hacktivator/pdb_strings.txt` |
| Activation/SSH/HTTP API references | `extracts/Hacktivator/metadata.txt` MemberRef table |
| Embedded package versions/licenses | `win-x64\python-3.12.9-embed-amd64\Lib\site-packages\*.dist-info\METADATA` |
| `imobiledevice.dll` exports | PE export table (287 exports incl. `mobileactivation_deactivate`, `mobileactivation_get_activation_state`) |
| Verified SSH ramdisk flow | `C:\UMT\iphone_ramdisk_module\README_RAMDISK.md`; `ramdisk.ps1` lines 567-672 |
| ISO hash/content/write mode | `D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso`; `extracts/bootra1n/mbr.json`; `extracts/bootra1n/iso/...`; 7z listings of SquashFS/ext3 |
