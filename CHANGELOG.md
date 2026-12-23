# Changelog

All notable changes to TurboFlash are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project follows [Semantic Versioning](https://semver.org/).

## [0.3.0] — 2026-12-25

### Added

- **Apple unlock flow**: native tr4mpass-derived `unlock_status`, `unlock_flow` (Path A
  checkm8/ramdisk/SSH/patched mobileactivationd/activation record/AFC2 deletescript for
  A5–A11; Path B identity/session activation for A12+), `online_activate` and
  `probe_albert`, with CLI flags, UI dialogs, settings defaults and fake-transport tests.
- **Native checkm8**: chip database, gaster-derived payload blobs, DFU transport wrapper
  and four-stage checkm8 implementation in `device/apple_checkm8.py`.
- **Native Apple protocol stack**: usbmux/lockdown/TLS, AFC/AFC2, diagnostics relay,
  installation_proxy, mobileactivation, PyUSB DFU/recovery transport, native usbmux SSH
  tunneling and native libusbK driver preparation. No external Apple helper folders needed.
- **Apple activation tooling**: offline Mode B activation, local A4 sliver server, local
  `checkm8wifi.php` IC-Info backend, activation status, read-only activation-record
  verification with X.509 chain anchoring, MobileGestalt patching, activation deactivate
  and read-only record inspection.
- **Dopamine and jailbreak orchestration**: pinned Dopamine v3.0.13 rootless jailbreak
  support for supported iOS 15+ devices, guided 7-step Apple jailbreak flow, Carbon web /
  EverPwnage legacy paths, PlumeSign sideloading, A4/A5/A6 DFU helpers, verified runtime
  tool fetching and Cydia `.deb` install over SSH.
- **Unified Qualcomm FRP router**: `frp_reset` CLI/plugin operation with explicit
  `auto_edl` opt-in; Fastboot FRP erase can also opt into EDL fallback.
- **Qualcomm EDL flashability**: offline package planner (`edl_plan`), read-only partition
  backup, raw/sparse partition flash, full rawprogram/patch package flash with sparse
  expansion, live GPT validation, backup/verify/reset options and multi-LUN FRP erase.
- **MediaTek BROM/PreLoader/DA**: clean-room handshake, security flag reporting,
  user-supplied DA upload, XFLASH sync, eMMC/UFS GPT backup/write, FRP zero-write erase and
  offline SP Flash Tool scatter parser.
- **Huawei VCOM FRP helper**: experimental `frp_erase_vcom` using user-supplied
  xloader/fastboot images over the clean-room HiSilicon VCOM protocol.
- **Unisoc transport scaffold**: read-only download-mode transport descriptors and explicit
  not-implemented FDL placeholders with write gates.
- **Samsung FRP AT sequence**: experimental `frp_unlock_at` with optional user-supplied
  APK/DEX staging and explicit unlock-token classification.
- **Native USB ADB/Fastboot** with RSA authentication and slot-aware flashing, replacing
  external `adb.exe`/`fastboot.exe` workflows.
- **UI**: frameless window chrome, Matrix Mode default theme plus Dark/Light themes,
  grouped sidebar sections, dashboard KPI cards/environment table, searchable and
  risk-sortable operation pages, package selection and plan preview dialogs, dockable audit
  log, Help & Safety page and per-user settings overlay.
- **Release & community**: documentation screenshots, static website at
  `turboflash.tribewarez.com` under `docs/` (deployed externally by maintainers), changelog,
  contributing/security/code-of-conduct guides, issue templates and pull request template.
- **Python packaging metadata**: project URLs, classifiers, keywords and license metadata.

### Changed

- Removed all external fallback launchers (UTM/Hacktivator/QcFire executables and generic
  vendor launchers); operations are native or documented as unimplemented/guide-only.
- Trimmed manifests and settings to optional user-supplied paths and resources.
- Updated README, Help & Safety text and third-party notices to reflect the native stack,
  Apple unlock/jailbreak workflows, website and planned modules.
- Bumped version to `0.3.0` across package, installer, manifest and version resources.

### Fixed

- Sidebar section headings and dividers were clipped/zero-height because list item
  stylesheet padding consumed their size hints.
- Apple guided flow dialog content could clip on smaller or high-DPI screens; status,
  checklist and actions now live in a scrollable area with the activity log kept visible.
- Audit/high-DPI UI text, theme contrast, navigation ordering and help copy polish.
- Paramiko pinned below 4 to keep legacy `ssh-rsa` host-key negotiation for iOS 9 OpenSSH.
- Corrected documentation drift and minor report encoding/typo issues.

### Security

- Confirmation tokens and dry-run previews remain mandatory for destructive operations;
  Fastboot/ADB → EDL fallback requires explicit opt-in.
- Runtime-downloaded Apple tools are verified against pinned SHA-256/size metadata before
  use; nothing vendor-specific is bundled.
- Auth/SLA/DAA-protected targets and unsupported storage paths are refused rather than
  bypassed.

### Known limitations

- Native ADB/Fastboot, Qualcomm EDL writes, MediaTek BROM/DA and Huawei VCOM remain
  hardware-validation pending on matching devices.
- Apple Path A/B unlock, checkm8 on specific chips, A4 local sliver and A5/A6 DFU hardware
  flows still require owner-authorized hardware validation; modern A12+ devices enforce
  SEP/iBoot barriers documented in the reverse-engineering reports.
- Unisoc FDL read/write and Xiaomi/Huawei vendor-specific flashing are not implemented.

## [0.2.0] — 2026-12-18

### Added

- MIT License and public release preparation.
- PyInstaller one-folder build, Inno Setup installer, portable ZIP, SHA-256 checksums and
  optional signing hooks.
- CI workflow for Windows (Ruff, Mypy, pytest with coverage, compileall, pip check, package
  build, packaged smoke test and artifact upload) and tagged release workflow.
- Helper hash pinning manifest and trust verification CLI.
- Additional vendor scaffolds for MediaTek, Unisoc, Xiaomi and Huawei.
- Settings overlay, dashboard redesign, Help & Safety page and more UI tests.

## [0.1.0] — 2026-12-17

### Added

- Initial PySide6 desktop app and JSON CLI scaffold.
- Samsung modem AT operations, Qualcomm ADB/Fastboot/EDL FRP foundation.
- Apple normal-mode info, ramdisk SSH boot, activation deactivate, bootra1n ISO verify and
  raw USB writer with fake-device tests.
- Reverse-engineering evidence reports for UMT/QcFire/Hacktivator/bootra1n analysis.

[0.3.0]: https://github.com/TribeWarez/TurboFlash/releases/tag/v0.3.0
[0.2.0]: https://github.com/TribeWarez/TurboFlash/releases/tag/v0.2.0
[0.1.0]: https://github.com/TribeWarez/TurboFlash/releases/tag/v0.1.0
