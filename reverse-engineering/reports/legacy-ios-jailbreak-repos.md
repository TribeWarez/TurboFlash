# Legacy iOS jailbreak / untether repository audit (2026-12-18)

Scope: shallow-cloned and inspected the LukeZGD-related repositories listed by the user
(`EverPwnage`, `EverUntether`, `EverUntether Migrator`, `g1lbertJB`, `aquila-app`,
`TNS Sockport`, `MeridianFix`, `p0insettia plus`, `JailbreakMe 4.0 rehost`, `primepwn`,
`Cydia Webview Modifier`, plus `staturnzz/aquila`, `LukeZGD/socket` and `LukeZGD/daibutsuCFW`)
and cross-checked them against `Legacy-iOS-Kit` `restore.sh`/`resources/` and the current
TurboFlash Apple implementation.

## Bottom line

- **None of these repositories contains an Apple-signed activation record, `IC-Info.sisv`,
  `checkm8wifi.php`, or an iCloud account/activation bypass.** They are jailbreak / untether /
  bootrom / bootstrap projects.
- The only `ShouldHactivate` references found are read-only MobileGestalt checks inside
  `gssc` and `melderhelper` binaries shipped in the bootstrap tarballs
  (`bootstrap.tar`, `melder.tar`) — not a bypass.
- For the connected iPad 2 (`iPad2,2`, iOS 9.3.5, build `13G36`, A5), **EverPwnage** is the only
  listed project that explicitly covers this version/SoC family:
  - It supports 32-bit iOS 7.0-9.3.6; for `xnu-3248.61` (9.3.5-9.3.6) `postjailbreak_untether()`
    extracts `iocaste.tar` and runs `/usr/bin/iocaste install`.
  - Prebuilt IPA asset exists in GitHub releases (`EverPwnage-v2.0.3.ipa`, 16,908,118 bytes);
    the repo itself contains source plus payload tars (`bootstrap.tar`, `melder.tar`,
    `openssh.tar`, `openssl.tar`, `sshdeb.tar`, `untether.tar`, `everuntether.tar`,
    `iocaste.tar`, `aquila_7.tar`, `truststore.tar`, `launchctl`).
  - Installing it still requires IPA signing/sideloading (PlumeImpactor / Apple ID or equivalent),
    which TurboFlash does not implement; repo build uses Xcode with `CODE_SIGNING_REQUIRED=NO`.
  - `iocaste` source is external (`staturnzz/iocaste`); only the prebuilt `iocaste.tar` is in
    EverPwnage.
- `JailbreakMe 4.0 rehost` (`LukeZGD/jbme4`) covers only iOS 9.1-9.3.4 32-bit. Its root
  `index.html` now redirects to `http://carbon.sep.lol`; `semiuntethered.html` and
  `untethered.html` remain, but `payload/offsets.json` SHA-256 does not match the value
  printed in the HTML (`24efafd9...` actual vs `bd1d4d16...` documented). Carbon is the
  current recommendation in Legacy-iOS-Kit `restore.sh` for 9.3.5/9.3.6 and is not in the
  listed repos (and `https://carbon.sep.lol` failed TLS validation from this machine).
- `primepwn` does **not** implement a checkm8/A5 exploit; it implements `steaks4uce`
  (iPod touch 2), `limera1n` (iPhone 3GS / iPod touch 3), `SHAtter` (A4 devices) and can send
  an image to an already-pwned A5/A6/A12/A13 device (`ipwndfu -l` equivalent). For iPad2,2 A5
  you still need checkm8-a5 hardware (RP2040/Pi Pico) or a jailbroken kDFU path before it can
  send an image.

## Per-repository inventory

| Repository | Present / scope | Missing or external parts | License | Relevance to TurboFlash / iPad2,2 9.3.5 |
|---|---|---|---|---|
| `LukeZGD/Legacy-iOS-Kit` | `restore.sh` plus `resources/` (SSH ramdisk tars, iOS 8 iBEC/iBSS patches, legacy jailbreak tars, `FirmwareBundles`, manifests, `primepwn`/tools scripts) | No `iPad2,2` 9.3.5/9.3.6 record or jailbreak bundle; `restore.sh` directs 9.3.5/9.3.6 to Carbon and iOS 10 to `socket` | GPL-3.0 | Reference implementation for jailbreak/ramdisk/restore; GPL prevents direct code copy into MIT TurboFlash |
| `LukeZGD/EverPwnage` | 32-bit iOS 7.0-9.3.6 untethered jailbreak app; source + all payload tars; release IPA v2.0.3 (16.9 MB) | Prebuilt IPA only in releases, not git; `iocaste` source external; Xcode/signing required to rebuild; GPL-3.0 | GPL-3.0 | Direct match for iPad2,2 9.3.5 if sideloading/signing is available; uses `oob_entry` + `daibutsu` + `iocaste` |
| `LukeZGD/EverUntether` | Untether for iOS 8.0-9.3.4 (A5/A6 8.0-8.2 via `everuntether`, iOS 8.3-9.1 via `haxx_overwrite`, etc.); prebuilt `haxx_overwrite`, `untether.tar` templates, payload tars | No GitHub releases; `supported.md` marks many device/version combos `--` or `untested`; does not cover 9.3.5-9.3.6 (iocaste does); `jsc_untether` external | MIT (Dora2) | Not for 9.3.5 directly; payload tars already embedded in EverPwnage |
| `LukeZGD/everuntether-migrator` | Debian postinst migration from EtasonJB/HomeDepot/openpwnage to EverUntether; includes `haxx_overwrite` | Only migration, not fresh jailbreak; no release assets; no LICENSE file | none | Not needed for fresh iPad2,2 9.3.5 |
| `g1lbertJB/g1lbertJB` | iOS 5.0-6.1.2 jailbreak; C tool + payload binaries for many builds + `evasi0n`/`aquila` payloads + untether sources; release zips for Windows/Linux/macOS v1.1.4 | `untethers/theos` git submodule uninitialized (`theos.tar.gz` present); release binaries not in git; needs autotools/libimobiledevice to build | GPL-3.0 | Older iOS 5/6 only; not 9.3.5 |
| `LukeZGD/aquila-app` | iOS 6.0-6.1.2 sideload app version of Aquila; Xcode source + `resource/` payloads (bootstrap, amfi bypass, tar, installer, configs); release IPAs (v1.2.2 variants) | IPA only in releases; Xcode/signing needed to build; uses `oob_entry` exploit | MIT | Older iOS 6 only; payload structure similar to EverPwnage |
| `LukeZGD/tns-sockport` | TotallyNotSpyware fork for 64-bit iOS 10; web frontend (`root/`), prebuilt `payload` (548,984 bytes), `glue`/Meridian sources, JSC patch offsets, bootstrap `DH.tar.xz` | `glue/dep/doubleH3lix` submodule uninitialized; rebuilding `payload` needs `git submodule update --init` + `jailbreak.patch` + Xcode; no release assets | BSD-style (Niklas Baumstark / Jake Blair) | iOS 10 64-bit only; not 9.3.5 / A5 |
| `LukeZGD/MeridianFix` | iOS 10.x 64-bit Meridian fork; Xcode source + libs + bootstrap tars; release IPAs (substitute/substrate v0.10.1) | IPAs only in releases; Xcode + `ldid` needed to rebuild; no activation code | MIT | iOS 10 64-bit only; not 9.3.5 |
| `LukeZGD/p0insettia-plus` | iPhone 5 (iPhone5,1-5,4) iOS 10.3.4 checkm8 semi-tethered/semi-untethered/untethered; prebuilt macOS/Linux tools (`hfsplus`, `irecovery`, `xpwntool`, `idevicerestore`, `partialzip`, `untether`), `reloader_v1.0_beta.ipa`, payload tars/iboot hooks, injection bundles | **Requires user-supplied iOS 7.1.x SHSH blob** (`shsh/.a` is empty placeholder); untether workflow requires pwned DFU; no release assets | GPL-3.0 | iPhone 5 iOS 10.3.4 only; no 9.3.5 or iPad2,2 |
| `LukeZGD/jbme4` | Static web JailbreakMe 4.0 rehost for 32-bit iOS 9.1-9.3.4 (semi-untethered + untethered EverUntether variant); `stage1.bin`, `payload/{tar,launchctl,offsets.json,Cydia.tar}`, `untethered/Cydia.tar` | `index.html` redirects to Carbon (9.3.5/9.3.6 not supported here); `payload/offsets.json` hash mismatch vs page; no LICENSE | none | Not 9.3.5; superseded by Carbon |
| `LukeZGD/primepwn` | C implementations of `steaks4uce`, `limera1n`, `SHAtter`; image send for already-pwned A5/A6/A12/A13; release zips available | No checkm8/A5 exploit; build needs libirecovery; release binaries only in GitHub releases; GPL-3.0 | GPL-3.0 | Useful only for A4 pwn or sending images after another pwn method; A5 iPad2,2 needs checkm8-a5 hardware |
| `LukeZGD/CydiaWebviewModifier` | Theos tweak to change Cydia webview URL (https/http/custom mirror); release deb v1.0 | Built deb only in releases; no activation/exploit code | MIT | Post-jailbreak Cydia connectivity tweak only |
| `staturnzz/aquila` | Upstream Aquila CLI for iOS 4.3-7.1.2; Windows/macOS releases (2.1.1) | Not in the original list; source of `aquila-app` payloads/AMFI bypass | MIT | iOS 4.3-7.1.2; not 9.3.5 |
| `LukeZGD/socket` | iOS 10 32-bit jailbreak (`staturnzz/socket` fork) with bootstrap/Melder/procyon debs; referenced by Legacy-iOS-Kit for iOS 10 | Not in the original list; release/binaries? sources only | MIT | iOS 10 only; not 9.3.5 |

## Verification details

- Inspected repo HEADs and tags/releases via GitHub API on 2026-12-18:
  - `EverPwnage` v2.0.3 (2026-11-18), `EverUntether` v1.3.6, `g1lbertJB` v1.1.4,
    `aquila-app` v1.2.2, `MeridianFix` v0.10.1, `primepwn` latest, `CydiaWebviewModifier` 1.0.
  - `EverPwnage` source uses `oob_entry` exploit, `daibutsu` kernel patches, and
    `postjailbreak_untether()` selects `iocaste.tar` for kernel version containing `3248.61`,
    `everuntether.tar` for other `3248`/`3247` and A5(X) `2783`, and `untether.tar` for A6(X)
    `2784`/`2783`; `aquila_7.tar` for `2423` (iOS 7).
  - Extracted strings from bootstrap `gssc` / `melderhelper` confirmed only
    `/usr/lib/libMobileGestalt.dylib` + `ShouldHactivate` lookup, no record generation or
    filesystem write logic for activation.
  - `primepwn.c` CPID switch handles `0x8720`, `0x8920`, `0x8922`, `0x8930` for the three
    bootrom exploits and image-send logic for pwned devices; it does not implement the
    A5/A6/A7-A11 checkm8 payload (`gaster`/`checkm8-a5` remains separate).
  - `jbme4` `stage1.bin`, `payload/launchctl`, `payload/tar`, `payload/Cydia.tar` and
    `untethered/Cydia.tar` match their documented SHA-256; `payload/offsets.json` does not
    (`24efafd9521f7579693a367afb37c618735b2fb8b28572898fe30cad9ea69f71` actual vs
    `bd1d4d164a0818499ad535f7dcc44c5412f1649ffce32afc6b47e38f921c1a98` in both HTML pages).

## Implications for TurboFlash

1. **Mode B / iCloud fix is unaffected.** These repositories do not provide the missing
   activation record or iCloud backend pieces. TurboFlash should keep Mode B
   (`activation_bypass` offline A5 + `mobilegestalt_patch`/`activation_status`) as the
   supported activation path.
2. **Post-activation gaps identified (now implemented in Phase 16 below):** the missing
   TurboFlash pieces relative to these repos were:
   - IPA signing/sideload flow (needed to install `EverPwnage-v2.0.3.ipa`, `aquila-app`,
     `MeridianFix` IPAs, `p0insettia` reloader) — TurboFlash had no sideload operation at
     audit time;
   - a jailbreak/untether orchestration layer (push bootstrap/OpenSSH/Melder/Cydia payloads,
     install untether, reboot verification);
   - BootROM/DFU support for A4/A5/A6 (`primepwn` or equivalent, plus checkm8-a5 hardware for
     A5), and A5/A6 ramdisk/iBSS generation;
   - SHSH blob handling for `p0insettia-plus` untether;
   - an optional Cydia webview URL patch/deb install.
3. **Licensing:** `EverPwnage`, `g1lbertJB`, `p0insettia-plus`, `primepwn` and Legacy-iOS-Kit
   are GPL-3.0; copying their code/assets into MIT TurboFlash would require a deliberate
   licensing decision. Prefer external pinned release downloads or clean-room protocol work.
4. **External repos not in the user list but needed to complete the iOS 9.3.5 story:**
   `staturnzz/iocaste` (iOS 9.3.5-9.3.6 untether source), `staturnzz/oob_entry` (exploit
   source), `staturnzz/jsc_untether`, and `Carbon` / `LukeZGD/checkm8-a5` (web jailbreak and
   A5 hardware pwn paths). `EverPwnage` embeds prebuilt `iocaste.tar`, so its IPA works
   without cloning `iocaste`, but source-level integration would need the upstream repo.

## Implemented in TurboFlash (Phase 16)

The missing post-activation pieces identified above are now implemented clean-room without
bundling GPL binaries:

- `device/apple_jailbreak.py`: IPA inspection (Info.plist/Mach-O/signature flags), `.deb`
  metadata, SHA-256 verified runtime tool downloads/extraction, jailbreak/untether routing
  (EverPwnage/`iocaste` for iPad2,2 9.3.5, Aquila/g1lbertJB, Socket/MeridianFix,
  p0insettia-plus notes), and DFU CPID/checkm8-a5 planning.
- Apple operations/CLI/UI: `fetch_tools`, `sideload_ipa` (PlumeSign sign+register +
  `ideviceinstaller`), `jailbreak_status` (now also detects Cydia/Melder/EverPwnage
  installed apps via `ideviceinstaller -l`), `jailbreak_prepare` (auto: Carbon web
  jailbreak at `http://carbon.sep.lol/` for 32-bit iOS 8.0-9.3.6 with `iocaste`
  untether via Cydia; explicit `method=everpwnage` sideloads pinned EverPwnage v2.0.3
  IPA after activation check), `dfu_status`, `dfu_pwn` (A4 `primepwn`; A5/A6 external
  checkm8-a5 detection/guidance), `dfu_send_image` (primepwn image upload to pwned
  DFU), `deb_install` (SSH + `dpkg -i`, preset `cydia-webview`).
- Runtime downloads go to `%LOCALAPPDATA%\TurboFlash\apple_tools` with pinned
  SHA-256/size and trust-manifest entries; PlumeSign (MIT), primepwn (GPL-3.0),
  EverPwnage (GPL-3.0), and CydiaWebviewModifier (MIT) are not redistributed.
- Tests: 215 passed; hardware validation of Carbon/untether, A4/A5/A6 DFU and SSH deb
  install remains pending.

## Real iPad2,2 iOS 9.3.5 hardware finding (2026-12-18)

1. PlumeSign v2.7.3 login (`oz@tribewarez.com`, Xcode Free Provisioning Program),
   device registration, and signing all succeeded; produced `EverPwnage-signed.ipa`
   (17,392,268 bytes) with a valid profile (team `GJ93G6R3BD`, UDID
   `c9c1833bd723d00364a27eac8b1f716bc87d2f77`, `get-task-allow`, `DER-Encoded-Profile`,
   bundle ID `com.lukezgd.everpwnage.GJ93G6R3BD`).
2. Both `ideviceinstaller -i` and `go-ios install` failed at 40% (`VerifyingApplication`)
   with `ApplicationVerificationFailed` `0xe800800d`. Device syslog during install:
   `online-auth-agent[181] <Error>: MIS: Could not find device identity, got error -25300`
   then `MIS: Could not perform authorization` and
   `installd: MIS: Auth agent contact failure (entitlement status 0)`.
3. Device/PC clocks were correct (2026-12-18 22:51). Installing and trusting
   `AppleWWDRCAG3.cer` via a local configuration profile (`ios.exe profile add`) did not
   change the error; profile was removed afterwards (`ios.exe profile remove`).
4. This aligns with the EverPwnage v2.0.3 release note ("Sideloading the app on iOS 9
   may encounter app verification issues. This is an Apple/iOS 9 issue") and the
   Legacy-iOS-Kit #1319 report (iOS 9.3.5 MIS/CMS verification errors).
5. **Pivot:** the planner and `jailbreak_prepare` default to the **Carbon web jailbreak**
   (`http://carbon.sep.lol/`, WebKit exploit run in device Safari, 32-bit iOS 8.0-9.3.6;
   no sideload/MIS), followed by `iocaste untether` from Cydia on 9.3.5/9.3.6 (iOS
   8.0-9.3.4 are untethered via Carbon/EverUntether). EverPwnage IPA sideload remains
   available with `method=everpwnage` (iOS 7.x or future iOS 9 fix).
