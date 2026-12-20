# Apple Activation-Lock / iCloud Bypass (BobikA5 port + offline A5 / local A4)

Date: 2026-12-18
Source artifacts: `E:\net48\net48` (`BobikA5.exe` 1.1.1.0 + `win-x64\` runtime), bundled `assets/apple_bypass/`
Method: ILSpy project decompilation (`ilspycmd 9.1.0.7988`) of `BobikA5.exe`, SQLite inspection of historical `payload*`/`payload.sql`, helper CLI help/strings, trust-pin hashing, public MIT hacktiv8 payload corpus and gothrave/sliver protocol review.

## Artifact inventory (FACT)

| Artifact | Size | SHA-256 |
|---|---:|---|
| `BobikA5.exe` | 1,451,008 | `5b72604e05db4deddaca5f4ec381395afaf9378e21a031ee7804fe3fa2c09d61` |
| `win-x64\afcclient.exe` | 1,407,717 | `753ae3a1ae561f5fc9d27eb21ca4b91a056278f7d7ac4e942f7af22f039bdf57` |
| `win-x64\idevicediagnostics.exe` | 16,896 | `5ed6cc92c90f3fc55bfc0ae6a9c902df6888b5dc1ae9700366e5bb799fd3fb0d` |
| `win-x64\ideviceinfo.exe` | 19,456 | `e96550b23db37e036af5196d639634467cd1fc5efafe467cb137f16df6755676` |
| `win-x64\idevice_id.exe` | 13,824 | `40ffeb86fd7f8636180bda37b9f3c5a17a42e9a3791a65afd0ae872ff952e515` |
| `win-x64\ideviceactivation.exe` | 21,504 | `ba8fc9ebcf87d846f7863f102d63f96b040e542c70f718b85ad2072305ab884c` |
| `win-x64\A4Tethered\ideviceactivation.exe` | 128,877 | `f7364987c4583e1e2fd548657e719c53483f488db7d4ae87505e09fd3e537ad8` |
| `win-x64\payload.sql` | 17,911 | `2bc2bc270c113e2dc2ad97eb3cbcdabf2acc8790ac8307c2cc60b3832ae15544` |

The historical `win-x64\payload`..`payload7` files (122,880 bytes each) were remote-download SQLite databases; they are no longer invoked or pinned after the offline A5 replacement.

Bundled offline assets (`assets/apple_bypass/`):

- `hacktiv8_payload.sql` — MIT-licensed offline template from `overcast302/hacktiv8` (asset URL `/private/var/mobile/Media/Downloads/patched.plist`, `TARGET_PATH` placeholder).
- `patched_plists.zip` — 238 `patched.plist` files across 38 ProductTypes (`<ProductType>/<BuildVersion>/patched.plist`) from the same MIT repo (`CacheExtra` key `a6vjPkzcRjrsXmniFsm0dg` / `ShouldHactivate` = true).
- `HACKTIV8_LICENSE.txt` — upstream MIT license text.
- `sliver_record.json` — static activation-record blobs from `gothrave/sliver` `sliverPHP/sliver.php` (FairPlayKeyData, AccountTokenCertificate, DeviceCertificate, WildcardTicket, account-token RSA private key).

## Original BobikA5 flow (FACT, decompiled from `SpiderPRO.Form1`)

1. Device info via `idevice_id.exe -l`, `ideviceinfo.exe -k <key>` (ProductVersion, UniqueDeviceID, UniqueChipID, ActivationState).
2. Version routing in `AfcPutAsync`:
   - iOS `6.0`..`7.1.2`: run `A4Tethered\ideviceactivation.exe activate -s https://<backend>/sliver.php -d` from `A4Tethered\`, then `ideviceactivation.exe state` and accept output containing `FactoryActivated` or `Activated`.
   - iOS `10.3`..`10.3.4`: select `payload5`/`payload6`/`payload7`, remove `/Downloads/downloads.28.sqlitedb-shm` and `-wal`, put the payload DB, verify with `ls "/Downloads"`, restart once.
   - iOS `8.0`..`10.2.1`: select `payload`/`payload2`..`payload4`, put/ls, restart twice.
   - Other/unparsed version: `payload`, restart twice.
3. Restart wait is 90 s (`CountdownAsync(90)`). Activation verification polls `idevicediagnostics.exe mobilegestalt ShouldHactivate` (`true`/`<true/>`; quick check, 45 s wait, up to 5 attempts 15 s apart).
4. Optional iCloud fix (`IdeviceFixICloud`): read UniqueChipID/UniqueDeviceID, build `<backend>/checkm8wifi.php?ucid=<ucid>&udid=<udid>`, replace `BACKEND_URL`/`TARGET_PATH` in `payload.sql` with that URL and `/private/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sisv`, execute the SQL into `%TEMP%\downloads.28.sqlitedb`, push via AFC, remove `-shm`/`-wal`, restart with `--udid`, wait 90 s, optional 2 s wait + second restart.
5. Historical payload variants embedded these remote servers: `http://bobik.muror.qzz.io/`, `http://overcast302.dev/hacktiv8/server.php`, `https://christianmuhi7.fun/A5/Activate.php`, `http://a5bypassoss.atwebpages.com/server.php`, `http://a5.drlinhxyz.info/server.php?...`.
6. The `IdeviceMobileGestaltAsyncHD/H("hactivation")` gate (literal `KEY` token, requires `MobileGestalt`+`Success`) was treated as dead/defective and not reproduced; the effective gate is `ShouldHactivate`.

## Offline A5 replacement (implemented)

- No remote payload server or BobikA5 `payload*` files are used for A5 activation.
- Target path: iOS 10.3–10.3.4 → `/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist`; iOS 8.0–10.2.1 (and fallback) → `/private/var/mobile/Library/Caches/com.apple.MobileGestalt.plist`.
- `device/apple_bypass.py` builds `downloads.28.sqlitedb` locally from the hacktiv8 template with `TARGET_PATH` replaced; asset row becomes `url=/private/var/mobile/Media/Downloads/patched.plist`, `destination_url=file:///private/var/mobile/Media/Downloads/patched.plist`.
- Device `ProductType` + `BuildVersion` are read with `ideviceinfo.exe`; `patched.plist` is loaded from the bundled zip (`<ProductType>/<BuildVersion>/patched.plist`) or an optional `patched_plist_dir` override folder.
- Real flow: (iOS 10.3 only) remove `-shm`/`-wal` → `afcclient put patched.plist /Downloads/patched.plist` → `afcclient put downloads.28.sqlitedb /Downloads/downloads.28.sqlitedb` → `afcclient ls /Downloads` verify both → restart 2×/1× with 90 s waits → `mobilegestalt ShouldHactivate` poll. Missing plist fails before any device change. Confirmation (`CONFIRM`) and dry-run plan supported.

## Local A4 `sliver.php` server (implemented)

- `device/apple_sliver.py` starts a `ThreadingHTTPServer` on `127.0.0.1:<ephemeral>` at `/sliver.php` for the duration of the A4 `ideviceactivation activate` call.
- Accepts `application/x-www-form-urlencoded` POST fields `activation-info-base64` (base64 outer XML) or `activation-info` (outer XML), decodes the inner base64 `<data>` plist, parses SerialNumber/UDID/IMEI/MEID/DeviceClass/ActivationRandomness, validates SN length 11–12 and UDID length 40.
- Builds the account-token plist (`ActivityURL`, `ActivationRandomness`, `UniqueDeviceID`, `SerialNumber`, `CertificateURL`, `PhoneNumberNotificationURL`, `WildcardTicket`), signs it RSA PKCS#1 v1.5 / SHA-1 with the static sliver key, and returns the HTML page with the `text/x-apple-plist` protocol payload containing FairPlayKeyData/AccountTokenCertificate/DeviceCertificate/AccountTokenSignature/AccountToken plus `unbrick`/`show-settings`.
- An explicit `service_url`/`--service-url` override still targets an external `sliver.php` instead of starting the local server.

## iCloud fix endpoint (implemented local backend)

- `checkm8wifi.php` historically returned `IC-Info.sisv`. Per `j4nf4b3l/AR2SISV`, `IC-Info.sisv` (1140 bytes) is extracted from Apple-issued `FairPlayKeyData` inside an activation record: decode the `-----BEGIN CONTAINER-----` body, base64-decode the inner payload, require 1140 bytes.
- `device/apple_icinfo.py` implements `load_ic_info_bytes()` (accepts raw 1140-byte `IC-Info.sisv`, an `activation_record.plist` in XML/binary plist form, or a JSON record; default = bundled `assets/apple_bypass/sliver_record.json`) and `LocalICInfoServer` (`0.0.0.0:18080`, `GET /checkm8wifi.php?ucid=..&udid=..`, records requests, serves `application/octet-stream`). `icloud_fix` defaults to this local backend when `--service-url` is blank; external backend override remains supported.
- Real-device test (iPad2,2 iOS 9.3.5): local backend received one GET with `ucid=3895537073486&udid=c9c1833bd723d00364a27eac8b1f716bc87d2f77`, served 1140 bytes, `payload.sql`-rendered DB was pushed via AFC, two restarts completed; device remained `ActivationState=Activated` and `ShouldHactivate=true`. iCloud login/FaceTime/iMessage behavior with the bundled static record still needs on-device confirmation.
- **Apple Albert research (FACT):** after temporarily calling `mobileactivation_deactivate`, lockdownd's genuine device-signed `ActivationInfo` had `ActivationState=Unactivated`, `FMiPAccountExists=true`; posting it (multipart, `InStoreActivation=false`, `AppleSerialNumber`, `IMEI`, `activation-info`) to `https://albert.apple.com/deviceservices/deviceActivation` returned an `FMIPLockChallenge` page (device is Apple-ID/Find-My locked). A record11-style request signed with the public leaked key (actual device fields, ActivationState Unactivated, FMiP false) returned `Verification Failed` on both `deviceservices` and `ALUnbrick.woa` endpoints (arbitrary-SN record generation is patched). Therefore a device-specific Apple-issued activation record cannot be generated without Apple ID credentials/GSX unlock; `--ic-info-file` allows supplying a valid record/IC-Info from an authorized source.
- Historical `https://bobik.muror.qzz.io/` returned HTTP 530 during analysis (2026-12-18).

## Runtime confirmation status

- **Hardware activation verified:** connected iPad 2 (`iPad2,2`, iOS 9.3.5 build `13G36`, ECID `0x0000038b001a7d4e`, serial `DN6G52U7DKNV`) was activated twice with the offline A5 flow (after a temporary `mobileactivation_deactivate` research step); `ideviceinfo` reported `ActivationState=Activated` and `mobilegestalt ShouldHactivate` returned `<true/>` after final reboot.
- Automated coverage: version/target routing, bundled 238-plist corpus lookup, offline SQLite schema/rows, full A5 offline command flow with captured pushed DB/plist, missing-plist failure, iOS 10.3 sidecar cleanup, local sliver HTTP roundtrip + plist/token/signature checks, A4 local-flow orchestration, IC-Info extraction (XML/binary/JSON/raw), local IC-Info HTTP server + plugin flow, zero-request failure, external iCloud fix, trust/confirmation gates.
- A4 local sliver activation and other iOS 8–10.3.4 models remain hardware-unverified.

## Sources

- `overcast302/hacktiv8` (MIT): `exploits/itunesstored/itunesstored.py`, `payload.sql`, `plists/<ProductType>/<BuildVersion>/patched.plist`, `LICENSE`.
- `gothrave/sliver`: `sliverPHP/sliver.php` (wire protocol and static record blobs).
- `j4nf4b3l/AR2SISV`: README describing `FairPlayKeyData` → 1140-byte `IC-Info.sisv`.


## Mode B chosen (offline A5 `ShouldHactivate`) + read-only record helper (2026-12-18)

- `device/apple_activation.py`: `verify_activation_record` validates required activation-record keys, verifies `AccountTokenSignature` over `AccountToken` using the `AccountTokenCertificate` RSA public key (PKCS#1 v1.5/SHA-1; confirmed against the public record11 sample), parses OpenStep `AccountToken` fields (SerialNumber/UniqueDeviceID/...), matches optional expected UDID/serial, and derives the 1140-byte `IC-Info.sisv` from `FairPlayKeyData`. Certificate subject/issuer/expiry are reported; Apple root anchoring is left to callers. Forging Apple signatures is impossible and not implemented.
- `activation_status` reports lockdownd `ActivationState` + MobileGestalt `ShouldHactivate`; `mobilegestalt_patch` provides the programmatic `CacheExtra["a6vjPkzcRjrsXmniFsm0dg"]=true` plist transform. **Mode B (offline A5 payload / MobileGestalt `ShouldHactivate`) is the chosen and only hardware-verified activation path** for the connected iPad2,2 (Albert returned `FMIPLockChallenge`; no valid Apple-signed record obtainable).
- Mode A installation was dropped: `activation_record_install`, `record-install` CLI, and the UI dialog were removed after reviewing Legacy-iOS-Kit `resources/`, which independently corroborates the iOS 9.3+ record paths and the `ShouldHactivate` key but contains no `iPad2,2` `13G36` record or iOS 9.3.5 hacktivation bundle (its hacktivation path is iOS ≤7/A4-only and GPL-3.0). `verify_activation_record` / `record-verify` remains read-only to validate a user-supplied record and export `IC-Info.sisv` for `icloud_fix`.
