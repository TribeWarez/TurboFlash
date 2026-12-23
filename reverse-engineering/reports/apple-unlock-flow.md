# tr4mpass Unlock Flow → TurboFlash Apple Module Integration

Date: 2026-12-20
Source investigated: `G:\projects\tr4mpass` (C99, `main.c` + `src/bypass/*`,
`src/activation/*`, `src/exploit/*`, `src/device/*`, `include/device/chip_db_table*.h`,
`src/exploit/payload/gaster_payloads.h`, `tests/integration/test_path_a_e2e.c`,
`tests/integration/test_path_b_e2e.c`, `26.3-vulnerability.md`, `research/fix-issues-hw-usability.md`).
Target: `G:\projects\TurboFlash` Apple module (`src/turboflash/plugins/apple.py`,
`src/turboflash/device/apple_*.py`, CLI/UI/tests).

## 1. tr4mpass flow inventory (FACT from C source)

### Entry point (`src/main.c`, `src/cli/cli_flags.c`)

- Detects DFU (VID `05AC`/PID `1227`, libusb serial descriptor -> CPID/ECID) or
  normal-mode lockdownd device.
- Default: registers `path_a_module` (`path_a_checkm8`) and `path_b_module`
  (`path_b_a12plus`), auto-selects by device fields, or `--force-path-a` /
  `--force-path-b`; `--dry-run` prints the selected module only.
- Mode flags: `--detect-only`, `--activate-only` (Albert online activation),
  `--probe-albert` (IngestBody dump + drmHandshake only), `--cpid`/`--ecid`
  overrides applied only when the device value is 0.
- Pipeline flags map to env vars: `--ramdisk`, `--ibss`, `--ibec`, `--devicetree`,
  `--trustcache`, `--patched-mad`, `--ssh-host/port/user/password`,
  `--signing-key`, `--ssh-timeout`.

### Path A — `path_a_checkm8` (`src/bypass/path_a.c`)

`probe`: chip is checkm8-vulnerable (A5-A11) and device is in DFU.
`execute` (8 steps):

1. `checkm8_exploit` (`src/exploit/checkm8.c`): up to 3 attempts; fast-path if
   already PWND; re-enumerates USB after attempts. `exploit_deliver` runs
   stages reset → setup → spray → patch.
   - `checkm8_stage_reset` (`checkm8_stages.c`, `dfu_proto.c`): GETSTATUS loop
     up to 10 retries; ERROR → CLRSTATUS; MANIFEST-WAIT-RESET → CLRSTATUS+ABORT;
     other non-idle → ABORT; assume idle if every GETSTATUS times out.
   - `checkm8_stage_setup`: async DFU_DNLOAD(0x800 zeros) with rotating abort
     timeout (5→0..5 formula), cancel; when transferred < `config_overwrite_pad`,
     send (pad−sent)-byte zero request `bmRequestType=0x00,bRequest=0x00`; expect
     STALL (libusb PIPE / -9) = UAF triggered; on retry send 0x40-byte recovery
     DNLOAD. Max 50 retries.
   - `checkm8_stage_spray`: `config_large_leak` chips send stalls then CLRSTATUS;
     otherwise chip-specific paths: `0x7000/0x7001/0x7002/0x8000/0x8003` use
     stall+leak+no_leak loop; other chips run `checkm8_stall`, `config_hole`
     no-leak holes, final leak+no-leak, then CLRSTATUS with `3*0x40+1` bytes;
     1 s drain delay. GET_DESCRIPTOR string index 10, wValue `(3<<8)|iSerial`.
   - `checkm8_stage_patch`: build payload (`checkm8_payload.c`) from gaster
     payload blobs: ARMv7 header (52 B) + `payload_notA9_armv7` + handler
     (28 B); A9 (0x8000/0x8003) header (104 B) + `payload_A9`; notA9 64-bit
     header (96 B) + `payload_notA9`; TLBI chips (`tlbi != 0`) prepend ROP chain
     at `offsetof(dfu_callback_t,callback)=0x20` and TTBR0 patch values at
     `ttbr0_vrom_off` / `ttbr0_sram_off`, main code starts at
     `ttbr0_sram_off+16`. Overwrite via `0x02,0x03,0,0x80` (PIPE or TIMEOUT
     accepted), payload in 0x800 chunks via `0x21,DFU_DNLOAD,wValue=0`,
     16-byte zero suffix, zero-length DNLOAD, 3× GETSTATUS (200 ms), USB reset.
2. `checkm8_verify_pwned`: serial contains `PWND:`.
3. `path_a_load_ramdisk` (`path_a_ramdisk.c`, `path_a_ramdisk_poll.c`):
   requires iBSS/iBEC/DeviceTree/ramdisk (+ optional trustcache); send iBSS in
   pwned DFU, close, wait 0.2 s + reconnect loop (0.5 s poll, timeout 120 s),
   send iBEC, `go`, reconnect, send devicetree, trustcache (optional), ramdisk,
   `bootx`, close, poll `127.0.0.1:<ssh_port>` (default 2222) for SSH.
4. `path_a_jailbreak` (`path_a_ssh.c`): root/alpine SSH; mount apfs
   `/sbin/mount -u -w -t apfs /dev/disk0s1s1 /mnt1`, fallback hfs;
   `/usr/bin/nvram auto-boot=false`; `/usr/bin/jbinit --patch-amfi
   /mnt1/usr/lib/dyld` (or env override) required; `ls -la
   /mnt1/usr/libexec/mobileactivationd` required.
5. `path_a_replace_mobileactivationd`: backup `.bak`, SCP upload patched binary
   mode 0755, `chmod 755`, `chown 0:0`, verify `stat -c '%a %U:%G'` contains 755.
6. `path_a_activate`: `record_build` (standard record: AccountToken XML data,
   empty cert placeholders unless lockdownd client available, FairPlayKeyData
   empty, ack-received/unbrick true, AccountTokenSignature ECDSA P-256/SHA-256
   via `$TR4MPASS_SIGNING_KEY` if set) → `record_to_xml` →
   `activation_submit_record` → `mobileactivation_activate` =
   `HandleActivationInfoRequest`.
7. `deletescript_run` (`bypass/deletescript.c`, `afc_utils.c`): over
   `com.apple.afc2`: rename `/Applications/Setup.app` → `.bak` (missing is OK),
   write `/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist`,
   purge `/var/root/Library/Lockdown/activation_records` and
   `/var/mobile/Library/mad/activation_records`, clear
   `/var/mobile/Library/Caches/com.apple.purplebuddy`; any step error → fail.
8. `activation_is_activated`: `mobileactivation_get_activation_state` ==
   `"Activated"`.

### Path B — `path_b_a12plus` (`src/bypass/path_b.c`, `path_b_identity.c`)

`probe`: not checkm8-vulnerable (A12+) and in DFU. `execute` (10 steps):

1. `step_reboot_to_recovery`: send DFU_ABORT (`0x21,6,0,0`), release handle,
   poll libusb for Apple PID `0x1281` every 2 s up to 60 s.
2. `path_b_manipulate_identity`: read serial, append `" PWND:[checkm8]"` if not
   present, write via iRecovery `setenv serial-number <serial>` (+ `saveenv`,
   non-fatal), verify marker (read-back failure tolerated; missing marker fails).
3. `step_reboot_to_normal`: open recovery by ECID, `irecv_reboot`, poll
   normal-mode `idevice_id` up to 90 s, reconnect lockdownd + query info.
4. `signal.c`: classify IMEI/MEID (`none/gsm/meid/dual`), carrier ID prefers
   MEID, `can_preserve` true when cellular fields exist.
5-7. `session_get_info` (`CreateTunnel1SessionInfoRequest`) →
   `session_drm_handshake` offline local response (`FDRBlob`/`SUInfo`/
   `HandshakeResponseMessage` echo/`serverKP` empty/`UniqueDeviceID`) or online
   POST to `https://albert.apple.com/deviceservices/drmHandshake` with
   `application/x-apple-plist` + UA `iOS Device Activator
   (MobileActivation-592.103.2)` → `session_create_activation_info`
   (`CreateTunnel1ActivationInfoRequest` with XML data of handshake response +
   `BasebandWaitCount=90`).
8. `record_build_a12` (standard fields + `ECID`, `HardwareModel`, `ChipID`,
   empty `RKCData`/`SepNonce`, `SessionMode=true`) → `session_activate` =
   `mobileactivation_activate_with_session` (`HandleActivationInfoWithSessionRequest`).
9. `deletescript_run` (non-fatal).
10. `activation_is_activated` verify.

### Online activation / probe (`src/activation/session_online.c`)

- `--activate-only`: session info → online drmHandshake → activation info →
  POST `activation-info=<urlencoded XML>` (urlencoded) to
  `https://albert.apple.com/deviceservices/deviceActivation` → activate with
  session → verify.
- `--probe-albert`: decode CollectionBlob plist → dump `IngestBody` key/values,
  report HandshakeRequestMessage size, POST drmHandshake only, list response
  keys; stops before deviceActivation (FMIP check).

### Data tables

- `include/device/chip_db_table*.h`: 25 CPID rows (A6/A6X/S5L8947/S1P/S2/T1/
  S3/A7/A8/A8X/A9/A9X/A10/A10X/A11/T2 + A12..A17P non-vulnerable placeholders)
  with gaster offsets, leak/hole/overwrite-pad config, ROP gadgets.
- Note: A5/A5X CPIDs (`0x8940/0x8942/0x8945`) are not present in the current
  tr4mpass table even though README mentions A5; ported faithfully (25 rows),
  so unknown CPIDs require an explicit supported CPID or fail clearly.
- `src/exploit/payload/gaster_payloads.h`: `payload_A9`, `payload_notA9`,
  `payload_notA9_armv7`, `payload_handle_checkm8_request`,
  `payload_handle_checkm8_request_armv7`, PWND tag `" PWND:[checkm8]"`.

## 2. Known research constraints (from tr4mpass docs/tests)

- `26.3-vulnerability.md`: iOS 26.2+ mobileactivationd removed factory
  activation commands; only 6 commands remain, activation nonce is enforced,
  SEP seals activation state; Path A and Path B are not expected to activate
  modern (26.3+) devices.
- `tests/integration/test_path_b_e2e.c`: SEP nonce barrier expected to reject
  A12+ `HandleActivationInfoWithSessionRequest`; activation failure must be
  surfaced, not swallowed.
- `research/fix-issues-hw-usability.md`: Path B SET_DESCRIPTOR identity
  manipulation was an earlier fiction replaced by recovery-mode setenv; SSV on
  iOS 15+ invalidates rootfs mobileactivationd patches on normal boot.
- Implementation choices in this port:
  - AccountTokenSignature signs the raw AccountToken bytes (consistent with
    `apple_activation.verify_activation_record` and Apple semantics; the C
    helper's `plist_to_xml(data)` wrapper is not reproduced).
  - Live certificate extraction over lockdownd is attempted and falls back to
    empty placeholders on failure (matching C's placeholder behavior).
  - Path A/A12 record builders share SEP-sealed fields as empty data blobs.

## 3. Integration mapping in TurboFlash

| tr4mpass module | TurboFlash implementation |
|---|---|
| `chip_db_table*.h` / `chip_db.c` | `device/apple_chip_db.py` (generated 25-row `ChipInfo` table, lookup helpers, ARMv7 set) |
| `payload/gaster_payloads.h` | `device/apple_payloads.py` (byte-identical blobs) |
| `exploit/checkm8*.c`, `dfu_proto.c` | `device/apple_checkm8.py` (`PyUsbDfuTransport`, libusb ctypes async `dnload_abort`, `checkm8_stage_reset/setup/spray/patch`, `assemble_payload`, `checkm8_pwn`) |
| `activation/record.c`, `signer.c`, `cert_extract.c` | `apple_unlock.build_activation_record/build_account_token/signer_ecdsa_sign/verify`, `NativeUnlockRuntime.extract_certificates` |
| `activation/session.c`, `session_online.c` | `apple_unlock.build_offline_handshake/append_baseband_wait/http_post_raw/online_drm_handshake/online_device_activation/probe_albert/extract_ingest_body` |
| `bypass/signal.c` | `apple_unlock.signal_detect_type/can_preserve/get_carrier_id/info` |
| `bypass/deletescript.c`, `afc_utils.c` | `apple_mux.afc_service(SERVICE_AFP2)`, `AfcClient.rename`, `apple_unlock.run_deletescript` |
| `bypass/path_a_ramdisk*.c`, `path_a_ssh*.c`, `path_a.c` | `NativeUnlockRuntime.load_ramdisk/ssh_run/ssh_upload/start_ssh_tunnel/wait_ssh`, `apple_unlock.ssh_jailbreak_steps/replace_mobileactivationd/run_path_a` |
| `bypass/path_b*.c` | `NativeUnlockRuntime.dfu_abort_to_recovery/read_recovery_serial/set_recovery_serial/reboot_recovery_to_normal`, `apple_unlock.run_path_b` |
| `main.c` CLI/list/bypass runner | plugin ops `unlock_status`, `unlock_flow`, `online_activate`, `probe_albert`; CLI `apple unlock-status|unlock-flow|online-activate|probe-albert`; UI dialogs + Help/README/PLAN |
| `activation/activation.c` + libimobiledevice mobileactivation | `apple_mux._mobileactivation_command` reworked with extra keys, XML-data serialization for `CreateTunnel1ActivationInfoRequest` and `HandleActivationInfoWithSessionRequest` (`ActivationResponseHeaders`), `apple_mux.activate_with_session` |

### Operations and inputs

- `unlock_status` (SAFE): probe DFU/normal, chip/path plan, PWND, signal.
- `unlock_flow` (DESTRUCTIVE, CONFIRM, experimental): `path auto|a|b`,
  `cpid`/`ecid` overrides, ramdisk image overrides (`ibss`, `ibec`,
  `devicetree`, `trustcache`, `ramdisk`; auto lookup under
  `apple_ramdisk_dir/<ProductType>/`), `patched_mad` (or tools-folder default),
  SSH host/port/user/password/timeout, `signing_key`, `jbinit_patcher`,
  `session_mode offline|online`; dry-run plan lists missing ramdisk files.
- `online_activate` (DESTRUCTIVE, CONFIRM, experimental): tr4mpass
  `--activate-only`.
- `probe_albert` (CAUTION, experimental): IngestBody + drmHandshake probe.
- Settings defaults added: `apple_ssh_user`, `apple_ssh_password`,
  `apple_signing_key`, `apple_patched_mad`.

### Tests (`tests/test_apple_unlock.py`, 14 tests; full suite 301 passed)

- Chip table/path selection/overrides, signal detection.
- Payload assembly for A9 / A10+ / ARMv7 / TLBI ROP+TTBR0 patching.
- checkm8 stages with fake transport: reset, setup (STALL success + 50-retry
  failure), spray hole/leak/no-leak and CLRSTATUS, patch overwrite/payload/
  finalize/reset, end-to-end `checkm8_pwn`, non-vulnerable refusal.
- Record builders/ECDSA sign/verify, offline handshake, online HTTP helpers,
  IngestBody/probe.
- Deletescript success/missing Setup.app/failure; ramdisk resolution/missing.
- Path A happy + checkm8 fail, missing ramdisk, mount failure, upload failure,
  deletescript failure, verification failure.
- Path B offline + online, identity marker skip/verify, recovery/verification
  failures.
- Online activation/probe orchestration, plugin confirmation/dry-run/fake
  runtime real runs, CLI arg parsing + dry-run JSON, mobileactivation XML-data
  wire helper checks.

## 4. Hardware validation status

Not performed. Native checkm8 async-transfer code paths and real devices
(A5-A11 for Path A, A12+ for Path B, Albert online activation) require
owner-authorized hardware. Notes: Path A activation submit runs while the
ramdisk context is booted (same as the C flow); a normal-mode reboot may be
needed on real devices for `mobileactivation` service availability. Path B
records are expected to be rejected on SEP/nonce-enforcing iOS 26.2+ devices.
