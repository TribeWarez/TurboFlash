# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x | Yes |
| < 0.3 | No |

## Reporting a vulnerability

Please do **not** open a public GitHub issue for security-sensitive reports. Use GitHub's
**Report a vulnerability** / private security advisory flow on the
[TribeWarez/TurboFlash](https://github.com/TribeWarez/TurboFlash/security/advisories/new)
repository, or contact the maintainers privately through the repository's security
contact channels.

Include enough detail to reproduce and assess the issue:

- Affected version and component (GUI page, CLI subcommand, device protocol, packaging).
- Impact and prerequisites (driver state, Administrator rights, connected device mode).
- Minimal reproduction steps with fake/sanitized data where possible.
- Suggested mitigation or fix if you have one.

Please redact device serial numbers, IMEI/MEID, ECID/UDID, Apple activation records,
account tokens, signing keys/certificates and other personal data.

## Scope

In scope:

- Verification bypasses in TurboFlash's own trust pinning, confirmation-token gates,
  dry-run paths, path traversal checks or bundle/resource handling.
- Unsafe filesystem/USB behavior such as writing to system/boot/non-USB disks, overwriting
  user files through crafted firmware packages or archive extraction issues.
- Secret leakage in logs, UI, CLI JSON output or crash paths (for example unlock codes,
  signing keys or activation records).
- Dependency or packaging issues in the produced Windows artifacts.
- Web/static-site issues in `docs/` (for example script injection, misleading download
  links or leaked private data).

Out of scope:

- Requests to bypass vendor authentication (UMT credits, QcFire anti-tool checks, Mi
  Auth, Qualcomm SLA/VIP, unlock codes, fused Huawei `.uhl` validation), Apple activation
  or iCloud account security, or third-party service terms.
- Issues that require a device the reporter is not authorized to service.
- Vulnerabilities in locally supplied vendor tools, Firehose/DA loaders, firmware images
  or third-party runtime-downloaded tools; report those upstream.

## Safe research expectations

- Use only devices you own or are authorized to repair.
- Do not include personal device data, activation records or firmware binaries in reports.
- Do not test destructive operations on shared or production hardware.
- Allow maintainers reasonable time to investigate and release a fix before public
  disclosure; coordinated disclosure timelines can be agreed in the private advisory.

## Hardening notes

- Destructive operations require typed confirmation tokens and support dry-run previews.
- Raw USB writing refuses non-USB, system, boot and disk 0 targets.
- Runtime-fetched tools and external helper pins are SHA-256/size verified before use.
- Audit logs are local under `%LOCALAPPDATA%\TurboFlash\logs`; nothing is uploaded by the
  application.
