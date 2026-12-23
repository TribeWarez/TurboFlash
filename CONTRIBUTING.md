# Contributing to TurboFlash

Thanks for helping improve TurboFlash. This project sits close to device firmware, USB
drivers and destructive recovery operations, so contributions are reviewed with safety and
reproducibility in mind.

## Ground rules

- Only work against devices you own or are explicitly authorized to service.
- Keep destructive operations behind explicit confirmation tokens, dry-run support and
  audit logging. Never add a hidden or automatic destructive path.
- Do not add bypasses for UMT dongle/credit checks, QcFire anti-tool checks, Mi Account/Mi
  Auth, Qualcomm SLA/VIP loaders, vendor unlock-code generation, fused Huawei `.uhl`
  validation or any other vendor authentication boundary.
- Do not commit or redistribute vendor binaries, firmware packages, Firehose/DA loaders,
  Apple firmware/ramdisk images, signing certificates, extracted reverse-engineering
  binaries or device-specific personal data. Runtime-fetched tools must be SHA-256/size
  pinned in code and stored outside the repository.
- Keep Windows as the primary target. The packaged app and raw USB/DFU flows depend on
  Windows behavior; headless Linux/macOS is fine for unit-test and docs work only.

## Development setup

Requirements: Windows 10/11, Python 3.11+ (CI uses 3.12), Git.

```powershell
git clone https://github.com/TribeWarez/TurboFlash.git
cd TurboFlash
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,build]"
```

Launch the app, CLI and smoke test:

```powershell
.\.venv\Scripts\python.exe -m turboflash
.\.venv\Scripts\python.exe -m turboflash.cli --help
.\.venv\Scripts\python.exe -m turboflash --smoke-test
```

## Checks before opening a pull request

Run the same checks as CI from the repository root:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q src
.\.venv\Scripts\python.exe -m pip check
```

If you changed the Qt UI, regenerate the documentation screenshots and check they still
look correct:

```powershell
.\.venv\Scripts\python.exe scripts\capture_screenshots.py
```

The screenshot script uses Qt's offscreen platform with demo paths only. On Windows it
sets `QT_QPA_FONTDIR` to `%WINDIR%\Fonts` when needed.

## Code and UX conventions

- Python 3.11+, type hints for non-UI code, line length 120, Ruff rules `E,F,I,UP,B`.
- UI code lives under `src/turboflash/ui/` and is excluded from mypy strict checking.
- Device protocols live in `src/turboflash/device/`; plugins compose them in
  `src/turboflash/plugins/`.
- Keep synchronous protocol code testable with injected fake transports. Tests must not
  touch real USB devices, raw disks, the registry or user profile folders; use `tmp_path`
  and fake transports.
- Every operation spec needs a title, description, risk level and safe defaults. Match
  existing patterns for `dry_run`, `confirm` tokens and extra action tokens.
- User-facing strings and docs should be honest about maturity: label experimental and
  hardware-pending paths clearly.
- Prefer adding files/config under the per-user overlay (`%LOCALAPPDATA%\TurboFlash`) rather
  than modifying manifests or requiring admin on first run.

## Reporting bugs and reverse-engineering evidence

- Use the GitHub issue templates and include app version, Windows version, device model
  (redact serial/IMEI/ECID/UDID where it is not needed) and the exact command or dialog.
- Paste relevant log lines from `%LOCALAPPDATA%\TurboFlash\logs` or the in-app activity log
  after removing personal data, activation records and signing material.
- For protocol or reverse-engineering findings, add a report under
  `reverse-engineering/reports/` with reproducible facts, tool versions and clear gaps.
  Do not attach vendor binaries.

## Pull request checklist

- [ ] The change is scoped and described in the PR template.
- [ ] Ruff, Mypy, pytest, compileall and pip check pass.
- [ ] New or changed behavior has tests (fake transport or offscreen Qt as appropriate).
- [ ] Destructive operations keep confirmation tokens, dry-run support and audit logging.
- [ ] New dependencies, assets or runtime downloads are reflected in
      `THIRD_PARTY_NOTICES.md` and pinned/verified where applicable.
- [ ] Docs (`README.md`, `PLAN.md`, `CHANGELOG.md`, `docs/`) are updated for user-visible
      changes.
- [ ] No vendor binaries, firmware/ramdisk images, certificates, secrets or personal data
      are included.

## Security reports

Do not open a public issue for security-sensitive reports. Follow [`SECURITY.md`](SECURITY.md).
