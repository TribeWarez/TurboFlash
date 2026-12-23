## Summary

<!-- What changed and why? Link related issues. -->

## Area

- [ ] Samsung
- [ ] Qualcomm
- [ ] Apple
- [ ] MediaTek / Unisoc / Xiaomi / Huawei
- [ ] UI / UX
- [ ] CLI
- [ ] Packaging / CI / release
- [ ] Docs / website / screenshots
- [ ] Tests only

## Safety checklist

- [ ] Destructive operations keep confirmation tokens, dry-run support and audit logging.
- [ ] No vendor authentication bypass (UMT credits, QcFire anti-tool, Mi Auth, Qualcomm SLA/VIP,
      unlock-code generation, fused `.uhl` validation) was added.
- [ ] No vendor binaries, firmware/ramdisk images, certificates, secrets, extracted RE binaries or
      personal device data are included.
- [ ] New runtime downloads or helper inputs are SHA-256/size pinned where applicable and noted in
      `THIRD_PARTY_NOTICES.md`.

## Testing

<!-- Commands run and relevant results. Hardware validation status should be explicit. -->

- [ ] `ruff check src tests`
- [ ] `mypy src`
- [ ] `pytest -q` (offscreen Qt)
- [ ] `compileall` and `pip check`
- [ ] Not applicable — documentation-only change

## Screenshots or notes

<!-- For UI changes, attach before/after screenshots or note regenerated docs/screenshots. -->
