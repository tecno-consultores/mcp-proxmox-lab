# Changelog — `mcp-proxmox-lab`

## [Unreleased]

## [1.1.0] - 2026-12-24

### Added
- Scenario `07-curated-guest-provisioning` verifying `@sinfallas/mcp-proxmox-rest` `v2.2.0` (`REQ-083..REQ-088`): LXC Docker paused flow (zero `features`, `start: 0`, `manual_next_step`), LXC non-Docker start flow + PBS coverage warning, and QEMU Cloud-Init URL-encoded `sshkeys` + grow-only resize.

### Changed
- Updated Scenario `05-safe-mode-3phase-and-chaos-proxy` for Safe Mode v2 (`PlanStore` independent approval code consumption).

## [1.0.0] - 2026-12-22

### Added
- Initial Ground-Truth laboratory with 6 scenarios (`01..06`), socketless non-root `chaos-proxy`, Zero-Footprint `:ro` harness, FINOS CALM 1.2 model, and Dual-UX `--json` runner with 1:1 parity to `qa-11x-lab`.
