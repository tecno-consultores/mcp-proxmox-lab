# Changelog — `mcp-proxmox-lab`

## [Unreleased]

### Fixed
- **Upstream Preflight & Zero-Footprint Sandbox Compile (`L1-01`):** Added preflight validation in `harness/run-lab.sh` and automatic `:ro`-safe sandbox compilation fallback (`/sandbox/.upstream-overlay`) in `harness/verify-lab.mjs` when `../mcp-proxmox-rest/dist/index.js` was removed by upstream cleanup.
- **Dual-UX Byte Budgets & `--log-dir` Guard (`L1-02`, `L1-10`):** Replaced line-oriented `cut` truncation with true stream byte truncation and hard `<=2048B` PASS / `<=8192B` FAIL JSON budgets, extended CSI/OSC/control-char stripping, validated `--tail <N>`, and enforced strict outside-repo/no-symlink path containment for `--log-dir`.
- **FINOS CALM 1.2 Controls (`L1-03`):** Added `enabled: true`, `nodes`, and `relationships` bindings to all 3 controls in `architecture/mcp-proxmox-lab.calm.json` to pass `validate_calm_architecture`.
- **Manifest Enforcement & Real-World Behavioral Coverage (`L1-04..L1-09`, `L1-11`):** Enforced 1:1 `expected-findings.json` assertion matching across all 7 scenarios and closed behavioral gaps across Scenarios `01` (`29/22/6` v3.0.0 scopes + real `InMemoryTransport` `WRITES_DISABLED`), `02` (PVE + PBS `TLSv1.3` headers + `SemaphoreRestClient` CA `0600` auth/check/fail-closed apply), `04` (wrong `iss`, `typ`, `ROLE_MAX_SCOPES` capping, real lock #3 `principal` RBAC denial), `05` (`chaos-proxy` `resetSocket`, circuit breaker `OPEN -> HALF_OPEN -> CLOSED`, `PlanStore` v3 Base32/isolation/3-attempt lockout, unmasked Phase 3 TTL expiry), `06` (29-tool title+description sweep, real offline `promptfoo-mcp-provider.mjs` execution, `.env*` zero-leakage check), and `07` (non-destructive `UPID_TIMEOUT`, shrink-disk/cleartext-password rejection, LXC template clone).
- **Documentation & Hygiene (`L1-12`, `L1-18`):** Aligned `llms.txt` (`7 Scenarios`), `README.md`, `TESTING.md`, and `.gitignore` (QA-11X `.agents/` ephemeral paths).

## [1.1.0] - 2026-12-24

### Added
- Scenario `07-curated-guest-provisioning` verifying `@sinfallas/mcp-proxmox-rest` `v2.2.0` (`REQ-083..REQ-088`): LXC Docker paused flow (zero `features`, `start: 0`, `manual_next_step`), LXC non-Docker start flow + PBS coverage warning, and QEMU Cloud-Init URL-encoded `sshkeys` + grow-only resize.

### Changed
- Updated Scenario `05-safe-mode-3phase-and-chaos-proxy` for Safe Mode v2 (`PlanStore` independent approval code consumption).

## [1.0.0] - 2026-12-22

### Added
- Initial Ground-Truth laboratory with 6 scenarios (`01..06`), socketless non-root `chaos-proxy`, Zero-Footprint `:ro` harness, FINOS CALM 1.2 model, and Dual-UX `--json` runner with 1:1 parity to `qa-11x-lab`.
