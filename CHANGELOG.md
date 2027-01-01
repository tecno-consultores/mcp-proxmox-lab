# Changelog — `mcp-proxmox-lab`

## [Unreleased]

## [1.5.0] - 2027-01-01

### Added
- **Scenario `09-guest-blueprints-and-predelete` (`@sinfallas/mcp-proxmox-rest` `v3.2.0`, `ADR-0010`, `REQ-127..REQ-134`):** Added 9th offline Ground-Truth scenario verifying `proxmox_provision_guest` `export_manifest` (`dry_run` + `live` `0600` + `.sha256` `O_EXCL`), `proxmox_export_guest_blueprint` full graph capture + dual RBAC gate (`viewer` JSON allowed, `write_file=true` denied), PBS-agnostic `pre_delete` tombstone (`pve_vzdump` + `TEMPLATE_GUEST` blocker), RFC 5737 `sanitize_network` fail-closed drift refusal, and live guest-level `proxmox_diff_config`.

### Changed
- Aligned Scenarios `01` (`30/23/6`) and `06` (`30`-tool poisoning sweep), `architecture/mcp-proxmox-lab.calm.json`, `README.md`, and `llms.txt` to `v1.5.0` covering `@sinfallas/mcp-proxmox-rest` `v3.2.0` (`MAX_MCP_TOOLS = 30`, ADR-0010) across `9` offline scenarios + opt-in `live` suite.

## [1.4.0] - 2027-01-01

### Added
- **Scenario `08-pdm-1-ga-federation` (Proxmox Datacenter Manager 1.0 GA Ground-Truth):** Added 8th offline Ground-Truth scenario exercising `@sinfallas/mcp-proxmox-rest v3.1.0` (`REQ-124..REQ-126`) over real loopback HTTPS `TLSv1.3` with SHA-256 certificate pinning:
  - Verifies native `PDMAPIToken=<user>!<token>:<secret>` header formatting and `TLSv1.3` handshake.
  - Verifies end-to-end `collectLiveFleetSnapshot` federated correlation (`<remote>/<node>` scoping, folder-prefixed workload tags, storage pools, PBS datastores, worst-case Ceph health aggregation `HEALTH_WARN`, 24h failed tasks, disabled/offline remote warnings, and `runFleet360Diagnostics` scoring).
  - Verifies fail-closed `PDMAPIToken` HTTP `403` RBAC Auditor warning, `parseFleetInventoryContent` rejection of `allow_writes: true` on `kind: 'pdm'` (`PERMISSION_DENIED`), zero-outbound-request refusal on `proxmox_manage_snapshot` over `InMemoryTransport`, and fail-closed `TRANSPORT_ERROR` when all core PDM probes fail (`503`).

### Changed
- Aligned `architecture/mcp-proxmox-lab.calm.json`, `README.md`, `TESTING.md`, and `llms.txt` to `v1.4.0` covering `@sinfallas/mcp-proxmox-rest v3.1.0` across `8` offline scenarios + opt-in `live` suite.

## [1.3.0] - 2026-12-31

### Added
- **Opt-In Live Proxmox Suite (`./harness/run-lab.sh live` + `harness/verify-live.mjs`):** Added an explicit opt-in live verification subcommand against real Proxmox VE/PBS servers while preserving strict `--network none` isolation for `all`, `scenario`, `lint`, `test`, and `test-live-selftest`.
  - **Read-Only Default (`21` checks, `0` server mutations):** Runs `doctor --live`, live negative TLS SHA-256 pin mismatch check, full MCP RO sweep over `startMcpRuntime` + `InMemoryTransport` (`29`-tool catalog, cluster health, storage/Ceph, workloads, network/firewall, HA, 360° diagnostics, `query_readonly` positive + denylist negative, backup coverage, snapshots/orphans, task logs, 30-directive CIS audit, offline CVE catalog, blast radius, local PVE `apidoc.js` docs grounding, `0600` SARIF 2.1.0 + `.sha256` + remediation bundle export, baseline `diff_config`, optional PBS datastores), `WRITES_DISABLED` lock proofs, and global `SEC-06` zero-secret-leak scanning.
  - **Opt-In Reversible Mutations (`--allow-writes --test-vmid <id>` `[--ephemeral-clone-from <tpl>]`):** Fail-closed preflight verifies `allow_writes=true` on the target, resolves `--test-vmid` live (or, with `--ephemeral-clone-from <tpl>`, asserts `--test-vmid` is free, clones `template=1` via `proxmox_provision_guest` `dry_run` -> wrong-code reject -> apply with `start: false`, and unconditionally destroys and verifies absence of the clone in `finally`), refuses any guest carrying protected tags (`prod`, `critical`, `iac-managed`, etc.), and executes (1) `proxmox_manage_snapshot` `dry_run` -> `create` -> verify -> `delete` -> verify (skipping cleanly when storage lacks snapshot support) and (2) Safe Mode 3-phase `proxmox_plan_remediation` -> wrong-code rejection -> `proxmox_apply_planned_change` on a disabled (`enable: 0`) guest firewall probe rule with forced post-verify auto-rollback and independent live `GET` cleanup proof.
  - **Zero-Leak Secret Containment (`SEC-01`/`SEC-06`) & Default Discovery:** Added `resolve_and_validate_live_secret_file` in `harness/_sandbox-path-guard.sh` enforcing regular non-symlink `0600`/`0400` files outside `mcp-proxmox-lab` bind-mounted `:ro` at `/run/live/*` (zero secrets in CLI `argv` or `docker inspect`), default auto-discovery of `$PROXMOX_INVENTORY_FILE` / `~/.config/mcp-proxmox-rest/proxmox.yaml` (and optional `~/.config/mcp-proxmox-rest/.env` + `$PROXMOX_ALLOWED_CIDRS`) when flags are omitted, plus `Makefile` `live` and `test-live-selftest` targets.
  - **Offline Loopback E2E Self-Tests (`tests/live-e2e-selftest.mjs` & `tests/lab-selftest.mjs`):** Added 26+ CLI/Rule-Zero/`SEC-01` negative tests in `tests/lab-selftest.mjs` plus a hermetic `--network none` loopback TLS 1.3 E2E suite proving `verify-live.mjs` end-to-end across RO (`20/24` PASS, `0` mutations), protected-guest refusal (`0` mutations), and reversible-write (`23/24` PASS, `0` leftover state) modes.

## [1.2.0] - 2026-12-31

### Added
- **Automated Self-Test Suite, Lint Targets & MIT `LICENSE` (`L1-19`):** Added `tests/lab-selftest.mjs` (path guards, CLI/Rule-Zero/SEC-01 fail-closed traps, Dual-UX byte budgets, `chaos-proxy` disconnect/mid-stream edge cases), `Makefile` `lint`/`test`/`scenario` targets (Rule Zero non-root pinned Docker), and `LICENSE`.

### Fixed
- **Unsearchable Ancestor Containment Guard (`L5-01`):** Checked `cd -P` failures in `harness/_sandbox-path-guard.sh` (preventing prefix stripping on `0000`/unsearchable ancestors like `/root` and guarding `canon_upstream` gracefully) and added fail-closed JSON fallbacks on all path-guard re-invocations in `harness/run-lab.sh`.
- **Clean-Fail `log_path`, Zero-Bound Truncation & Outbound Socket Hygiene (`L4-01..L4-03`):** Cleared temporary `LOG_FILE` on `clean` failure so `emit_fail_json` omits deleted `log_path`s, guarded `max_bytes <= 0` in `truncate_head_bytes`/`truncate_tail_bytes`, and set `agent: false` on outbound `chaos-proxy` requests.
- **Locale-Independent O(1) UTF-8 Truncation & Fail-Closed Log I/O (`L3-01`, `L3-02`, `L3-08`):** Rewrote `truncate_head_bytes`/`truncate_tail_bytes`/`byte_len` using pure-Bash O(1) RFC 3629 byte-boundary logic under `LC_ALL=C` (zero external forks, valid UTF-8 under `C`/`POSIX` and `C.UTF-8`); wrapped log directory/file creation to emit clean Dual-UX JSON errors on permission failures and blocked `--log-dir` inside `SANDBOX_ABS` during `clean`.
- **Sandbox/CLI/Makefile & Proxy Hardening (`L3-03..L3-07`, `L3-09`, `L3-10`):** Rejected empty `--scenario ""` and unexpected `sandbox` flags with exit `2`; aligned `resolve_and_validate_sandbox_dest` to reject existing regular files; added UID!=0, `@sha256:` digest, and CPU/RAM/PIDs guards to `Makefile`; added `res.once('close')` upstream abort to `chaos-proxy`; standardized `LAB_NAME` and exit `2` on invalid `--dest`; added `agent: false` and `closeAllConnections()` to `verify-lab.mjs`; expanded `tests/lab-selftest.mjs` with strict `TextDecoder` UTF-8 locale checks, unwritable `--log-dir`, end-to-end `--json sandbox`/`clean` PASS, `PREFLIGHT` negative, and slow-upstream client-abort proofs.
- **Path-Guard & Command-Allowlist Hardening (`L2-01`, `L2-02`, `L2-04`, `L2-12`):** Preserved leading `/` in `resolve_and_validate_log_dir` when deepest existing ancestor is `/`, enforced strict `CMD` allowlist before creating `LOG_DIR`/`LOG_FILE`, validated `--log-dir` unconditionally (rejecting empty `""`) with clean JSON stderr capture, and added `--` separators to `mkdir`/`chmod`.
- **SIGPIPE-Free UTF-8 Truncation, Non-Root Guard & Atomic Permissions (`L2-03`, `L2-05`, `L2-08`, `L2-09`, `L2-11`, `L1-15`, `L1-22`):** Replaced `| head -c` / `| tail -c` with pure-Bash UTF-8-boundary-safe truncation (eliminating `rc=141` SIGPIPE), blocked `UID=0`/`GID=0` fail-closed, rejected dangling `.env*` symlinks/non-regular files, enforced atomic `0700` sandbox + `0600` log creation, removed dead Python branch/`__pycache__/`, surfaced `tsc` diagnostics on overlay compile failure, and validated `verify-lab.mjs` CLI flags strictly.
- **Chaos Proxy & Scenario Depth Hardening (`L2-06`, `L2-07`, `L2-10`, `L2-14`, `L2-16`, `L1-20`):** Hardened `harness/chaos-proxy/server.mjs` against `ERR_HTTP_HEADERS_SENT` and timer/socket leaks; wired real `ProxmoxRestClient` through `chaos-proxy` in Scenario 05; added `rogueHit === false`, exact `ProxmoxSecurityError` codes, `0644` fileGuard, `fec0::1`/malformed CIDR, and HTTP `403 FORBIDDEN_ORIGIN` assertions in Scenario 03; replaced hardcoded Promptfoo cases with dynamic YAML parsing in Scenario 06; asserted zero `/status/start` on LXC Docker-paused flow in Scenario 07.
- **Metadata & Architecture Parity (`L1-21`, `L2-15`):** Upgraded `.qa-11x.json` to v3 (`QA-11X v3.30`) and aligned `architecture/mcp-proxmox-lab.calm.json` and `llms.txt` with `@sinfallas/mcp-proxmox-rest` `v3.0.0`.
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
