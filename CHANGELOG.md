# Changelog — `mcp-proxmox-lab`

## [Unreleased]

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
