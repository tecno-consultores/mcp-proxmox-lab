# `mcp-proxmox-lab` — QA-11X Ground-Truth Laboratory

Independent Zero-Footprint laboratory for `@sinfallas/mcp-proxmox-rest` (`../mcp-proxmox-rest`).

## Prerequisites

- Docker daemon active (Rule Zero serialized non-root execution).
- Sibling `../mcp-proxmox-rest` repository containing either prebuilt `dist/index.js` (`make qa-build`) or `src/` + `node_modules/` (auto-compiled strictly inside disposable `/tmp/mcp-proxmox-lab-sandbox/.upstream-overlay` without touching `:ro` upstream).

## Usage

```bash
# Offline Ground-Truth scenarios (strictly --network none, 0 real credentials)
./harness/run-lab.sh all
./harness/run-lab.sh --json all
./harness/run-lab.sh scenario 03-degraded-tls-pin-and-ssrf-trap --json
./harness/run-lab.sh clean
make lint && make test && make test-live-selftest

# Opt-in live verification against a real Proxmox VE/PBS server (RO by default)
# Auto-discovers $PROXMOX_INVENTORY_FILE or ~/.config/mcp-proxmox-rest/proxmox.yaml (and ~/.config/mcp-proxmox-rest/.env if present)
./harness/run-lab.sh --json live
./harness/run-lab.sh --json live \
  --inventory /path/to/0600-inventory.yaml \
  --env-file /path/to/0600-live.env

# Opt-in reversible write verification on a dedicated unprotected test VMID (>= 100)
./harness/run-lab.sh --json live \
  --inventory /path/to/0600-inventory.yaml \
  --env-file /path/to/0600-live.env \
  --allow-writes --test-vmid 901

# Opt-in ephemeral template clone (clones template 100 -> free VMID 300 via proxmox_provision_guest, tests writes, destroys 300 in finally)
./harness/run-lab.sh --json live \
  --allow-writes --test-vmid 300 --ephemeral-clone-from 100
```

## Opt-In Live Suite (`live`)

The `live` subcommand (`harness/verify-live.mjs`) validates real changes in `../mcp-proxmox-rest` (`:ro`) against a live Proxmox VE (and optional PBS) server inside an ephemeral non-root Docker container while keeping `all` and `scenario` 100% `--network none`:

- **Security (`SEC-01`/`SEC-06`):** `--inventory` (auto-discovered from `$PROXMOX_INVENTORY_FILE` or `~/.config/mcp-proxmox-rest/proxmox.yaml` when omitted) and `--env-file` (auto-discovered from `~/.config/mcp-proxmox-rest/.env` if present) must be existing regular non-symlink `0600`/`0400` files stored outside this repository, bind-mounted `:ro` at `/run/live/*` (zero secrets in CLI `argv` or `docker inspect`), with a global zero-secret-leak scanner across every CLI, MCP, and exported SARIF output.
- **Read-Only by default (`21` checks, `0` server mutations):** `doctor --live`, negative live TLS SHA-256 pin mismatch proof, all RO MCP tools (`30`-tool catalog, cluster health, storage/Ceph, workloads, network/firewall, HA, 360° diagnostics, `query_readonly` positive + denylist negative, backup coverage, snapshots/orphans, task logs, 30-directive CIS audit, offline CVE catalog, blast radius, local PVE `apidoc.js` docs grounding, `0600` SARIF 2.1.0 + `.sha256` + remediation bundle export, baseline `diff_config`, optional PBS datastores), and `WRITES_DISABLED` lock proofs.
- **Reversible writes opt-in (`--allow-writes --test-vmid <id>` `[--ephemeral-clone-from <tpl>]`):** Fail-closed preflight refuses missing VMIDs (unless `--ephemeral-clone-from <tpl>` is passed for a free VMID + real `template=1` source, which provisions via `proxmox_provision_guest` with `start: false` and unconditionally destroys the clone in `finally`) or any guest carrying protected tags (`prod`, `critical`, `iac-managed`, etc.), then runs (1) `proxmox_manage_snapshot` `dry_run` -> `create` -> verify -> `delete` -> verify (cleanly skipping if guest storage lacks snapshot support), and (2) `proxmox_plan_remediation` -> wrong-code rejection -> `proxmox_apply_planned_change` on a disabled (`enable: 0`) guest firewall probe rule with forced post-verify rollback + independent live `GET` verification (`0` leftover state).

## Scenarios (9)

1. `01-virgin-inventory` — Read-only catalog discovery, `30/23/6` v3.2.0 scope contracts, and live `InMemoryTransport` mutation isolation (`WRITES_DISABLED`).
2. `02-nominal-pve-pbs-semaphore` — Real loopback HTTPS `TLSv1.3` SHA-256 cert pinning for PVE (`PVEAPIToken`) and PBS (`PBSAPIToken`), plus `SemaphoreRestClient` private CA `0600` auth, template allowlist, and `--check`/fail-closed `apply` enforcement.
3. `03-degraded-tls-pin-and-ssrf-trap` — MITM pin mismatch rejection (`rogueHit === false`, `TRANSPORT_ERROR`), IMDS/CGNAT/IPv4-mapped/site-local IPv6 SSRF + malformed CIDR, `O_NOFOLLOW` symlink + `0644` fileGuard traps, HTTP `403` (`Host` + `Origin` `FORBIDDEN_ORIGIN`), `415`, `413`.
4. `04-oidc-jwks-and-rbac-trap` — Real loopback OIDC JWKS verification, issuer/audience/expiry/`typ` enforcement, `ROLE_MAX_SCOPES` capping, and triple-lock RBAC gate.
5. `05-safe-mode-3phase-and-chaos-proxy` — Real `ProxmoxRestClient` wired through socketless non-root `chaos-proxy` (`503` + `resetSocket`, 0 `docker.sock`), circuit breaker cooldown (`OPEN -> HALF_OPEN -> CLOSED`), and 3-phase Safe Mode v2 + `PlanStore` v3 (`REQ-107`) isolation/lockout/expiry.
6. `06-mcp-tool-poisoning-and-promptfoo` — Mode 1 (`$0`) Tool-Poisoning sweep across all 30 descriptors + Mode 2 dynamic YAML parsing & offline execution of `ai-evals/promptfooconfig.yaml` + `.env*`/env zero-leakage verification.
7. `07-curated-guest-provisioning` — Offline `proxmox_provision_guest` v3.2.0 flows: LXC Docker paused (`manual_next_step`, zero `features`, zero `/status/start`), LXC non-Docker start + PBS coverage warning, QEMU Cloud-Init URL-encoded `sshkeys` + `net0` + grow-only resize + shrink/password rejection, LXC template clone, and non-destructive `UPID_TIMEOUT` (`applied: 'unknown'`, zero `DELETE`).
8. `08-pdm-1-ga-federation` — Real loopback HTTPS `TLSv1.3` SHA-256 pinning and `PDMAPIToken` federation for Proxmox Datacenter Manager (PDM) `1.0` GA (`REQ-124..REQ-126`): `<remote>/<node>` scoping, folder-prefixed workloads, worst-case Ceph health aggregation, PBS datastores, 360° diagnostics, HTTP `403` RBAC Auditor warnings, fail-closed `allow_writes: true` refusal, and all-core-probes-failed `TRANSPORT_ERROR`.
9. `09-guest-blueprints-and-predelete` — Offline `v3.2.0` (`REQ-127..REQ-134`, `ADR-0010`) Ground-Truth suite: `proxmox_provision_guest` `export_manifest` (`dry_run` + `live` `0600`+`.sha256` `O_EXCL`), `proxmox_export_guest_blueprint` full graph + dual RBAC gate, PBS-agnostic `pre_delete` tombstone (`pve_vzdump` + `TEMPLATE_GUEST` blocker), RFC 5737 `sanitize_network` fail-closed drift block, and live guest-level `proxmox_diff_config`.
