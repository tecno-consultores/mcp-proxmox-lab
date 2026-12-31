# `mcp-proxmox-lab` — QA-11X Ground-Truth Laboratory

Independent Zero-Footprint laboratory for `@sinfallas/mcp-proxmox-rest` (`../mcp-proxmox-rest`).

## Prerequisites

- Docker daemon active (Rule Zero serialized non-root execution).
- Sibling `../mcp-proxmox-rest` repository containing either prebuilt `dist/index.js` (`make qa-build`) or `src/` + `node_modules/` (auto-compiled strictly inside disposable `/tmp/mcp-proxmox-lab-sandbox/.upstream-overlay` without touching `:ro` upstream).

## Usage

```bash
./harness/run-lab.sh all
./harness/run-lab.sh --json all
./harness/run-lab.sh scenario 03-degraded-tls-pin-and-ssrf-trap --json
./harness/run-lab.sh clean
make lint && make test
```

## Scenarios (7)

1. `01-virgin-inventory` — Read-only catalog discovery, `29/22/6` v3.0.1 scope contracts, and live `InMemoryTransport` mutation isolation (`WRITES_DISABLED`).
2. `02-nominal-pve-pbs-semaphore` — Real loopback HTTPS `TLSv1.3` SHA-256 cert pinning for PVE (`PVEAPIToken`) and PBS (`PBSAPIToken`), plus `SemaphoreRestClient` private CA `0600` auth, template allowlist, and `--check`/fail-closed `apply` enforcement.
3. `03-degraded-tls-pin-and-ssrf-trap` — MITM pin mismatch rejection (`rogueHit === false`, `TRANSPORT_ERROR`), IMDS/CGNAT/IPv4-mapped/site-local IPv6 SSRF + malformed CIDR, `O_NOFOLLOW` symlink + `0644` fileGuard traps, HTTP `403` (`Host` + `Origin` `FORBIDDEN_ORIGIN`), `415`, `413`.
4. `04-oidc-jwks-and-rbac-trap` — Real loopback OIDC JWKS verification, issuer/audience/expiry/`typ` enforcement, `ROLE_MAX_SCOPES` capping, and triple-lock RBAC gate.
5. `05-safe-mode-3phase-and-chaos-proxy` — Real `ProxmoxRestClient` wired through socketless non-root `chaos-proxy` (`503` + `resetSocket`, 0 `docker.sock`), circuit breaker cooldown (`OPEN -> HALF_OPEN -> CLOSED`), and 3-phase Safe Mode v2 + `PlanStore` v3 (`REQ-107`) isolation/lockout/expiry.
6. `06-mcp-tool-poisoning-and-promptfoo` — Mode 1 (`$0`) Tool-Poisoning sweep across all 29 descriptors + Mode 2 dynamic YAML parsing & offline execution of `ai-evals/promptfooconfig.yaml` + `.env*`/env zero-leakage verification.
7. `07-curated-guest-provisioning` — Offline `proxmox_provision_guest` v3.0.1 flows: LXC Docker paused (`manual_next_step`, zero `features`, zero `/status/start`), LXC non-Docker start + PBS coverage warning, QEMU Cloud-Init URL-encoded `sshkeys` + `net0` + grow-only resize + shrink/password rejection, LXC template clone, and non-destructive `UPID_TIMEOUT` (`applied: 'unknown'`, zero `DELETE`).
