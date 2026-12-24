# `mcp-proxmox-lab` — QA-11X Ground-Truth Laboratory

Independent Zero-Footprint laboratory for `@sinfallas/mcp-proxmox-rest` (`../mcp-proxmox-rest`).

## Usage

```bash
./harness/run-lab.sh all
./harness/run-lab.sh --json all
./harness/run-lab.sh scenario 03-degraded-tls-pin-and-ssrf-trap --json
./harness/run-lab.sh clean
```

## Scenarios (7)

1. `01-virgin-inventory` — Read-only catalog discovery & mutation isolation.
2. `02-nominal-pve-pbs-semaphore` — Real HTTPS TLS 1.3 SHA-256 cert pinning (`undici` `buildConnector`).
3. `03-degraded-tls-pin-and-ssrf-trap` — MITM pin mismatch rejection, IMDS/CGNAT/IPv4-mapped IPv6 SSRF, `O_NOFOLLOW` symlink trap, HTTP `415`/`413`.
4. `04-oidc-jwks-and-rbac-trap` — Real loopback OIDC JWKS verification, expiry & audience enforcement.
5. `05-safe-mode-3phase-and-chaos-proxy` — Socketless non-root `chaos-proxy` (0 `docker.sock`), circuit breaker, 3-phase Safe Mode v2 `PlanStore` clock.
6. `06-mcp-tool-poisoning-and-promptfoo` — Mode 1 (`$0`) Tool-Poisoning sweep + Mode 2 `ai-evals/promptfooconfig.yaml`.
7. `07-curated-guest-provisioning` — Offline `proxmox_provision_guest` v2.2.0 flows: LXC Docker paused (`manual_next_step`, zero `features`), LXC non-Docker start + PBS coverage warning, and QEMU Cloud-Init URL-encoded `sshkeys` + grow-only resize.
