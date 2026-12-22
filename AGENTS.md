# AGENTS.md — `mcp-proxmox-lab` (QA-11X Ground-Truth Lab)

- **Role:** Independent Zero-Footprint Ground-Truth laboratory for sibling repo `../mcp-proxmox-rest`.
- **Rule Zero:** Strictly 1 non-root Docker container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`), pinned `@sha256:` digests, `:ro` upstream source mount, zero `/var/run/docker.sock` mounts.
- **Immutability:** Never modify `scenarios/` fixtures during runs; always copy into disposable `/tmp/mcp-proxmox-lab-sandbox` via `./harness/spawn-sandbox.sh`.
- **Dual-UX:** `./harness/run-lab.sh [--json|-q] <all|scenario <name>|sandbox|clean|help>` (`<=2KB` PASS JSON, `<=8KB` FAIL JSON, `0` ANSI, exit `0`/`1`/`2`).
- **Secret Hygiene (`SEC-06`):** Only `FAKE_TEST_ONLY_*` synthetic markers; never mount real `.env*` secrets (fail closed if upstream `.env*` > `0600`).
