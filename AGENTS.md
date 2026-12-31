# AGENTS.md — `mcp-proxmox-lab` (QA-11X Ground-Truth Lab)

- **Role:** Independent Zero-Footprint Ground-Truth laboratory for sibling repo `../mcp-proxmox-rest`.
- **Rule Zero:** Strictly 1 non-root Docker container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`), pinned `@sha256:` digests, `:ro` upstream source mount, zero `/var/run/docker.sock` mounts, and `--network none` for all offline Ground-Truth scenarios (`all`/`scenario`/`lint`/`test`/`test-live-selftest`).
- **Immutability:** Never modify `scenarios/` fixtures during runs; always copy into disposable `/tmp/mcp-proxmox-lab-sandbox` via `./harness/spawn-sandbox.sh`.
- **Dual-UX:** `./harness/run-lab.sh [--json|-q] <all|scenario <name>|live --inventory <0600>|sandbox|clean|help>` (`<=2KB` PASS JSON, `<=8KB` FAIL JSON, `0` ANSI, exit `0`/`1`/`2`).
- **Secret Hygiene (`SEC-01`/`SEC-06`):** Only `FAKE_TEST_ONLY_*` synthetic markers in tracked files; never mount upstream `.env*` secrets (fail closed if upstream `.env*` > `0600`). Opt-in `live` mode mounts external non-symlink `0600`/`0400` files `:ro` at `/run/live/*` outside the repo, defaults to read-only, and gates reversible writes behind `--allow-writes --test-vmid <id>` with protected-tag refusal.
