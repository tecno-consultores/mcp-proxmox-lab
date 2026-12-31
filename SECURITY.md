# Security Policy — `mcp-proxmox-lab`

- Only synthetic `FAKE_TEST_ONLY_*` test markers are permitted in tracked scenarios, verifier harnesses, and offline self-tests (`SEC-06`).
- Fails closed (`exit 1`) if any non-example `.env*` file in `../mcp-proxmox-rest` has permissions looser than `0600` (`SEC-01`).
- Opt-in `live` mode strictly requires external non-symlink `0600`/`0400` `--inventory` and `--env-file` files located outside this repository, bind-mounted `:ro` at `/run/live/*` (never passed via CLI `argv` or `docker inspect` env), enforces a global zero-secret-leak scan over every output/artifact, runs read-only by default, and blocks live mutations unless `--allow-writes --test-vmid <id>` is passed for an unprotected guest (`SEC-01`/`SEC-06`).
- Never mounts `/var/run/docker.sock` (`SEG-02`/`SEG-03`).
