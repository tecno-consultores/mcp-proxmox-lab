# Testing & Security Guarantees — `mcp-proxmox-lab`

- **Rule Zero:** `QA_MAX_CONCURRENT_CONTAINERS=1`, non-root, `--read-only`, `--cap-drop=ALL`, `--network none`, pinned `@sha256:` image, zero `/var/run/docker.sock`.
- **Zero-Footprint:** `../mcp-proxmox-rest` is mounted `:ro` with `.env*` masked via `/dev/null`; all disposable certs/files live under `/tmp/mcp-proxmox-lab-sandbox`.
- **Dual-UX:** `--json` emits minified JSON `<=2KB` PASS / `<=8KB` FAIL with `0` ANSI escape sequences and exit codes `0`/`1`/`2`.
