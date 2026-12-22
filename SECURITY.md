# Security Policy — `mcp-proxmox-lab`

- Only synthetic `FAKE_TEST_ONLY_*` test markers are permitted in scenarios and verifier harnesses (`SEC-06`).
- Fails closed (`exit 1`) if any non-example `.env*` file in `../mcp-proxmox-rest` has permissions looser than `0600` (`SEC-01`).
- Never mounts `/var/run/docker.sock` (`SEG-02`/`SEG-03`).
