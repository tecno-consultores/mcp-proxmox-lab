# Testing & Security Guarantees — `mcp-proxmox-lab`

- **Rule Zero:** `QA_MAX_CONCURRENT_CONTAINERS=1`, non-root, `--read-only`, `--cap-drop=ALL`, `--network none`, pinned `@sha256:` image, zero `/var/run/docker.sock`.
- **Zero-Footprint:** `../mcp-proxmox-rest` is mounted `:ro` with `.env*` masked via `/dev/null`; if `../mcp-proxmox-rest/dist/index.js` is absent after upstream cleanup, the verifier compiles `src/` strictly into `/tmp/mcp-proxmox-lab-sandbox/.upstream-overlay` (zero writes to upstream) or fails closed if neither `dist/` nor `src/`+`node_modules/` exists. All disposable certs/files live under `/tmp/mcp-proxmox-lab-sandbox`.
- **Dual-UX:** `--json` emits strictly byte-bounded minified JSON (`<=2048B` PASS / `<=8192B` FAIL) with `0` ANSI/control sequences, validated `--tail` / `--log-dir`, and exit codes `0`/`1`/`2`.
- **Manifest Enforcement:** Every `scenarios/*/expected-findings.json` is parsed and matched 1:1 against verified runtime assertions in `harness/verify-lab.mjs`.
