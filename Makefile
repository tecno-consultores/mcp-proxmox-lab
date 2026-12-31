.PHONY: all scenario live sandbox lint test test-live-selftest clean help

QA_NODE_IMAGE ?= sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77
QA_BASH_IMAGE ?= sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d

define ASSERT_RULE_ZERO_MAKE
	@test "$$(id -u)" -ne 0 && test "$$(id -g)" -ne 0 || { echo "ERROR: Rule Zero forbids UID/GID 0." >&2; exit 2; }
	@printf '%s' "$(QA_BASH_IMAGE)" | grep -Eq '@sha256:[0-9a-f]{64}$$' || { echo "ERROR: QA_BASH_IMAGE must be @sha256 pinned." >&2; exit 2; }
	@printf '%s' "$(QA_NODE_IMAGE)" | grep -Eq '@sha256:[0-9a-f]{64}$$' || { echo "ERROR: QA_NODE_IMAGE must be @sha256 pinned." >&2; exit 2; }
endef

all:
	@./harness/run-lab.sh --json all

scenario:
	@test -n "$(SCENARIO)" || { echo "Usage: make scenario SCENARIO=<name>" >&2; exit 2; }
	@./harness/run-lab.sh --json scenario "$(SCENARIO)"

live:
	@test -n "$(INVENTORY)" || { echo "Usage: make live INVENTORY=<0600-path> [ENV_FILE=<0600-path>] [LIVE_ARGS='--allow-writes --test-vmid 900']" >&2; exit 2; }
	@./harness/run-lab.sh --json live --inventory "$(INVENTORY)" $(if $(ENV_FILE),--env-file "$(ENV_FILE)",) $(LIVE_ARGS)

sandbox:
	@./harness/run-lab.sh sandbox

lint:
	$(ASSERT_RULE_ZERO_MAKE)
	@docker run --rm --restart=no --init --network none --read-only \
		--cpus="$${QA_CPU_LIMIT:-2.0}" --memory="$${QA_MEM_LIMIT:-2g}" --pids-limit="$${QA_PIDS_LIMIT:-256}" \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$$(id -u):$$(id -g)" -e QA_MAX_CONCURRENT_CONTAINERS=1 \
		-v "$$(pwd):/lab:ro" -w /lab \
		"$(QA_BASH_IMAGE)" \
		sh -c 'bash -n harness/*.sh && shellcheck -x harness/*.sh'
	@docker run --rm --restart=no --init --network none --read-only \
		--cpus="$${QA_CPU_LIMIT:-2.0}" --memory="$${QA_MEM_LIMIT:-2g}" --pids-limit="$${QA_PIDS_LIMIT:-256}" \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$$(id -u):$$(id -g)" -e QA_MAX_CONCURRENT_CONTAINERS=1 \
		-v "$$(pwd):/lab:ro" -w /lab \
		"$(QA_NODE_IMAGE)" \
		sh -c 'node --check harness/verify-lab.mjs && node --check harness/verify-live.mjs && node --check harness/chaos-proxy/server.mjs && node --check tests/lab-selftest.mjs && node --check tests/live-e2e-selftest.mjs'

test:
	$(ASSERT_RULE_ZERO_MAKE)
	@docker run --rm --restart=no --init --network none --read-only \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
		--cpus="$${QA_CPU_LIMIT:-2.0}" --memory="$${QA_MEM_LIMIT:-2g}" --pids-limit="$${QA_PIDS_LIMIT:-256}" \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$$(id -u):$$(id -g)" -e HOME=/tmp -e NO_COLOR=1 -e TERM=dumb -e QA_MAX_CONCURRENT_CONTAINERS=1 \
		-v "$$(pwd):/lab:ro" -w /lab \
		"$(QA_NODE_IMAGE)" \
		node /lab/tests/lab-selftest.mjs

test-live-selftest:
	$(ASSERT_RULE_ZERO_MAKE)
	@docker run --rm --restart=no --init --network none --read-only \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
		--cpus="$${QA_CPU_LIMIT:-2.0}" --memory="$${QA_MEM_LIMIT:-2g}" --pids-limit="$${QA_PIDS_LIMIT:-256}" \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$$(id -u):$$(id -g)" -e HOME=/tmp -e NO_COLOR=1 -e TERM=dumb -e QA_MAX_CONCURRENT_CONTAINERS=1 \
		-e LAB_UPSTREAM_DIR=/upstream \
		-v "$$(cd ../mcp-proxmox-rest && pwd):/upstream:ro" \
		-v "$$(pwd):/lab:ro" -w /lab \
		"$(QA_NODE_IMAGE)" \
		node /lab/tests/live-e2e-selftest.mjs

clean:
	@./harness/run-lab.sh clean

help:
	@./harness/run-lab.sh help
