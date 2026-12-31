.PHONY: all scenario sandbox lint test clean help

QA_NODE_IMAGE ?= sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77
QA_BASH_IMAGE ?= sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d

all:
	@./harness/run-lab.sh --json all

scenario:
	@test -n "$(SCENARIO)" || { echo "Usage: make scenario SCENARIO=<name>" >&2; exit 2; }
	@./harness/run-lab.sh --json scenario "$(SCENARIO)"

sandbox:
	@./harness/run-lab.sh sandbox

lint:
	@docker run --rm --restart=no --init --network none --read-only \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$$(id -u):$$(id -g)" -v "$$(pwd):/lab:ro" -w /lab \
		"$(QA_BASH_IMAGE)" \
		sh -c 'bash -n harness/*.sh && shellcheck -x harness/*.sh'
	@docker run --rm --restart=no --init --network none --read-only \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$$(id -u):$$(id -g)" -v "$$(pwd):/lab:ro" -w /lab \
		"$(QA_NODE_IMAGE)" \
		sh -c 'node --check harness/verify-lab.mjs && node --check harness/chaos-proxy/server.mjs && node --check tests/lab-selftest.mjs'

test:
	@docker run --rm --restart=no --init --network none --read-only \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$$(id -u):$$(id -g)" -e HOME=/tmp -e NO_COLOR=1 -e TERM=dumb \
		-v "$$(pwd):/lab:ro" -w /lab \
		"$(QA_NODE_IMAGE)" \
		node /lab/tests/lab-selftest.mjs

clean:
	@./harness/run-lab.sh clean

help:
	@./harness/run-lab.sh help
