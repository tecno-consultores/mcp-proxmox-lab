.PHONY: all sandbox clean help

all:
	@./harness/run-lab.sh --json all

sandbox:
	@./harness/run-lab.sh sandbox

clean:
	@./harness/run-lab.sh clean

help:
	@./harness/run-lab.sh help
