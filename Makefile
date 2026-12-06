# cis-harden developer targets. Everything runs inside an Ubuntu 24.04
# container so results match the benchmark target, whatever the host OS.

IMAGE    ?= cis-harden-test:24.04
DOCKER   ?= docker
RUN      := $(DOCKER) run --rm -v "$(CURDIR):/opt/cis-harden:ro" $(IMAGE)
SOURCES  := cis-harden lib/*.sh controls/*.sh tests/helpers.bash tests/stubs/stub

.PHONY: help image lint test unit integration audit-demo clean

help:
	@echo "make image        build the Ubuntu 24.04 test image"
	@echo "make lint         bash -n + shellcheck"
	@echo "make unit         hermetic unit tests (sandbox root + command stubs)"
	@echo "make integration  end-to-end tests on a real Ubuntu 24.04 userland"
	@echo "make test         lint + unit + integration"

image:
	$(DOCKER) build -t $(IMAGE) -f tests/Dockerfile tests

lint: image
	$(RUN) bash -c 'for f in $(SOURCES); do bash -n "$$f" || exit 1; done && shellcheck -x -S warning $(SOURCES)'

unit: image
	$(RUN) bats --jobs 4 --timing tests/unit

integration: image
	$(RUN) bats --timing tests/integration

test: lint unit integration

audit-demo: image
	$(RUN) ./cis-harden audit --level 2 --force
