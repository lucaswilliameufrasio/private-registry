.PHONY: build build-arm64 verify-arm64 format format-check lint test setup-floci setup-postgres setup-oci setup-authentik setup-mailpit check-hex test-integration race verify spike-sqlite

build:
	CGO_ENABLED=0 go build ./...

build-arm64:
	GOARCH=arm64 CGO_ENABLED=0 go build ./...

# Runs the suites with an arm64 build under QEMU user emulation
# (qemu-aarch64). Without binfmt_misc registration, tests that re-execute
# their own binary or build and run a helper cannot run and are reported;
# the integration suite still runs and the target fails if either suite failed.
verify-arm64: build-arm64 setup-floci setup-postgres setup-oci setup-mailpit
	@status=0; \
	GOARCH=arm64 CGO_ENABLED=0 go test -exec qemu-aarch64 -count=1 ./... || status=1; \
	GOARCH=arm64 CGO_ENABLED=0 go test -exec qemu-aarch64 -p=1 -timeout=60m -tags=integration -count=1 ./... || status=1; \
	exit $$status

format:
	gofmt -w cmd internal

format-check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }

lint:
	go vet ./...
	go vet -tags=integration ./...
	bash -n scripts/setup-floci.sh
	bash -n scripts/setup-postgres.sh
	bash -n scripts/setup-oci.sh
	bash -n scripts/setup-authentik.sh
	bash -n scripts/setup-mailpit.sh
	bash -n scripts/check-hex.sh

test:
	go test -count=1 ./...

setup-floci:
	bash scripts/setup-floci.sh

setup-postgres:
	bash scripts/setup-postgres.sh

setup-oci:
	bash scripts/setup-oci.sh

setup-authentik:
	bash scripts/setup-authentik.sh

setup-mailpit:
	bash scripts/setup-mailpit.sh

check-hex:
	bash scripts/check-hex.sh

# The release gate keeps its defaults: three rounds, one package at a time.
# Both are overridable for local work, e.g. `make test-integration INTEGRATION_ROUNDS=1`.
INTEGRATION_ROUNDS ?= 3
INTEGRATION_P ?= 1

test-integration: setup-floci setup-postgres setup-oci setup-authentik setup-mailpit check-hex
	@for round in $$(seq 1 $(INTEGRATION_ROUNDS)); do \
		echo "Integration round $$round/$(INTEGRATION_ROUNDS)"; \
		CGO_ENABLED=0 go test -p=$(INTEGRATION_P) -timeout=20m -tags=integration -count=1 ./... || exit 1; \
	done

race: setup-floci setup-postgres setup-oci setup-authentik setup-mailpit check-hex
	go test -p=1 -race -timeout=20m -tags=integration -count=1 ./...

verify: build format-check lint test test-integration race

# verify-fast is the pre-merge loop: everything cheap on the whole tree, then
# one race-enabled integration pass, only on the packages the change can affect
# (see scripts/changed-packages.sh; shared fixtures and build files widen it to
# everything). It does NOT replace verify-release, which stays the release gate.
FAST_P ?= 4
.PHONY: verify-fast
verify-fast: build format-check lint test setup-floci setup-postgres setup-oci setup-authentik setup-mailpit check-hex
	@packages=$$(bash scripts/changed-packages.sh); \
	if [ -z "$$packages" ]; then echo "verify-fast: no Go package affected"; exit 0; fi; \
	echo "verify-fast: $$(echo "$$packages" | wc -l) affected package(s)"; \
	go test -p=$(FAST_P) -race -timeout=20m -tags=integration -count=1 $$packages

.PHONY: verify-release
verify-release:
	bash scripts/verify-release.sh

spike-sqlite:
	go run ./cmd/spikes/sqlitebackup
