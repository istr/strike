.PHONY: build generate golden lint test integration vuln check

build: generate
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o strike ./cmd/strike

# --- Schema pipeline: CUE -> JSON Schema -> Go/Rust types ---

# Generate JSON Schema exports and Go types from the CUE contracts.
generate:
	go generate ./contract

# Update golden test fixtures (run after intentional changes to sign/pack/digest).
golden:
	go test ./internal/executor/ -run Golden -update -count=1
	@echo "golden fixtures updated -- commit if changes are intentional"

# --- Quality gates ---

# Go-side type-discipline gate: conversion ownership, the three flow classes,
# and stuttering accessors, all over one extractor traversal.
.PHONY: lint-type
lint-type:
	go tool linttype ./...

# Standalone gate, intentionally not in the aggregate `lint` target: it reports
# hand-written types that a CUE-first tree would generate instead, and is run on
# demand rather than gating.
.PHONY: lint-cue
lint-cue:
	go tool lintcue ./...

# Gate for the eight tree-wide source checks that need no Go type information:
# printable-ASCII source, ADR-index coverage, the base64 DER blob allowlist,
# the fixture record that mirrors its fixture half, the digest pins and
# Containerfile programs of the container declarations, the relative links of
# every Markdown file, the names, markers and states of the claims ledger, and
# the format and the amendment count of the decision records. All walk the
# module tree from the directory holding go.mod, so the command takes no
# package pattern; it is run from the repository root.
.PHONY: lint-doc
lint-doc:
	go tool lintdoc

.PHONY: lint-arch
lint-arch:
	go run github.com/fe3dback/go-arch-lint@v1.19.3 check --project-path .

lint-ci:
	golangci-lint run ./...

lint-cue-fmt:
	go tool cue fmt --check --files contract bootstrap

# Unreachable functions, test callers included. deadcode exits 0 when it
# reports, so any output fails the gate. Pinned by version because the
# in-module form needs golang.org/x/telemetry in go.sum.
.PHONY: lint-deadcode
lint-deadcode:
	out=$$(go run golang.org/x/tools/cmd/deadcode@v0.54.0 -test ./...) || exit 1; \
	if [ -n "$$out" ]; then echo "$$out"; exit 1; fi

lint: lint-ci lint-type lint-arch lint-doc lint-cue-fmt lint-deadcode
	go tool lintcue -contract

# The race detector needs cgo and a C compiler, which the dev container does
# not carry. test and integration run go test in a sibling from the race image
# (docs/DEVELOPMENT-ENDPOINT-PREMISES.md). A sibling's bind mounts resolve on
# the endpoint, so the socket path is the one the engine reports for itself.
RACE_IMAGE = localhost/strike-race
ENGINE_SOCKET = $(patsubst unix://%,%,$(shell podman info --format '{{.Host.RemoteSocket.Path}}'))
RACE_RUN = podman run --rm --network=host \
	-v $(ENGINE_SOCKET):/run/podman/podman.sock -e CONTAINER_HOST=unix:///run/podman/podman.sock \
	-e STRIKE_INTEGRATION -v $(CURDIR):$(CURDIR) -w $(CURDIR) \
	-v strike-race-gomod:/gomod -e GOMODCACHE=/gomod -v strike-race-gocache:/gocache -e GOCACHE=/gocache \
	-e GOTOOLCHAIN=local $(RACE_IMAGE)

.PHONY: race-image
race-image:
	podman build -q -t $(RACE_IMAGE) .devcontainer/race

# -count=1 turns off the reuse of test results: the test cache cannot see the
# state behind the engine socket, so a cached pass would not prove that the
# integration tests ran.
test: race-image
	$(RACE_RUN) go test -race -count=1 -coverprofile=coverage.out -covermode=atomic ./...
	@go tool cover -func=coverage.out | tail -1

# Integration tests (auto-detects podman socket; set STRIKE_INTEGRATION=0 to skip).
integration: race-image
	$(RACE_RUN) go test -race -v -count=1 ./...

vuln:
	govulncheck ./...

# Run all quality gates (CI entry point).
check: lint vuln test build
