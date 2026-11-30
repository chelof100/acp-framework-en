# ACP Framework — Makefile
#
# Targets:
#   make demo          — start the ACP server with the RFC 8037 dev key, run health check
#   make build         — build the Go server binary
#   make test          — run all Go tests
#   make vectors       — run conformance test vectors
#   make python-demo   — run the Python admission control demo (offline)
#   make docker-build  — build the Docker image locally
#   make docker-push   — push to GHCR (requires docker login ghcr.io)
#   make clean         — remove build artifacts

.PHONY: demo build test vectors python-demo docker-build docker-push clean

# RFC 8037 Test Key A — for development only
DEV_PUBKEY := cA4s58S2dEJ-qye6EpJaJKKaVfvPT8mAQf97Vo8TInk
GO_DIR     := impl/go
PY_DIR     := impl/python
IMAGE      := ghcr.io/chelof100/acp-server

# ─── demo ─────────────────────────────────────────────────────────────────────
demo:
	@echo "Suspended: the server is under security review" && exit 1

# ─── build ────────────────────────────────────────────────────────────────────
build:
	@echo "=== Building ACP server ==="
	cd $(GO_DIR) && go build -ldflags="-s -w" -o acp-server ./cmd/acp-server
	@echo "Binary: $(GO_DIR)/acp-server"

# ─── test ─────────────────────────────────────────────────────────────────────
test:
	@echo "=== Running Go tests ==="
	cd $(GO_DIR) && go test ./...

# ─── vectors ──────────────────────────────────────────────────────────────────
vectors: build
	@echo "=== Running conformance test vectors ==="
	cd $(GO_DIR) && go build ./cmd/acp-evaluate
	cd $(GO_DIR) && go run ./cmd/acp-runner \
		--impl ./acp-evaluate \
		--suite ../../compliance/test-vectors

# ─── python-demo ──────────────────────────────────────────────────────────────
python-demo:
	@echo "=== ACP Python admission control demo (offline) ==="
	cd $(PY_DIR) && pip install -e . -q && python examples/admission_control_demo.py

# ─── docker-build ─────────────────────────────────────────────────────────────
docker-build:
	@echo "Suspended: the server is under security review" && exit 1

# ─── docker-push ──────────────────────────────────────────────────────────────
docker-push:
	@echo "Suspended: the server is under security review" && exit 1

# ─── clean ────────────────────────────────────────────────────────────────────
clean:
	cd $(GO_DIR) && rm -f acp-server acp-server.exe acp-evaluate acp-evaluate.exe \
		acp-runner acp-runner.exe acp-sign-vectors acp-sign-vectors.exe \
		gen-ledger-vectors gen-ledger-vectors.exe gen-exec-vectors gen-exec-vectors.exe
	@echo "Clean complete."
