# ACP Framework — Makefile
#
# Targets:
#   make test          — run Go library tests (cmd/acp-server excluded)
#   make vectors       — run conformance test vectors
#   make python-demo   — run the Python admission control demo (offline)
#   make clean         — remove build artifacts

.PHONY: demo test vectors python-demo docker-build docker-push clean

GO_DIR     := impl/go
PY_DIR     := impl/python

# ─── demo ─────────────────────────────────────────────────────────────────────
demo:
	@echo "Suspended: the server is under security review" && exit 1

# ─── test ─────────────────────────────────────────────────────────────────────
test:
	@echo "=== Running Go library tests (server excluded) ==="
	# cmd/acp-server tests start the server on all interfaces: excluded.
	cd $(GO_DIR) && go test $$(go list ./... | grep -v '/cmd/acp-server$$')

# ─── vectors ──────────────────────────────────────────────────────────────────
vectors:
	@echo "=== Running conformance test vectors ==="
	cd $(GO_DIR) && go build ./cmd/acp-evaluate
	cd $(GO_DIR) && go run ./cmd/acp-runner run \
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
