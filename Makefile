.PHONY: all build test clean lint fmt run-issuer run-policy-engine run-dashboard docker-build docker-push k8s-apply

# ──────────────────────────────────────────────
# SIGIL — AI Agent Identity & Authorization Mesh
# ──────────────────────────────────────────────

RUST_LOG ?= info
DOCKER_REGISTRY ?= ghcr.io/sigil-mesh
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")

all: build

# ── Build ────────────────────────────────────

build: build-rust build-go build-dashboard

build-rust:
	@echo "==> Building Rust workspace..."
	cargo build --release

build-go:
	@echo "==> Building Go policy engine..."
	cd policy-engine && go build -o ../target/policy-engine ./cmd/...

build-dashboard:
	@echo "==> Building dashboard..."
	cd dashboard && npm install && npm run build

# ── Test ─────────────────────────────────────

test: test-rust test-go

test-rust:
	@echo "==> Running Rust tests..."
	cargo test --workspace

test-go:
	@echo "==> Running Go tests..."
	cd policy-engine && go test ./...

# ── Quality ──────────────────────────────────

lint: lint-rust lint-go

lint-rust:
	cargo clippy --workspace -- -D warnings

lint-go:
	cd policy-engine && go vet ./...

fmt:
	cargo fmt --all
	cd policy-engine && gofmt -w .

check: fmt lint test
	@echo "==> All checks passed"

# ── Run ──────────────────────────────────────

run-issuer:
	RUST_LOG=$(RUST_LOG) cargo run --bin tbit-issuer

run-policy-engine:
	cd policy-engine && go run ./cmd/...

run-dashboard:
	cd dashboard && npm run dev

# ── Docker ───────────────────────────────────

docker-build:
	@echo "==> Building Docker images..."
	docker build -f deploy/docker/Dockerfile -t $(DOCKER_REGISTRY)/tbit-issuer:$(VERSION) .
	docker build -f deploy/docker/Dockerfile -t $(DOCKER_REGISTRY)/tbit-issuer:latest .

docker-push: docker-build
	docker push $(DOCKER_REGISTRY)/tbit-issuer:$(VERSION)
	docker push $(DOCKER_REGISTRY)/tbit-issuer:latest

# ── Kubernetes ───────────────────────────────

k8s-apply:
	kubectl apply -f deploy/kubernetes/crd-tbit.yaml
	kubectl apply -f deploy/kubernetes/rbac.yaml
	kubectl apply -f deploy/kubernetes/operator.yaml

k8s-delete:
	kubectl delete -f deploy/kubernetes/operator.yaml --ignore-not-found
	kubectl delete -f deploy/kubernetes/rbac.yaml --ignore-not-found
	kubectl delete -f deploy/kubernetes/crd-tbit.yaml --ignore-not-found

# ── Clean ────────────────────────────────────

clean:
	cargo clean
	rm -rf target/
	rm -rf dashboard/node_modules dashboard/dist
	cd policy-engine && go clean
	@echo "==> Clean complete"
