# SPDX-License-Identifier: GPL-3.0-or-later
GO ?= go
IMAGE ?= kubectl-deadlines-probe:dev
BIN := bin

.PHONY: all generate build test check-bpf e2e-lite image clean

all: generate build test check-bpf

generate:
	$(GO) generate ./internal/bpfobj

build:
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN)/kubectl-deadlines ./cmd/kubectl-deadlines
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN)/probe ./cmd/probe

test:
	$(GO) vet ./...
	$(GO) test ./...

# Under kernel lockdown (confidentiality) bpf_probe_read_kernel is refused:
# the object must not call it.
check-bpf:
	$(GO) run ./hack/checkbpf internal/bpfobj/probe_bpfel.o

# Runs the probe against real traffic on this machine's kernel (needs docker).
e2e-lite: build
	CGO_ENABLED=0 $(GO) build -o $(BIN)/e2elite ./hack/e2elite
	docker run --rm --privileged --cgroupns=private -v $(CURDIR)/$(BIN)/probe:/probe:ro \
		-v $(CURDIR)/$(BIN)/e2elite:/e2elite:ro alpine:3 /e2elite /probe

image:
	docker build -t $(IMAGE) .

clean:
	rm -rf $(BIN)
