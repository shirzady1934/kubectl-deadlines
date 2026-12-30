# SPDX-License-Identifier: GPL-3.0-or-later
GO ?= go
IMAGE ?= kubectl-deadlines-probe:dev
BIN := bin
# Release builds: the version, and the probe image the CLI uses by default
# (ref@sha256:…; make dist also writes its digest into dist/install.yaml).
VERSION ?= dev
PROBE_IMAGE ?=
LDFLAGS := -X main.version=$(VERSION) -X main.defaultImage=$(PROBE_IMAGE)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: all generate build test check-bpf e2e-lite image dist clean

all: generate build test check-bpf

generate:
	$(GO) generate ./internal/bpfobj

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/kubectl-deadlines ./cmd/kubectl-deadlines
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

# The release files in dist/: a CLI archive per platform (the binary, LICENSE,
# README.md), install.yaml allowing PROBE_IMAGE's digest under the key
# $(VERSION) (so a later release's digest is added next to it, not over it),
# rbac.yaml, SHA256SUMS, and the Krew manifest deadlines.yaml: .krew.yaml rendered
# as krew-release-bot renders it, the copy plugins/deadlines.yaml is updated from.
DIGEST = $(lastword $(subst @, ,$(PROBE_IMAGE)))
dist:
	@case "$(PROBE_IMAGE)" in *@sha256:*) ;; *) echo "PROBE_IMAGE must be ref@sha256:..." >&2; exit 1;; esac
	rm -rf dist
	mkdir -p dist/stage
	set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		name=kubectl-deadlines_$(VERSION)_$${os}_$${arch}; mkdir -p dist/stage/$$name; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "-s -w $(LDFLAGS)" \
			-o dist/stage/$$name/kubectl-deadlines$$ext ./cmd/kubectl-deadlines; \
		cp LICENSE README.md dist/stage/$$name/; \
		tar -C dist/stage -czf dist/$$name.tar.gz $$name; \
	done
	rm -rf dist/stage
	$(GO) run ./hack/installyaml -version $(VERSION) -digest $(DIGEST) > dist/install.yaml
	cp deploy/rbac.yaml dist/
	# SHA256SUMS is written twice: first for the archives, which the Krew
	# manifest is made from, then again to cover the manifest as well. Each
	# time the file list is taken before SHA256SUMS is written, so it never
	# lists itself.
	cd dist && files=$$(ls) && if command -v sha256sum >/dev/null; then sha256sum $$files; \
		else shasum -a 256 $$files; fi > SHA256SUMS
	$(GO) run ./hack/krewmanifest -version $(VERSION) -sums dist/SHA256SUMS > dist/deadlines.yaml
	cd dist && files=$$(ls | grep -vx SHA256SUMS) && if command -v sha256sum >/dev/null; then sha256sum $$files; \
		else shasum -a 256 $$files; fi > SHA256SUMS

clean:
	rm -rf $(BIN) dist
