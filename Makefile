VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X github.com/authsec-ai/authsec-cli/internal/cli.Version=$(VERSION) -X github.com/authsec-ai/authsec-cli/internal/cli.Commit=$(COMMIT)

.PHONY: build test vet lint golden cross release collector-image clean bpf ebpf-test execguard-test

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/authsec-cli ./cmd/authsec-cli

test:
	go test ./...

vet:
	go vet ./...

lint: vet
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

# Rewrite the golden report after an intended change; review the diff.
golden:
	go test ./internal/scan -run Golden -update

# Rebuild the eBPF objects (clang in Docker; the objects are committed).
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpf
bpf:
	docker build -q -t authsec-cli-bpf -f build/bpf.Dockerfile build/ >/dev/null
	docker run --rm -u $(shell id -u):$(shell id -g) -v $(CURDIR):/src authsec-cli-bpf \
	  sh -c 'for o in internal/sensor/bpf/sensor internal/execguard/bpf/execguard; do \
	    clang $(BPF_CFLAGS) -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu -c $$o.c -o $$o.o && llvm-strip -g $$o.o || exit 1; done'

# Load the sensor for real (root in a privileged container) and check it.
ebpf-test:
	bash scripts/ebpf-smoke.sh

# Load the exec guard for real and check what it refuses.
execguard-test:
	bash scripts/execguard-smoke.sh

# The release targets build from any host (no cgo).
cross:
	GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/authsec-cli-linux-amd64 ./cmd/authsec-cli
	GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/authsec-cli-linux-arm64 ./cmd/authsec-cli
	GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/authsec-cli-darwin-arm64 ./cmd/authsec-cli
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/authsec-cli-windows-amd64.exe ./cmd/authsec-cli

# The host collector image (authsec-local), from the linux/amd64 binary.
COLLECTOR_IMAGE ?= authsec/iga-host-collector
collector-image:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o build/collector/authsec-cli ./cmd/authsec-cli
	cp build/collector.Dockerfile build/collector/Dockerfile
	docker build -t $(COLLECTOR_IMAGE):$(VERSION) -t $(COLLECTOR_IMAGE):latest build/collector

# Release files in dist/: the binaries, install.sh and SHA256SUMS, uploaded
# as they are to a release (install.sh downloads from the same place).
release: lint test cross
	mkdir -p dist
	cp bin/authsec-cli-linux-amd64 bin/authsec-cli-linux-arm64 bin/authsec-cli-darwin-arm64 bin/authsec-cli-windows-amd64.exe dist/
	cp scripts/install.sh dist/install.sh
	cd dist && sha256sum authsec-cli-* install.sh > SHA256SUMS
	@echo "dist/ ready for $(VERSION):"; ls -l dist

clean:
	go clean
	rm -f bin/authsec-cli bin/authsec-cli-*
	rm -rf dist
