#!/usr/bin/env bash
# Loads the exec guard for real (root in a privileged container sharing the
# host's cgroup tree) and checks what it refuses. The check is attached
# machine-wide but acts only in the test's own cgroup. Needs Docker and a
# kernel with the BPF LSM active; does not need sudo.
set -euo pipefail
out="$(mktemp -d)"
trap 'rm -f "$out/execguard.test"; rmdir "$out" 2>/dev/null || true' EXIT
CGO_ENABLED=0 go test -c -o "$out/execguard.test" ./internal/execguard
docker run --rm --privileged --cgroupns host -v "$out":/t ubuntu:24.04 \
  sh -c 'mount -t securityfs none /sys/kernel/security 2>/dev/null; /t/execguard.test -test.run Kernel -test.v'
