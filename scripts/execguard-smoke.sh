#!/usr/bin/env bash
# Loads the exec guard for real and checks what it refuses. Needs Docker and a
# kernel with the BPF LSM active; does not need sudo.
#
# 1. The guard alone (root in a privileged container sharing the host's
#    cgroup tree): the check is attached machine-wide but acts only in the
#    test's own cgroup.
# 2. The daemon with a programs policy, in a privileged container with its
#    own PID, network and cgroup namespaces (its own nftables table and
#    cgroup tree, so a daemon running on the host is not touched), and an
#    agent re-run with `run --enforce`.
set -euo pipefail
out="$(mktemp -d)"
trap 'docker run --rm -v "$out":/o ubuntu:24.04 rm -rf /o/e2e >/dev/null 2>&1 || true; rm -rf "$out"' EXIT

echo "== the guard"
CGO_ENABLED=0 go test -c -o "$out/execguard.test" ./internal/execguard
docker run --rm --privileged --cgroupns host -v "$out":/t ubuntu:24.04 \
  sh -c 'mount -t securityfs none /sys/kernel/security 2>/dev/null; /t/execguard.test -test.run Kernel -test.v'

echo "== the daemon"
mkdir -p "$out/e2e/policies"
CGO_ENABLED=0 go build -o "$out/e2e/authsec-cli" ./cmd/authsec-cli
cat > "$out/e2e/policies/codex.yaml" <<'YAML'
apiVersion: authsec.ai/v1
kind: AgentPolicy
agent: {id: codex}
mode: enforce
network: {default: allow}
commands: {default: allow}
mcp_servers: {default: allow}
programs:
  mode: enforce
  allow: [/usr/bin/dash, /usr/bin/true, /usr/bin/cp, /usr/bin/ln]
YAML
cat > "$out/e2e/run.sh" <<'SH'
#!/bin/sh
apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null
mount -t securityfs none /sys/kernel/security 2>/dev/null
mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null
/e2e/authsec-cli daemon run --policies /e2e/policies --log /e2e/events.jsonl --min-rehearsal 0 --no-connect --no-detect 2>/e2e/daemon.err &
D=$!
sleep 4
mkdir -p /tmp/proj
/e2e/authsec-cli run --enforce --dir /e2e/policies --project /tmp/proj --agent codex -- sh -c '
  /usr/bin/true && echo "listed: ran"
  /usr/bin/id >/dev/null 2>&1 && echo "unlisted: ran" || echo "unlisted: refused"
  cp /usr/bin/true /tmp/proj/t2 && /tmp/proj/t2 && echo "copy of listed: ran" || echo "copy of listed: refused"
  ln -s /usr/bin/id /tmp/proj/true && /tmp/proj/true && echo "link named listed: ran" || echo "link named listed: refused"' 2>/dev/null
/usr/bin/id >/dev/null && echo "outside the agent: ran"
kill $D; wait $D 2>/dev/null
grep -q '"exe":"/usr/bin/id".*"kind":"program","enforced":true' /e2e/events.jsonl && echo "refusal logged"
grep -q panic /e2e/daemon.err && echo "daemon panicked"
true
SH
chmod +x "$out/e2e/run.sh"
got=$(docker run --rm --privileged -v "$out/e2e":/e2e ubuntu:24.04 /e2e/run.sh)
echo "$got"
want="listed: ran
unlisted: refused
copy of listed: refused
link named listed: refused
outside the agent: ran
refusal logged"
[ "$got" = "$want" ] || { echo "FAIL: unexpected results"; exit 1; }
echo "ok"
