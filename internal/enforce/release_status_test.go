package enforce

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec-cli/internal/events"
	"github.com/authsec-ai/authsec-cli/internal/policy"
)

const codexConsoleEnforce = `apiVersion: authsec.ai/v1
kind: AgentPolicy
agent: {id: codex}
mode: enforce
network:
  default: allow
  deny:
    - {cidr: 203.0.113.7/32, port: 443}
    - {cidr: 203.0.113.8/32, port: 443}
`

// A release with nothing to lift (a wrong-case id, an agent enforced only by
// its policy, an unknown pid) says so and changes nothing; before, it
// answered "released" and the instance stayed as it was.
func TestReleaseOfWhatIsNotQuarantined(t *testing.T) {
	cg, fw := newFakeCG(), &fakeFW{}
	statePath := filepath.Join(t.TempDir(), "state.json")
	e := NewEngine(EngineConfig{Cgroups: cg, Firewall: fw, StatePath: statePath})
	e.SetPolicies(setOf(t, codexConsoleEnforce))
	e.AgentStarted(events.Agent{ID: "codex", Name: "Codex", PID: 200}, []int{200})
	if err := e.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		agent string
		pid   int
	}{{"Codex", 0}, {"codex", 0}, {"", 200}, {"", 999}} {
		if n, err := e.Release(c.agent, c.pid); !errors.Is(err, ErrNotQuarantined) || n != 0 {
			t.Errorf("Release(%q, %d) = %d, %v; want 0, ErrNotQuarantined", c.agent, c.pid, n, err)
		}
	}
	if st := e.Status(); len(st.Enforced) != 1 || st.Enforced[0].Quarantined {
		t.Errorf("a release of nothing changed the enforcement: %+v", st.Enforced)
	}
	if _, err := os.Stat(statePath); err == nil {
		t.Error("a release of nothing wrote the quarantine state")
	}
	// A real quarantine is still lifted.
	if _, err := e.Quarantine("codex", 0); err != nil {
		t.Fatal(err)
	}
	if !e.Quarantined("codex", 0) || !e.Quarantined("", 200) {
		t.Error("Quarantined misses an id quarantine")
	}
	if n, err := e.Release("codex", 0); n != 1 || err != nil || cg.frozen["codex-200"] {
		t.Errorf("release of a quarantine: %d %v frozen %v", n, err, cg.frozen)
	}
}

// Released by id while its pid is quarantined too: the error names the pid
// (before, it named the agent of pid 0, an empty id).
func TestReleaseByIDNamesTheHoldingPID(t *testing.T) {
	cg, fw := newFakeCG(), &fakeFW{}
	e := NewEngine(EngineConfig{Cgroups: cg, Firewall: fw})
	e.SetPolicies(setOf(t, codexMonitor))
	e.AgentStarted(events.Agent{ID: "codex", PID: 200}, []int{200})
	if _, err := e.Quarantine("codex", 200); err != nil {
		t.Fatal(err)
	}
	_, err := e.Release("codex", 0)
	if err == nil || !strings.Contains(err.Error(), "release the pid 200") {
		t.Errorf("release by id of a pid quarantine: %v", err)
	}
	if n, err := e.Release("", 200); n != 1 || err != nil {
		t.Errorf("release by pid: %d %v", n, err)
	}
}

// Status says which file each policy came from and, for an enforced
// instance, whether its network is open but for a deny list.
func TestStatusNamesPolicyFiles(t *testing.T) {
	cg, fw := newFakeCG(), &fakeFW{}
	dir := filepath.Join(t.TempDir(), "console-policies")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "codex.yaml")
	if err := os.WriteFile(path, []byte(codexConsoleEnforce), 0o644); err != nil {
		t.Fatal(err)
	}
	files, err := policy.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(EngineConfig{Cgroups: cg, Firewall: fw})
	e.SetPolicies(policy.NewSet(files))
	e.AgentStarted(events.Agent{ID: "codex", PID: 200}, []int{200})
	if err := e.Flush(); err != nil {
		t.Fatal(err)
	}
	st := e.Status()
	if st.PolicyFiles["codex"] != path {
		t.Errorf("PolicyFiles = %v, want codex -> %s", st.PolicyFiles, path)
	}
	if len(st.Enforced) != 1 {
		t.Fatalf("enforced = %+v", st.Enforced)
	}
	g := st.Enforced[0]
	if g.PolicyFile != path || !g.DefaultAllow || g.Denied != 2 || g.Allowed != 0 {
		t.Errorf("group status = %+v, want the console file, default allow, 2 denied", g)
	}
	// The file breaks: the last good policy (and its file) stay.
	if err := os.WriteFile(path, []byte("agent: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	files, _ = policy.LoadDir(dir)
	e.SetPolicies(policy.NewSet(files))
	if g := e.Status().Enforced; len(g) != 1 || g[0].PolicyFile != path {
		t.Errorf("after the file broke: %+v", g)
	}
}
