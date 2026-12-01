package enforce

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/events"
	"github.com/authsec-ai/authsec-cli/internal/execguard"
)

type fakeGuard struct {
	ino      uint64
	idOf     map[string]execguard.Ident
	allowed  map[uint32][]execguard.Ident
	agents   map[uint64]execSetting
	identify int
}

func newFakeGuard() *fakeGuard {
	return &fakeGuard{idOf: map[string]execguard.Ident{}, allowed: map[uint32][]execguard.Ident{}, agents: map[uint64]execSetting{}}
}

func (f *fakeGuard) Identify(paths []string) (map[string]execguard.Ident, map[string]error) {
	f.identify++
	out := map[string]execguard.Ident{}
	for _, p := range paths {
		if _, ok := f.idOf[p]; !ok {
			f.ino++
			f.idOf[p] = execguard.Ident{Dev: 1, Ino: f.ino}
		}
		out[p] = f.idOf[p]
	}
	return out, nil
}
func (f *fakeGuard) SetAllowed(slot uint32, ids []execguard.Ident) error {
	f.allowed[slot] = append([]execguard.Ident(nil), ids...)
	return nil
}
func (f *fakeGuard) DropList(slot uint32) { delete(f.allowed, slot) }
func (f *fakeGuard) SetAgent(cg uint64, slot uint32, mode execguard.Mode) error {
	f.agents[cg] = execSetting{slot: slot, mode: mode}
	return nil
}
func (f *fakeGuard) RemoveAgent(cg uint64) { delete(f.agents, cg) }

func programsDoc(mode, progMode, allow string) string {
	return fmt.Sprintf("apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: codex}\nmode: %s\nnetwork: {default: allow}\nprograms:\n  mode: %s\n  allow:\n    - %s\n", mode, progMode, allow)
}

type progEnv struct {
	e     *Engine
	g     *fakeGuard
	fw    *fakeFW
	now   time.Time
	log   []events.Record
	dir   string
	state string
}

func newProgEnv(t *testing.T, min time.Duration) *progEnv {
	t.Helper()
	env := &progEnv{g: newFakeGuard(), fw: &fakeFW{}, now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), dir: t.TempDir()}
	for _, n := range []string{"git", "node", "curl"} {
		_ = os.WriteFile(filepath.Join(env.dir, n), []byte("x"), 0o755)
	}
	env.state = filepath.Join(t.TempDir(), "state.json")
	env.e = env.engine(min)
	return env
}

func (env *progEnv) engine(min time.Duration) *Engine {
	return NewEngine(EngineConfig{Cgroups: newFakeCG(), Firewall: env.fw, StatePath: env.state,
		Log: func(r events.Record) { env.log = append(env.log, r) }, Now: func() time.Time { return env.now },
		ExecGuard: env.g, MinRehearsal: min,
		CgroupID: func(name string) (uint64, error) { return uint64(len(name)) * 1000, nil }})
}

func (env *progEnv) only(t *testing.T) execSetting {
	t.Helper()
	if len(env.g.agents) != 1 {
		t.Fatalf("guard agents = %v", env.g.agents)
	}
	for _, s := range env.g.agents {
		return s
	}
	return execSetting{}
}

func (env *progEnv) noted(substr string) bool {
	for _, r := range env.log {
		if strings.Contains(r.Note, substr) {
			return true
		}
	}
	return false
}

// A monitor policy rehearsing its programs gets a group for the exec check
// and no network rules.
func TestProgramsRehearseWithoutNetworkEnforcement(t *testing.T) {
	env := newProgEnv(t, time.Hour)
	env.e.SetPolicies(setOf(t, programsDoc("monitor", "rehearse", env.dir+"/*")))
	env.e.AgentStarted(events.Agent{ID: "codex", PID: 200}, []int{200})
	if err := env.e.Flush(); err != nil {
		t.Fatal(err)
	}
	if s := env.only(t); s.mode != execguard.Rehearse || len(env.g.allowed[s.slot]) != 3 {
		t.Fatalf("setting %v, allowed %v", s, env.g.allowed)
	}
	if rules := env.e.Rules(); len(rules) != 0 {
		t.Errorf("network rules for a monitor policy: %v", rules)
	}
	st := env.e.Status()
	if len(st.Enforced) != 1 || !st.Enforced[0].ProgramsOnly || len(st.Programs) != 1 || st.Programs[0].Files != 3 {
		t.Errorf("status: %+v", st)
	}
	// Back to observe: the check is lifted.
	env.e.SetPolicies(setOf(t, programsDoc("monitor", "observe", env.dir+"/*")))
	_ = env.e.Flush()
	if len(env.g.agents) != 0 || len(env.g.allowed) != 0 {
		t.Errorf("observe kept the check: %v %v", env.g.agents, env.g.allowed)
	}
}

// enforce arms only after a clean rehearsal of the same list; a refusal in
// rehearsal or a changed list starts the wait again; the record persists.
func TestProgramsEnforceWaitsForCleanRehearsal(t *testing.T) {
	env := newProgEnv(t, time.Hour)
	env.e.SetPolicies(setOf(t, programsDoc("enforce", "enforce", env.dir+"/git")))
	env.e.AgentStarted(events.Agent{ID: "codex", PID: 200}, []int{200})
	_ = env.e.Flush()
	if s := env.only(t); s.mode != execguard.Rehearse {
		t.Fatalf("enforce before rehearsal: %v", s)
	}
	if !env.noted("enforce waits for a clean rehearsal") {
		t.Errorf("the wait is not explained: %v", env.log)
	}
	env.now = env.now.Add(40 * time.Minute)
	s := env.only(t)
	env.e.ProgramRefused(execguard.Refusal{Cgroup: firstKey(env.g.agents), Slot: s.slot, Mode: execguard.Rehearse, PID: 201, Path: env.dir + "/curl"})
	env.now = env.now.Add(40 * time.Minute) // 80 min since start, 40 since the refusal
	env.e.Tick()
	_ = env.e.Flush()
	if s := env.only(t); s.mode != execguard.Rehearse {
		t.Fatalf("armed despite a refusal 40 min ago: %v", s)
	}
	env.now = env.now.Add(30 * time.Minute)
	env.e.Tick()
	_ = env.e.Flush()
	if s := env.only(t); s.mode != execguard.Enforce {
		t.Fatalf("not armed after a clean hour: %v", s)
	}
	// A restarted daemon remembers the rehearsal.
	env2 := &progEnv{g: newFakeGuard(), fw: &fakeFW{}, now: env.now, state: env.state}
	e2 := env2.engine(time.Hour)
	e2.SetPolicies(setOf(t, programsDoc("enforce", "enforce", env.dir+"/git")))
	e2.AgentStarted(events.Agent{ID: "codex", PID: 300}, []int{300})
	_ = e2.Flush()
	if s := env2.only(t); s.mode != execguard.Enforce {
		t.Errorf("restart forgot the rehearsal: %v", s)
	}
	// A changed list rehearses again.
	env.e.SetPolicies(setOf(t, programsDoc("enforce", "enforce", env.dir+"/*")))
	_ = env.e.Flush()
	if s := env.only(t); s.mode != execguard.Rehearse {
		t.Errorf("a changed list armed at once: %v", s)
	}
	// The refusal is logged as a decision.
	found := false
	for _, r := range env.log {
		if r.Type == events.Decision && r.Kind == "program" && r.Exe == env.dir+"/curl" && !r.Enforced {
			found = true
		}
	}
	if !found {
		t.Errorf("rehearsal refusal not logged")
	}
}

// A replaced file (new inode) or a refused program the patterns name makes
// the list resolve again.
func TestProgramsListResolvedAgain(t *testing.T) {
	env := newProgEnv(t, 0)
	env.e.SetPolicies(setOf(t, programsDoc("enforce", "enforce", env.dir+"/*")))
	env.e.AgentStarted(events.Agent{ID: "codex", PID: 200}, []int{200})
	_ = env.e.Flush()
	s := env.only(t)
	if s.mode != execguard.Enforce {
		t.Fatalf("MinRehearsal 0 should arm at once: %v", s)
	}
	n := env.g.identify

	// An upgrade replaces git: new inode.
	git := filepath.Join(env.dir, "git")
	_ = os.Remove(git)
	_ = os.WriteFile(git, []byte("new"), 0o755)
	delete(env.g.idOf, git)
	env.e.Tick()
	_ = env.e.Flush()
	if env.g.identify != n+1 {
		t.Fatalf("replaced file not resolved again (%d identifies)", env.g.identify-n)
	}

	// A new program in the listed folder, refused once, is picked up.
	_ = os.WriteFile(filepath.Join(env.dir, "new-tool"), []byte("x"), 0o755)
	env.e.ProgramRefused(execguard.Refusal{Cgroup: firstKey(env.g.agents), Slot: s.slot, Mode: execguard.Enforce, PID: 201, Path: filepath.Join(env.dir, "new-tool"), Ident: execguard.Ident{Dev: 1, Ino: 900}})
	_ = env.e.Flush()
	if got := len(env.g.allowed[s.slot]); got != 4 {
		t.Errorf("allowed after the new tool: %d files", got)
	}
	// Repeated refusals of one program are logged once per quiet period.
	before := len(env.log)
	for i := 0; i < 5; i++ {
		env.e.ProgramRefused(execguard.Refusal{Cgroup: firstKey(env.g.agents), Slot: s.slot, Mode: execguard.Enforce, PID: 202, Path: "/tmp/evil", Ident: execguard.Ident{Dev: 1, Ino: 901}})
	}
	if got := len(env.log) - before; got != 1 {
		t.Errorf("%d log lines for 5 refusals in a row", got)
	}
	// The agent stops: the check is lifted.
	env.e.AgentStopped(200)
	env.e.Tick()
	_ = env.e.Flush()
	if len(env.g.agents) != 0 {
		t.Errorf("stopped agent still checked: %v", env.g.agents)
	}
}

func firstKey(m map[uint64]execSetting) uint64 {
	for k := range m {
		return k
	}
	return 0
}

// A file deleted and created again may get the same inode number (CI's
// filesystem does): it is still a new version.
func TestSameVersion(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tool")
	_ = os.WriteFile(p, []byte("x"), 0o755)
	was, _ := os.Stat(p)
	same, _ := os.Stat(p)
	if !sameVersion(same, was) {
		t.Error("the same file is a new version")
	}
	time.Sleep(10 * time.Millisecond)
	_ = os.Remove(p)
	_ = os.WriteFile(p, []byte("new"), 0o755)
	now, _ := os.Stat(p)
	if sameVersion(now, was) {
		t.Error("a replaced file (inode number reused or not) is the same version")
	}
}
