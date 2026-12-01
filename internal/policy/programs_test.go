package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/access"
	"github.com/authsec-ai/authsec-cli/internal/events"
)

func TestPathGlobMatch(t *testing.T) {
	for _, c := range []struct {
		pat, path string
		want      bool
	}{
		{"/usr/bin/git", "/usr/bin/git", true},
		{"/usr/bin/git", "/usr/bin/gitk", false},
		{"/usr/bin/*", "/usr/bin/git", true},
		{"/usr/bin/*", "/usr/bin/x/git", false}, // * stays in its folder
		{"/usr/lib/node_modules/**", "/usr/lib/node_modules/a/b/c", true},
		{"/usr/lib/node_modules/**", "/usr/lib/node_modules", true},
		{"/opt/**/bin/tool", "/opt/a/b/bin/tool", true},
		{"/opt/**/bin/tool", "/opt/bin/tool", true},
		{"/opt/**/bin/tool", "/opt/a/bin/tool2", false},
		{"/usr/bin/python3*", "/usr/bin/python3.12", true},
		{"/usr/bin/py*n3", "/usr/bin/python3", true},
		{"/usr/bin/git", "/usr/bin/../bin/git", true}, // cleaned
	} {
		if got := PathGlobMatch(c.pat, c.path); got != c.want {
			t.Errorf("PathGlobMatch(%q, %q) = %v, want %v", c.pat, c.path, got, c.want)
		}
	}
	if r := GlobRoot("/usr/lib/**/bin/*"); r != "/usr/lib" {
		t.Errorf("GlobRoot = %q", r)
	}
	if r := GlobRoot("/usr/bin/git"); r != "/usr/bin/git" {
		t.Errorf("GlobRoot of a plain path = %q", r)
	}
}

func programsPolicy(mode, progMode string, allow ...string) string {
	var b strings.Builder
	b.WriteString("apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: codex}\nmode: " + mode + "\nnetwork: {default: allow}\n")
	b.WriteString("commands: {default: allow}\nmcp_servers: {default: allow}\nprograms:\n  mode: " + progMode + "\n")
	if len(allow) > 0 {
		b.WriteString("  allow:\n")
		for _, a := range allow {
			b.WriteString("    - " + a + "\n")
		}
	}
	return b.String()
}

func TestProgramsValidation(t *testing.T) {
	issue := func(doc, want string, warn bool) {
		t.Helper()
		_, issues := Parse([]byte(doc))
		for _, i := range issues {
			if strings.Contains(i.Message, want) && i.Warning == warn {
				return
			}
		}
		t.Errorf("want issue %q (warning %v), got %v\n%s", want, warn, issues, doc)
	}
	issue(programsPolicy("enforce", "armed", "/usr/bin/git"), "is not a mode", false)
	issue(programsPolicy("enforce", "enforce", "usr/bin/git"), "must be absolute", false)
	issue(programsPolicy("enforce", "enforce", "/usr/../bin/sh"), "must not contain ..", false)
	issue(programsPolicy("enforce", "enforce", "/usr/bin/g?t"), "only * (within a folder)", false)
	issue(programsPolicy("enforce", "enforce", "/usr/**bin/git"), "** must be a whole path element", false)
	issue(programsPolicy("enforce", "enforce", `"/home/{home}/x"`), "may only start a path", false)
	issue(programsPolicy("enforce", "enforce", "/lib64/ld-linux-x86-64.so.2"), "dynamic loader", true)
	issue(programsPolicy("enforce", "enforce", "/usr/lib/ld.so"), "dynamic loader", true)
	issue(programsPolicy("enforce", "enforce", "/**"), "allows every program", true)
	issue(programsPolicy("enforce", "enforce"), "nothing is allowed", true)
	issue(programsPolicy("monitor", "enforce", "/usr/bin/git"), "rehearsed, not refused", true)

	p, issues := Parse([]byte(programsPolicy("enforce", "enforce", "/usr/bin/git", `"{home}/.local/bin/*"`)))
	if p == nil || hasErr(issues) {
		t.Fatalf("valid policy refused: %v", issues)
	}
	if got := p.Expand("/home/dev", "").Programs.Allow[1]; got != "/home/dev/.local/bin/*" {
		t.Errorf("expanded {home}: %q", got)
	}
}

func TestProgramsMode(t *testing.T) {
	for _, c := range []struct{ mode, prog, want string }{
		{"enforce", "", ProgramsObserve}, // ships disarmed
		{"enforce", "observe", ProgramsObserve},
		{"enforce", "rehearse", ProgramsRehearse},
		{"enforce", "enforce", ProgramsEnforce},
		{"monitor", "enforce", ProgramsRehearse}, // monitor blocks nothing
	} {
		p := &Policy{Mode: c.mode, Programs: Programs{Mode: c.prog}}
		if got := p.ProgramsMode(); got != c.want {
			t.Errorf("mode %s, programs %q: %s, want %s", c.mode, c.prog, got, c.want)
		}
	}
}

func TestDecideProgramFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "python3.12")
	_ = os.WriteFile(real, []byte("#!/bin/true\n"), 0o755)
	link := filepath.Join(dir, "python3")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "evil")
	_ = os.WriteFile(other, nil, 0o755)
	evilLink := filepath.Join(dir, "git") // a link named like an allowed program
	_ = os.Symlink(other, evilLink)

	p := &Policy{Programs: Programs{Allow: []string{link, filepath.Join(dir, "git")}}}
	if d := p.DecideProgramFile(real); d.Action != Allow {
		t.Errorf("the file an allowed link leads to: %v", d)
	}
	if d := p.DecideProgramFile(link); d.Action != Allow {
		t.Errorf("the allowed link: %v", d)
	}
	// The path is listed, but the kernel sees the file it leads to; the
	// list allows that file too (it is the file the listed path names).
	if d := p.DecideProgramFile(other); d.Action != Allow {
		t.Errorf("listed path's target: %v", d)
	}
	if d := (&Policy{Programs: Programs{Allow: []string{link}}}).DecideProgramFile(other); d.Action != Deny {
		t.Errorf("an unlisted file: %v", d)
	}
}

func TestGeneratePrograms(t *testing.T) {
	act := &access.Summary{ID: "codex", Name: "Codex", Commands: []access.Command{
		{Program: "git", Paths: []string{"/usr/bin/git"}, Count: 4},
		{Program: "node", Paths: []string{"/usr/bin/node", "/home/dev/.nvm/versions/node/v22/bin/node"}, Count: 9},
		{Program: "ld-linux-x86-64.so.2", Paths: []string{"/lib64/ld-linux-x86-64.so.2"}, Count: 1},
		{Program: "x", Paths: []string{"relative/x"}, Count: 1},
	}}
	g := Generate(GenInput{AgentID: "codex", AgentName: "Codex", Activity: act, Home: "/home/dev", Now: time.Now(),
		IsRepo: func(string) bool { return false }})
	p := g.Policy
	if p.Programs.Mode != ProgramsObserve {
		t.Errorf("generated programs mode %q, want observe (disarmed)", p.Programs.Mode)
	}
	want := []string{"/usr/bin/git", "/usr/bin/node", "{home}/.nvm/versions/node/v22/bin/node"}
	if strings.Join(p.Programs.Allow, ",") != strings.Join(want, ",") {
		t.Errorf("allow = %v, want %v", p.Programs.Allow, want)
	}
	if !strings.Contains(g.Notes["programs"], "dynamic loader") {
		t.Errorf("loader not explained: %q", g.Notes["programs"])
	}
	back, issues := Parse(Render(g))
	if back == nil || hasErr(issues) || back.Programs.Mode != ProgramsObserve || len(back.Programs.Allow) != 3 {
		t.Fatalf("render round trip: %v %v\n%s", issues, back, Render(g))
	}
}

// policy check replays what agents ran against a programs list, armed or
// not, so a list can be previewed before it is rehearsed.
func TestSimulatePrograms(t *testing.T) {
	dir := t.TempDir()
	git := filepath.Join(dir, "git")
	curl := filepath.Join(dir, "curl")
	_ = os.WriteFile(git, []byte("x"), 0o755)
	_ = os.WriteFile(curl, []byte("x"), 0o755)
	p, issues := Parse([]byte(programsPolicy("enforce", "observe", git)))
	if p == nil || hasErr(issues) {
		t.Fatal(issues)
	}
	codex := &events.Agent{ID: "codex"}
	recs := []events.Record{
		{Type: events.Process, Agent: codex, Exe: git, Args: []string{"git", "status"}},
		{Type: events.Process, Agent: codex, Exe: curl, Args: []string{"curl", "x"}},
		{Type: events.Process, Agent: codex, Exe: curl, Args: []string{"curl", "y"}},
	}
	imp := Simulate(p, recs, func(a events.Agent) bool { return a.ID == "codex" }, "/home/dev")
	var got []Hit
	for _, h := range imp.Hits {
		if h.Kind == "program" {
			got = append(got, h)
		}
	}
	if len(got) != 1 || got[0].What != curl || got[0].Count != 2 {
		t.Errorf("program hits = %+v", got)
	}
	// No list at all: nothing to say about programs.
	p.Programs.Allow = nil
	for _, h := range Simulate(p, recs, func(events.Agent) bool { return true }, "").Hits {
		if h.Kind == "program" {
			t.Errorf("a policy without a programs list reported %+v", h)
		}
	}
}
