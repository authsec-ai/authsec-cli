package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// PathFor names the file of the policy For returns: the agent's own, the
// default's when it falls back, none when For returns none.
func TestSetPathFor(t *testing.T) {
	console, local := t.TempDir(), t.TempDir()
	write := func(dir, name, doc string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(console, "codex.yaml", "apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: codex}\nmode: enforce\nnetwork: {default: allow}\n")
	write(local, "codex.yaml", "apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: codex}\nmode: monitor\nnetwork: {default: allow}\n")
	var files []*File
	for _, d := range []string{console, local} { // console first, as the daemon loads them
		fs, err := LoadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, fs...)
	}
	s := NewSet(files)
	if got, want := s.PathFor("codex"), filepath.Join(console, "codex.yaml"); got != want {
		t.Errorf("PathFor(codex) = %q, want the first good file %q", got, want)
	}
	if got := s.PathFor("goose"); got != "" {
		t.Errorf("PathFor(goose) with no default = %q, want none", got)
	}
	write(local, "default.yaml", "apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: \"*\"}\nmode: monitor\nnetwork: {default: allow}\n")
	fs, err := LoadDir(local)
	if err != nil {
		t.Fatal(err)
	}
	s = NewSet(fs)
	if got, want := s.PathFor("goose"), filepath.Join(local, "default.yaml"); got != want {
		t.Errorf("PathFor(goose) falling back = %q, want the default's %q", got, want)
	}
}
