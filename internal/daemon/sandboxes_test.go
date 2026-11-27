package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/control"
)

func TestSandboxRegistry(t *testing.T) {
	r := newSandboxRegistry()
	now := time.Now()
	alice := control.Peer{UID: 1000, PID: 10, Known: true}
	bob := control.Peer{UID: 1001, PID: 11, Known: true}
	root := control.Peer{UID: 0, PID: 1, Known: true}
	box := control.Sandbox{Name: "authsec-codex-4vj4", Runtime: "openshell", Agent: "codex", Image: "authsec/openshell-agents", Mode: "enforce"}

	rec, err := r.report(box, alice, now)
	if err != nil || rec == nil || rec.Action != "sandbox" || rec.Source != "openshell" || rec.Agent.ID != "codex" ||
		!strings.Contains(rec.Note, "authsec-codex-4vj4") || !strings.Contains(rec.Note, "uid 1000") || !rec.Enforced {
		t.Fatalf("start: %+v %v", rec, err)
	}
	if got := r.list(); len(got) != 1 || got[0].Started.IsZero() {
		t.Fatalf("list: %+v", got)
	}
	if rec, err := r.report(box, alice, now.Add(30*time.Second)); err != nil || rec != nil {
		t.Errorf("refresh logged or failed: %+v %v", rec, err)
	}
	// Another user cannot refresh or end it; root can.
	for _, b := range []control.Sandbox{box, func() control.Sandbox { e := box; e.Ended = true; return e }()} {
		if _, err := r.report(b, bob, now); err == nil || !strings.Contains(err.Error(), "another user") {
			t.Errorf("another user: %v", err)
		}
	}
	// Bad input is refused before anything is kept.
	for _, b := range []control.Sandbox{
		{Name: "Bad Name", Runtime: "openshell", Agent: "codex"},
		{Name: "x", Runtime: "docker", Agent: "codex"},
		{Name: "x", Runtime: "openshell", Agent: "../etc"},
		{Name: "x", Runtime: "openshell", Agent: "codex", Mode: "off"},
	} {
		if _, err := r.report(b, alice, now); err == nil {
			t.Errorf("accepted %+v", b)
		}
	}
	if _, err := r.report(box, control.Peer{}, now); err == nil {
		t.Error("an unknown caller was accepted")
	}
	// Ending logs it and forgets it; ending again is a no-op.
	end := box
	end.Ended = true
	if rec, err := r.report(end, root, now); err != nil || rec == nil || rec.Action != "sandbox_end" || len(r.list()) != 0 {
		t.Fatalf("end: %+v %v", rec, err)
	}
	if rec, err := r.report(end, alice, now); err != nil || rec != nil {
		t.Errorf("second end: %+v %v", rec, err)
	}
	// A runner that goes quiet is taken as ended.
	_, _ = r.report(box, alice, now)
	if out := r.prune(now.Add(control.SandboxExpiry / 2)); len(out) != 0 {
		t.Errorf("pruned too early: %+v", out)
	}
	if out := r.prune(now.Add(control.SandboxExpiry + time.Second)); len(out) != 1 || !strings.Contains(out[0].Note, "no word from its runner") || len(r.list()) != 0 {
		t.Errorf("prune: %+v", out)
	}
	// The daemon keeps a bounded number.
	for i := 0; i < maxSandboxes; i++ {
		b := box
		b.Name = "s" + strings.Repeat("a", i%5) + string(rune('a'+i%26)) + "-" + string(rune('a'+i/26))
		_, _ = r.report(b, alice, now)
	}
	extra := box
	extra.Name = "one-more"
	if _, err := r.report(extra, alice, now); err == nil {
		t.Errorf("kept more than %d sandboxes (%d)", maxSandboxes, len(r.list()))
	}
}
