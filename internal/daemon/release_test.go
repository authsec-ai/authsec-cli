package daemon

import (
	"encoding/json"
	"testing"

	"github.com/authsec-ai/authsec-cli/internal/control"
	"github.com/authsec-ai/authsec-cli/internal/enforce"
	"github.com/authsec-ai/authsec-cli/internal/events"
	"github.com/authsec-ai/authsec-cli/internal/link"
)

// A release of what no quarantine holds answers OK (the run loop still
// exempts the instances from automatic quarantine) with not_quarantined, and
// names the id when the one given differs only in case or is the agent's
// display name. The console's release stays idempotent.
func TestReleaseNotQuarantined(t *testing.T) {
	h := newHarness(t)
	h.m.Seed(h.snap) // claude-code, "Claude Code", pid 10
	eng := enforce.NewEngine(enforce.EngineConfig{})
	root := control.Peer{UID: 0, PID: 1, Known: true}
	call := func(req control.Request) ReleaseOutcome {
		t.Helper()
		r := handleCall(ctlCall{req: req, peer: root}, eng, h.m, newSandboxRegistry(), func(events.Record) {}, func() {})
		if !r.OK {
			t.Fatalf("%+v: %+v", req, r)
		}
		var out ReleaseOutcome
		if err := json.Unmarshal(r.Data, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, c := range []struct{ agent, want string }{
		{"Claude Code", "claude-code"},
		{"CLAUDE-CODE", "claude-code"},
		{"claude-code", ""},
		{"goose", ""},
	} {
		out := call(control.Request{Op: control.OpRelease, Agent: c.agent})
		if !out.NotQuarantined || out.DidYouMean != c.want || out.Instances != 0 {
			t.Errorf("release %q = %+v, want not quarantined, did you mean %q", c.agent, out, c.want)
		}
	}
	if out := call(control.Request{Op: control.OpRelease, PID: 10}); !out.NotQuarantined || out.DidYouMean != "" {
		t.Errorf("release by pid = %+v", out)
	}
	if r := linkCommand(link.Command{Op: "release", Agent: "claude-code"}, eng, h.m, map[int]uint64{}, func(string) {}); r.Err != nil {
		t.Errorf("console release of nothing: %v", r.Err)
	}
}
