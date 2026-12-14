package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec-cli/internal/enforce"
	"github.com/authsec-ai/authsec-cli/internal/events"
)

const consoleFile = "/var/lib/authsec/console-policies/codex.yaml"

func answer(t *testing.T, r releaseAnswer) []byte {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// "release Codex" with no quarantine used to print "released Codex (0
// running instance(s))" and exit 0; it now says nothing was released, why,
// and exits with a usage error.
func TestReportReleaseOfNothing(t *testing.T) {
	enforced := enforce.GroupStatus{Agent: events.Agent{ID: "codex", PID: 27644}, Policy: "codex", PolicyFile: consoleFile, DefaultAllow: true, Denied: 2}
	var out bytes.Buffer
	err := reportRelease(&out, "Codex", answer(t, releaseAnswer{NotQuarantined: true, DidYouMean: "codex", EnforcedBy: []enforce.GroupStatus{enforced}}))
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != ExitUsage {
		t.Fatalf("err = %v, want a usage ExitError", err)
	}
	msg := err.Error()
	for _, want := range []string{
		"nothing released: Codex is not quarantined",
		"did you mean codex? (sudo authsec-cli release codex)",
		"codex stays enforced by its policy codex from the AuthSec console",
		"sudo authsec-cli disconnect",
		"release lifts only a quarantine, not a policy",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(out.String(), "released") {
		t.Errorf("printed a release: %q", out.String())
	}
	// No suggestion, no policy: just the fact.
	err = reportRelease(&out, "goose", answer(t, releaseAnswer{NotQuarantined: true}))
	if err == nil || err.Error() != "nothing released: goose is not quarantined" {
		t.Errorf("plain not quarantined: %v", err)
	}
}

// A real release that leaves the agent under an enforce-mode policy says so.
func TestReportReleaseStillEnforced(t *testing.T) {
	local := enforce.GroupStatus{Agent: events.Agent{ID: "codex"}, Policy: "codex", PolicyFile: "/etc/authsec/policies/codex.yaml"}
	var out bytes.Buffer
	if err := reportRelease(&out, "codex", answer(t, releaseAnswer{Instances: 1, EnforcedBy: []enforce.GroupStatus{local}})); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"released codex (1 running instance(s))",
		"codex stays enforced by its policy codex (/etc/authsec/policies/codex.yaml: set mode: monitor",
		"release lifts only a quarantine, not a policy",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	out.Reset()
	if err := reportRelease(&out, "codex", answer(t, releaseAnswer{Instances: 1})); err != nil || out.String() != "released codex (1 running instance(s))\n" {
		t.Errorf("plain release: %q %v", out.String(), err)
	}
}

// enforce status names the policy and where it came from, and does not call
// an open network with a deny list "0 allowed addresses".
func TestEnforceStatusSource(t *testing.T) {
	g := enforce.GroupStatus{Policy: "codex", PolicyFile: consoleFile, DefaultAllow: true, Denied: 2}
	if got, want := enforcedState(g), "ENFORCED by codex (console policy), network open except 2 denied address(es)"; got != want {
		t.Errorf("console state = %q, want %q", got, want)
	}
	g = enforce.GroupStatus{Policy: "goose", PolicyFile: "/etc/authsec/policies/goose.yaml", Allowed: 3}
	if got, want := enforcedState(g), "ENFORCED by goose, 3 allowed addresses"; got != want {
		t.Errorf("file state = %q, want %q", got, want)
	}
	g = enforce.GroupStatus{Policy: "goose", Forced: true, PolicyFile: consoleFile, Allowed: 1}
	if got, want := enforcedState(g), "ENFORCED by goose (run --enforce), 1 allowed addresses"; got != want {
		t.Errorf("forced state = %q, want %q", got, want)
	}
	st := enforce.Status{Policies: []string{"claude-code", "codex"}, PolicyFiles: map[string]string{"codex": consoleFile, "claude-code": "/etc/authsec/policies/claude-code.yaml"}}
	if got, want := policyList(st), "claude-code, codex (console)"; got != want {
		t.Errorf("policies = %q, want %q", got, want)
	}
	if fromConsole("") || fromConsole("/etc/authsec/policies/codex.yaml") || !fromConsole(consoleFile) {
		t.Error("fromConsole misjudges a path")
	}
}
