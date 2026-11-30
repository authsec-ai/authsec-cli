package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/events"
	"github.com/authsec-ai/authsec-cli/internal/policy"
)

// Lines as `openshell logs` (v0.1.9) prints them.
func TestParseOpenShellLine(t *testing.T) {
	r, ok := parseOpenShellLine("[1795506056.557] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/bash(0) -> example.com:443 [reason:transparent_tcp_policy_denied]", "codex", "authsec-codex-1")
	if !ok || r.Kind != "network" || r.Action != "deny" || !r.Enforced || r.Source != "openshell" || r.Exe != "/usr/bin/bash" ||
		r.Dst == nil || r.Dst.Host != "example.com" || r.Dst.Port != 443 || r.Agent.ID != "codex" ||
		r.Rule != "openshell: transparent_tcp_policy_denied" || !strings.Contains(r.Note, "authsec-codex-1") || r.Time.Unix() != 1795506056 {
		t.Fatalf("NET:OPEN denial: %+v", r)
	}
	r, ok = parseOpenShellLine("[1795506060.1] [sandbox] [OCSF ] [ocsf] HTTP:POST [MED] DENIED POST https://api.github.com/repos/o/r/hooks [policy:github engine:opa]", "codex", "s")
	if !ok || r.Kind != "web" || r.Dst.Host != "api.github.com" || r.Dst.Port != 443 || r.Rule != "openshell: github" || !strings.HasPrefix(r.Note, "POST https://api.github.com/repos/o/r/hooks") {
		t.Fatalf("HTTP denial: %+v", r)
	}
	for _, line := range []string{
		"[1795506056.602] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/bash(0) -> api.github.com:443 [policy:github engine:opa]",
		"[1795506056.556] [sandbox] [OCSF ] [ocsf] NET:REFUSE [MED] DENIED example.com [reason:policy_dns_ineligible]", // the same attempt, staged at DNS
		"[1795506045.270] [sandbox] [OCSF ] [ocsf] NET:LISTEN [INFO] 127.0.0.1:3128",
		"garbage",
	} {
		if _, ok := parseOpenShellLine(line, "codex", "s"); ok {
			t.Errorf("not a denial, parsed: %s", line)
		}
	}
}

// Denials go to the daemon; with none running, to this user's log.
func TestDenialRelay(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	r := newDenialRelay("codex", "s", nil)
	var sent []events.Record
	r.report = func(rec events.Record) error { sent = append(sent, rec); return nil }
	r.read(strings.NewReader("[1.0] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /x(1) -> a.example:443\n[2.0] noise\n"))
	if len(sent) != 1 || r.count() != 1 || !strings.Contains(r.where(), "daemon") {
		t.Fatalf("to the daemon: %+v", sent)
	}
	r.report = func(events.Record) error { return errors.New("not running") }
	r.read(strings.NewReader("[3.0] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /x(1) -> b.example:443\n"))
	recs, err := events.Read(events.DefaultPath(), time.Time{})
	if err != nil || len(recs) != 1 || recs[0].Dst == nil || recs[0].Dst.Host != "b.example" || r.where() != events.DefaultPath() || r.count() != 2 {
		t.Fatalf("to the local log: %v %+v (%s)", err, recs, r.where())
	}
}

// The project is uploaded at creation and the agent starts in it, with the
// providers attached; a sandbox name is safe for OpenShell.
func TestOpenShellCommands(t *testing.T) {
	create, run := openshellCommands("authsec-codex-7", "img", "/tmp/p.yaml", "/home/u/proj", "/sandbox/proj", []string{"my-codex", "gh"}, []string{"codex", "--full-auto"})
	if got := strings.Join(create, " "); got != "sandbox create --name authsec-codex-7 --from img --policy /tmp/p.yaml --upload /home/u/proj --provider my-codex --provider gh --detach" {
		t.Errorf("create: %s", got)
	}
	if got := strings.Join(run, " "); got != "sandbox exec -n authsec-codex-7 --workdir /sandbox/proj --tty -- codex --full-auto" {
		t.Errorf("exec: %s", got)
	}
	for _, c := range []struct {
		id   string
		pid  int
		want string
	}{{"codex", 227488, "authsec-codex-4vj4"}, {"Claude_Code", 12, "authsec-claude-co-c"}, {"cursor-agent", 4194304, "authsec-curso-2hwcg"}} {
		got := sandboxName(c.id, c.pid)
		if got != c.want || len(got) > maxSandboxName {
			t.Errorf("sandboxName(%q, %d) = %q (%d), want %q", c.id, c.pid, got, len(got), c.want)
		}
	}
}

// A run applies the console's policy over the policy folder's, as the daemon
// does; a named folder alone when no console folder is given.
func TestRunPolicies(t *testing.T) {
	write := func(dir, file, host string) {
		_ = os.MkdirAll(dir, 0o755)
		doc := "apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: codex}\nmode: enforce\nnetwork: {default: deny, allow: [{host: " + host + ", port: 443}]}\ncommands: {default: allow}\nmcp_servers: {default: allow}\n"
		if err := os.WriteFile(filepath.Join(dir, file), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	local, console := filepath.Join(t.TempDir(), "policies"), filepath.Join(t.TempDir(), "console-policies")
	write(local, "codex.yaml", "local.example.com")
	write(console, "codex.yaml", "console.example.com")
	allowed := func(set policy.Set) string {
		p, err := set.For("codex")
		if err != nil || p == nil {
			t.Fatalf("%v", err)
		}
		return p.Network.Allow[0].Host
	}
	set, from, err := runPolicies(local, console)
	if err != nil || allowed(set) != "console.example.com" || len(from) != 2 {
		t.Errorf("console first: %v %v", from, err)
	}
	set, from, _ = runPolicies(local, "")
	if allowed(set) != "local.example.com" || len(from) != 1 {
		t.Errorf("named folder: %v", from)
	}
	set, _, err = runPolicies(filepath.Join(t.TempDir(), "none"), console)
	if err != nil || allowed(set) != "console.example.com" {
		t.Errorf("console only: %v", err)
	}
}

// A running sandbox follows its policy: a network change is applied once,
// a startup-only change is noted, a failure is logged once.
func TestPolicyFollower(t *testing.T) {
	head := "apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: codex}\nmode: enforce\n"
	doc := head + "network: {default: deny, allow: [{host: chatgpt.com, port: 443}]}\ncommands: {default: allow}\nmcp_servers: {default: allow}\n"
	parse := func(d string) *policy.Policy {
		p, issues := policy.Parse([]byte(d))
		if p == nil {
			t.Fatalf("%v", issues)
		}
		return p
	}
	first, err := policy.ExportOpenShell(parse(doc), policy.OpenShellOptions{})
	if err != nil {
		t.Fatal(err)
	}
	current := doc
	var applied []string
	var logged []string
	var setErr error
	f := &policyFollower{name: "authsec-codex-1", id: "codex", first: first,
		reload: func() (*policy.Policy, error) { return parse(current), nil },
		log:    func(r events.Record) { logged = append(logged, r.Note) },
		set: func(file string) ([]byte, error) {
			b, _ := os.ReadFile(file)
			applied = append(applied, string(b))
			return []byte("rejected"), setErr
		}}
	f.applied, _, _ = policy.OpenShellLive(first, first)

	f.check(context.Background())
	if len(applied) != 0 {
		t.Fatalf("unchanged policy applied: %v", applied)
	}
	current = strings.Replace(doc, "{host: chatgpt.com, port: 443}", "{host: chatgpt.com, port: 443}, {host: github.com, port: 443}", 1)
	f.check(context.Background())
	f.check(context.Background())
	if len(applied) != 1 || !strings.Contains(applied[0], "host: github.com") {
		t.Fatalf("network change: %v", applied)
	}
	if n, failed := f.counts(); n != 1 || failed != 0 || !strings.Contains(logged[len(logged)-1], "were updated") {
		t.Errorf("counts %d/%d, log %v", n, failed, logged)
	}
	// A file rule change with a network change: the network part applies, the file part waits.
	current = strings.Replace(current, "commands:", "filesystem: {read_write: [/var/cache]}\ncommands:", 1)
	current = strings.Replace(current, ", {host: github.com, port: 443}", "", 1)
	f.check(context.Background())
	if len(applied) != 2 || strings.Contains(applied[1], "/var/cache") || !strings.Contains(logged[len(logged)-1], "file rules changed too") {
		t.Errorf("startup change: %v %v", applied, logged)
	}
	// A rejected update is logged once.
	setErr = errors.New("exit status 1")
	current = strings.Replace(current, "chatgpt.com, port: 443}", "chatgpt.com, port: 443}, {host: x.example.com, port: 443}", 1)
	f.check(context.Background())
	f.check(context.Background())
	if _, failed := f.counts(); failed != 1 || len(applied) != 3 || !strings.Contains(logged[len(logged)-1], "could not be applied") {
		t.Errorf("failure: failed=%d applied=%d log=%v", failed, len(applied), logged)
	}
}
