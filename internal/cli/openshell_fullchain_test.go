package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/control"
	"github.com/authsec-ai/authsec-cli/internal/daemon"
	"github.com/authsec-ai/authsec-cli/internal/link"
)

// TestOpenShellFullChain runs the machine's half of the whole credential
// chain against a real AuthSec backend: a real daemon linked to the console
// (registered with an ingest token, enforcement turned on by an admin there),
// the grant the admin made, and `run --sandbox openshell` with a real
// OpenShell gateway. The agent's request leaves the sandbox with the token
// AuthSec issued; the token is written to AUTHSEC_FULLCHAIN_OUT for the
// backend to check. The backend's Test_AgentKitFullChain starts this test
// and does the admin's part; run that one.
//
// Env: AUTHSEC_FULLCHAIN_URL, _WORKSPACE, _INGEST, _IMAGE (with curl), _OUT,
// _RESOURCE (the grant's resource URI); XDG_CONFIG_HOME must be set (the
// link's credential and OpenShell's gateway config live there).
func TestOpenShellFullChain(t *testing.T) {
	url := os.Getenv("AUTHSEC_FULLCHAIN_URL")
	if url == "" {
		t.Skip("run by the backend's Test_AgentKitFullChain")
	}
	if os.Getenv("XDG_CONFIG_HOME") == "" {
		t.Fatal("XDG_CONFIG_HOME must be set: the test keeps the link's credential there")
	}
	resource := os.Getenv("AUTHSEC_FULLCHAIN_RESOURCE")
	out := os.Getenv("AUTHSEC_FULLCHAIN_OUT")

	// The daemon listens on its own socket; a socket path must stay short.
	sockDir, err := os.MkdirTemp("/tmp", "authsec-fc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "control.sock")
	prev := controlSocket
	controlSocket = func() string { return sock }
	t.Cleanup(func() { controlSocket = prev })

	dir := t.TempDir()
	_ = os.Remove(filepath.Join(link.Dir(), "actuation.token")) // a new machine
	cfg := &link.Config{URL: url, WorkspaceID: os.Getenv("AUTHSEC_FULLCHAIN_WORKSPACE"),
		IngestToken: os.Getenv("AUTHSEC_FULLCHAIN_INGEST"), Name: "fullchain"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("link config: %v", err)
	}
	l := link.New(cfg, link.Options{Version: "fullchain", ConsoleDir: filepath.Join(dir, "console"),
		LogPath: filepath.Join(dir, "events.jsonl"), Every: 2 * time.Second, Status: func(s string) { t.Logf("link: %s", s) }})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- daemon.Run(ctx, daemon.Options{LogPath: filepath.Join(dir, "events.jsonl"), NoEBPF: true, NoEnforce: true,
			SocketPath: sock, Link: l, ConsolePolicyDir: filepath.Join(dir, "console")})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Log("daemon did not stop")
		}
	})

	// The admin turns enforcement on and makes the grant; until then the
	// daemon has no credential or the grant is not there yet.
	deadline := time.Now().Add(3 * time.Minute)
	last := ""
	for {
		resp, err := controlCall(control.Request{Op: control.OpCredentialGrants, Agent: "codex"})
		msg := ""
		switch {
		case err != nil:
			msg = err.Error()
		case !resp.OK:
			msg = resp.Error
		default:
			var gs []control.CredentialGrant
			if json.Unmarshal(resp.Data, &gs) == nil && len(gs) > 0 {
				t.Logf("grant on this machine: %s for %s (%v, as %s)", gs[0].ID, gs[0].ResourceURI, gs[0].Scopes, gs[0].LocalUser)
				goto run
			}
			msg = "no grant yet"
		}
		if msg != last {
			t.Logf("waiting: %s", msg)
			last = msg
		}
		if time.Now().After(deadline) {
			t.Fatalf("no grant reached the machine: %s", msg)
		}
		time.Sleep(time.Second)
	}

run:
	proj := filepath.Join(dir, "proj")
	pol := filepath.Join(dir, "policies")
	_ = os.MkdirAll(proj, 0o755)
	_ = os.MkdirAll(pol, 0o755)
	_ = os.WriteFile(filepath.Join(pol, "codex.yaml"), []byte("apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: codex}\nmode: enforce\nnetwork: {default: deny}\ncommands: {default: allow}\nmcp_servers: {default: allow}\n"), 0o644)
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))

	script := fmt.Sprintf(`echo "env=$AUTHSEC_TOKEN" > out.txt
curl -s -m 15 -H "Authorization: Bearer $AUTHSEC_TOKEN" %q | grep -i '"authorization"' >> out.txt
true`, resource)
	cmd := newRunCmd()
	cmd.SetArgs([]string{"--enforce", "--sandbox", "openshell", "--image", os.Getenv("AUTHSEC_FULLCHAIN_IMAGE"), "--dir", pol,
		"--project", proj, "--agent", "codex", "--", "sh", "-c", script})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("run: %v", err)
	}
	outs, _ := filepath.Glob(filepath.Join(dir, "state", "authsec", "sandboxes", "*", "out.txt"))
	if len(outs) != 1 {
		t.Fatalf("no output downloaded: %v", outs)
	}
	b, _ := os.ReadFile(outs[0])
	got := string(b)
	if !strings.Contains(got, "env=openshell:resolve:env:") {
		t.Fatalf("the agent did not see a placeholder:\n%s", redactBearer(got))
	}
	m := regexp.MustCompile(`Bearer ([A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)`).FindStringSubmatch(got)
	if m == nil {
		t.Fatalf("the resource server did not receive an AuthSec token:\n%s", redactBearer(got))
	}
	if strings.Contains(got, "env="+m[1]) {
		t.Fatal("the agent saw the token itself")
	}
	t.Logf("agent output:\n%s", redactBearer(got))
	if err := os.WriteFile(out, []byte(m[1]), 0o600); err != nil {
		t.Fatal(err)
	}
}

// redactBearer keeps tokens out of test logs.
func redactBearer(s string) string {
	return regexp.MustCompile(`Bearer [A-Za-z0-9_\-\.]{20,}`).ReplaceAllString(s, "Bearer <redacted>")
}
