package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/control"
	"gopkg.in/yaml.v3"
)

func TestCredentialHelpers(t *testing.T) {
	g := func(name, uri string) control.CredentialGrant {
		return control.CredentialGrant{ID: "0123456789abcdef", ResourceName: name, ResourceURI: uri}
	}
	if v := envVarFor(g("Flights API", "https://f.example.com/mcp"), true); v != "AUTHSEC_TOKEN" {
		t.Errorf("one grant: %s", v)
	}
	if v := envVarFor(g("Flights API (prod)", "https://f.example.com/mcp"), false); v != "AUTHSEC_TOKEN_FLIGHTS_API_PROD" {
		t.Errorf("named: %s", v)
	}
	if v := envVarFor(g("✈", "https://f.example.com/mcp"), false); v != "AUTHSEC_TOKEN_01234567" {
		t.Errorf("no letters: %s", v)
	}
	for _, c := range []struct {
		uri  string
		host string
		port int
		bad  bool
	}{
		{"https://Flights.example.com/mcp", "flights.example.com", 443, false},
		{"http://api.example.com:8080/x", "api.example.com", 8080, false},
		{"https://127.0.0.1/mcp", "", 0, true},
		{"https://169.254.169.254/", "", 0, true},
		{"not a url", "", 0, true},
	} {
		host, port, err := resourceEndpoint(c.uri)
		if (err != nil) != c.bad || host != c.host || port != c.port {
			t.Errorf("%s: %s %d %v", c.uri, host, port, err)
		}
	}
	id, doc, err := profileFor(g(`Odd "name"`, "https://f.example.com:8443/mcp"), "AUTHSEC_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		ID          string `yaml:"id"`
		DisplayName string `yaml:"display_name"`
		Credentials []struct {
			EnvVars   []string `yaml:"env_vars"`
			AuthStyle string   `yaml:"auth_style"`
		} `yaml:"credentials"`
		Endpoints []struct {
			Host string `yaml:"host"`
			Port int    `yaml:"port"`
		} `yaml:"endpoints"`
	}
	if err := yaml.Unmarshal(doc, &p); err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	if p.ID != id || !strings.HasPrefix(id, "authsec-") || p.DisplayName != `AuthSec Odd "name"` || p.Credentials[0].EnvVars[0] != "AUTHSEC_TOKEN" ||
		p.Credentials[0].AuthStyle != "bearer" || p.Endpoints[0].Host != "f.example.com" || p.Endpoints[0].Port != 8443 {
		t.Errorf("profile: %+v\n%s", p, doc)
	}
}

// TestOpenShellCredentialsE2E runs an agent in a real OpenShell sandbox with
// an AuthSec token from a fake daemon: the agent sees a placeholder, the
// resource server (httpbin.org) receives the token, and the token is
// revoked and its provider deleted at the end.
//
//	AUTHSEC_OPENSHELL_E2E=<image with curl> go test ./internal/cli -run CredentialsE2E -v
//
// needs openshell on PATH with a gateway and network access to httpbin.org.
func TestOpenShellCredentialsE2E(t *testing.T) {
	image := os.Getenv("AUTHSEC_OPENSHELL_E2E")
	if image == "" {
		t.Skip("set AUTHSEC_OPENSHELL_E2E to an image to run against OpenShell")
	}
	var mu sync.Mutex
	minted, revoked := 0, map[string]bool{}
	prev := controlCall
	t.Cleanup(func() { controlCall = prev })
	controlCall = func(req control.Request) (control.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		switch req.Op {
		case control.OpCredentialGrants:
			return control.OK([]control.CredentialGrant{{ID: "g1", ResourceName: "httpbin", ResourceURI: "https://httpbin.org/anything", Scopes: []string{"read"}, MaxTTLSeconds: 600, LocalUser: "dev"}}), nil
		case control.OpCredentialMint:
			minted++
			return control.OK(control.Credential{AccessToken: fmt.Sprintf("tok-e2e-%d", minted), JTI: fmt.Sprintf("jti-%d", minted),
				ExpiresAt: time.Now().Add(10 * time.Minute), ResourceURI: "https://httpbin.org/anything"}), nil
		case control.OpCredentialRevoke:
			revoked[req.Credential.JTI] = true
			return control.OK(nil), nil
		}
		return control.Response{OK: false, Error: "not running"}, fmt.Errorf("not running")
	}

	dir := t.TempDir()
	proj := filepath.Join(dir, "proj")
	pol := filepath.Join(dir, "policies")
	_ = os.MkdirAll(proj, 0o755)
	_ = os.MkdirAll(pol, 0o755)
	_ = os.WriteFile(filepath.Join(pol, "codex.yaml"), []byte("apiVersion: authsec.ai/v1\nkind: AgentPolicy\nagent: {id: codex}\nmode: enforce\nnetwork: {default: deny}\ncommands: {default: allow}\nmcp_servers: {default: allow}\n"), 0o644)
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))

	// The agent: what it sees, and what httpbin receives.
	script := `echo "env=$AUTHSEC_TOKEN" > out.txt
curl -s -m 10 -H "Authorization: Bearer $AUTHSEC_TOKEN" https://httpbin.org/headers | grep -i '"authorization"' >> out.txt
true`
	cmd := newRunCmd()
	cmd.SetArgs([]string{"--enforce", "--sandbox", "openshell", "--image", image, "--dir", pol, "--project", proj, "--agent", "codex", "--", "sh", "-c", script})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("run: %v", err)
	}
	outs, _ := filepath.Glob(filepath.Join(dir, "state", "authsec", "sandboxes", "*", "out.txt"))
	if len(outs) != 1 {
		t.Fatalf("no output downloaded: %v", outs)
	}
	b, _ := os.ReadFile(outs[0])
	got := string(b)
	t.Logf("agent output:\n%s", got)
	mu.Lock()
	t.Logf("minted %d, revoked %v", minted, revoked)
	mu.Unlock()
	if !strings.Contains(got, "env=openshell:resolve:env:") || strings.Contains(got, "env=tok-") {
		t.Errorf("the agent saw the token, not a placeholder")
	}
	if !strings.Contains(got, "Bearer tok-e2e-1") {
		t.Errorf("httpbin did not receive the first token")
	}
	if minted != 1 {
		t.Errorf("minted %d tokens for one run, want 1", minted)
	}
	mu.Lock()
	defer mu.Unlock()
	for i := 1; i <= minted; i++ {
		if !revoked[fmt.Sprintf("jti-%d", i)] {
			t.Errorf("jti-%d not revoked (minted %d, revoked %v)", i, minted, revoked)
		}
	}
	if out, err := exec.Command("openshell", "provider", "list", "-o", "json").CombinedOutput(); err == nil && strings.Contains(string(out), "-c1") {
		var list []map[string]any
		if json.Unmarshal(out, &list) == nil {
			for _, p := range list {
				if strings.HasPrefix(fmt.Sprint(p["name"]), "authsec-codex") {
					t.Errorf("provider left behind: %v", p["name"])
				}
			}
		}
	}
}

// A sandbox that is still being torn down holds on to its provider for a
// moment: the delete is tried again. A provider that never lets go is
// reported, and its token is revoked either way.
func TestCredentialCleanup(t *testing.T) {
	var revoked []string
	prev := controlCall
	t.Cleanup(func() { controlCall = prev })
	controlCall = func(req control.Request) (control.Response, error) {
		if req.Op == control.OpCredentialRevoke {
			revoked = append(revoked, req.Credential.JTI)
		}
		return control.OK(nil), nil
	}
	refusals := map[string]int{"box-c1": 2, "box-c2": 1 << 30}
	s := newSandboxCredentials("openshell", "box", "codex")
	s.retryWait = time.Millisecond
	s.openshell = func(_ context.Context, _ []string, args ...string) ([]byte, error) {
		if len(args) == 3 && args[0] == "provider" && args[1] == "delete" && refusals[args[2]] > 0 {
			refusals[args[2]]--
			return []byte("Error: provider is in use by a sandbox\nmore"), fmt.Errorf("exit status 1")
		}
		return nil, nil
	}
	s.items = []*sandboxCredential{{provider: "box-c1", jti: "j1"}, {provider: "box-c2", jti: "j2"}}
	left := s.cleanup()
	if len(revoked) != 2 || revoked[0] != "j1" || revoked[1] != "j2" {
		t.Errorf("revoked %v, want both tokens", revoked)
	}
	if refusals["box-c1"] != 0 {
		t.Errorf("box-c1 not tried again")
	}
	if len(left) != 1 || !strings.Contains(left[0], "box-c2") || !strings.Contains(left[0], "in use by a sandbox") || strings.Contains(left[0], "more") {
		t.Errorf("left = %q, want one note naming box-c2 with the first line of the refusal", left)
	}
}
