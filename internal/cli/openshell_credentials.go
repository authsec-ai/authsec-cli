package cli

// AuthSec credentials in an OpenShell sandbox: for each grant the console
// made for the agent (and this machine account), the runner gets a
// short-lived token from the daemon, which holds the machine's credential,
// and gives it to OpenShell as a provider. OpenShell keeps the token out of
// the sandbox (the agent sees a placeholder in $AUTHSEC_TOKEN...) and adds
// it only to requests to the grant's resource server.
//
// One token per agent run, for the grant's maximum lifetime, revoked when
// the agent exits. OpenShell (0.1.9) gives a changed credential only to
// processes started after the change; a running agent keeps the one it
// started with, so a token is not renewed under it (and the old one is never
// revoked while the agent may still be using it).
//
// Tokens never appear on a command line (other accounts can read those):
// they reach openshell through its environment.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/control"
	"gopkg.in/yaml.v3"
)

// controlSocket is the daemon every command here talks to; a full-chain test
// points it at a daemon of its own.
var controlSocket = control.SocketPath

// controlCall is the daemon's credential desk; tests replace it.
var controlCall = func(req control.Request) (control.Response, error) {
	return control.Call(controlSocket(), req, 30*time.Second)
}

type sandboxCredential struct {
	grant    control.CredentialGrant
	envVar   string
	profile  string
	provider string

	jti string
	exp time.Time
}

type sandboxCredentials struct {
	osBin, sandbox, agent string
	items                 []*sandboxCredential
	// openshell runs the CLI with extra environment; tests replace it.
	openshell func(ctx context.Context, env []string, args ...string) ([]byte, error)
	retryWait time.Duration // between refused provider deletes
}

func newSandboxCredentials(osBin, sandbox, agent string) *sandboxCredentials {
	return &sandboxCredentials{osBin: osBin, sandbox: sandbox, agent: agent, retryWait: time.Second,
		openshell: func(ctx context.Context, env []string, args ...string) ([]byte, error) {
			c := exec.CommandContext(ctx, osBin, args...)
			c.Env = append(os.Environ(), env...)
			return c.CombinedOutput()
		}}
}

// envVarFor names the variable holding a grant's token: AUTHSEC_TOKEN when
// the agent has one grant, else AUTHSEC_TOKEN_<RESOURCE>.
func envVarFor(g control.CredentialGrant, only bool) string {
	if only {
		return "AUTHSEC_TOKEN"
	}
	var b strings.Builder
	for _, r := range strings.ToUpper(g.ResourceName) {
		switch {
		case (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "_"):
			b.WriteByte('_')
		}
	}
	name := strings.Trim(b.String(), "_")
	if name == "" {
		name = strings.ToUpper(g.ID[:8])
	}
	return "AUTHSEC_TOKEN_" + name
}

// resourceEndpoint is the host and port of a resource server's resource_uri.
func resourceEndpoint(resourceURI string) (string, int, error) {
	u, err := url.Parse(resourceURI)
	if err != nil || u.Hostname() == "" {
		return "", 0, fmt.Errorf("resource %q has no host", resourceURI)
	}
	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return "", 0, fmt.Errorf("resource %q: bad port", resourceURI)
		}
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		return "", 0, fmt.Errorf("resource %q: OpenShell never lets a sandbox reach loopback or link-local addresses", resourceURI)
	}
	return strings.ToLower(u.Hostname()), port, nil
}

// profileFor is the OpenShell provider profile for a grant: the token as a
// bearer header, only to the resource server's host and port.
func profileFor(g control.CredentialGrant, envVar string) (id string, doc []byte, err error) {
	host, port, err := resourceEndpoint(g.ResourceURI)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256([]byte(g.ResourceURI + "\x00" + envVar))
	id = "authsec-" + hex.EncodeToString(sum[:])[:10]
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) } // JSON strings are YAML strings
	doc = []byte(fmt.Sprintf(`id: %s
display_name: %s
description: %s
category: other
credentials:
  - name: access_token
    description: AuthSec access token
    env_vars: [%s]
    required: true
    auth_style: bearer
    header_name: authorization
discovery:
  credentials: [access_token]
endpoints:
  - host: %s
    port: %d
    protocol: rest
    access: full
    enforcement: enforce
binaries: ["/**"]
`, id, q("AuthSec "+orDefault(g.ResourceName, host)), q("AuthSec token for "+g.ResourceURI+" (authsec-cli)"), envVar, q(host), port))
	return id, doc, nil
}

// setup gets the agent's grants and a token for each, and makes the
// providers the sandbox is created with. Without a daemon, a console link or
// a grant, the agent runs without AuthSec credentials.
func (s *sandboxCredentials) setup(ctx context.Context) (providers []string, notes []string) {
	resp, err := controlCall(control.Request{Op: control.OpCredentialGrants, Agent: s.agent})
	if err != nil {
		return nil, nil // no daemon: nothing to ask
	}
	if !resp.OK {
		if !strings.Contains(resp.Error, "not connected") {
			notes = append(notes, "no AuthSec credentials: "+resp.Error)
		}
		return nil, notes
	}
	var grants []control.CredentialGrant
	if err := json.Unmarshal(resp.Data, &grants); err != nil || len(grants) == 0 {
		return nil, notes
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].ResourceURI < grants[j].ResourceURI })
	for i, g := range grants {
		c := &sandboxCredential{grant: g, envVar: envVarFor(g, len(grants) == 1), provider: fmt.Sprintf("%s-c%d", s.sandbox, i+1)}
		id, doc, err := profileFor(g, c.envVar)
		if err != nil {
			notes = append(notes, "AuthSec credential skipped: "+err.Error())
			continue
		}
		c.profile = id
		if err := s.importProfile(ctx, id, doc); err != nil {
			notes = append(notes, fmt.Sprintf("AuthSec credential for %s skipped: %v", g.ResourceURI, err))
			continue
		}
		cred, err := s.mint(g)
		if err != nil {
			notes = append(notes, fmt.Sprintf("AuthSec credential for %s skipped: %v", g.ResourceURI, err))
			continue
		}
		out, err := s.openshell(ctx, []string{c.envVar + "=" + cred.AccessToken}, "provider", "create", "--name", c.provider, "--type", id, "--credential", c.envVar)
		if err != nil {
			s.revoke(cred.JTI)
			notes = append(notes, fmt.Sprintf("AuthSec credential for %s skipped: openshell provider create: %v %s", g.ResourceURI, err, clipText(strings.TrimSpace(string(out)), 200)))
			continue
		}
		c.jti, c.exp = cred.JTI, cred.ExpiresAt
		s.items = append(s.items, c)
		providers = append(providers, c.provider)
		host, _, _ := resourceEndpoint(g.ResourceURI)
		notes = append(notes, fmt.Sprintf("AuthSec token for %s is in $%s (OpenShell adds it only to requests to %s; scopes %s; valid until %s, start the agent again for a new one)",
			orDefault(g.ResourceName, g.ResourceURI), c.envVar, host, strings.Join(g.Scopes, " "), cred.ExpiresAt.Local().Format("15:04")))
	}
	return providers, notes
}

func (s *sandboxCredentials) importProfile(ctx context.Context, id string, doc []byte) error {
	f, err := os.CreateTemp("", "authsec-profile-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(doc); err != nil {
		f.Close()
		return err
	}
	f.Close()
	out, err := s.openshell(ctx, nil, "provider", "profile", "import", "-f", f.Name())
	if err == nil {
		return nil
	}
	if !strings.Contains(string(out), "already exists") {
		return fmt.Errorf("openshell provider profile import: %v %s", err, clipText(strings.TrimSpace(string(out)), 200))
	}
	// It exists from an earlier run: update it, naming the version replaced
	// (OpenShell refuses an update without it).
	cur, err := s.openshell(ctx, nil, "provider", "profile", "export", id, "-o", "yaml")
	if err != nil {
		return fmt.Errorf("openshell provider profile export: %v %s", err, clipText(strings.TrimSpace(string(cur)), 200))
	}
	var meta struct {
		ResourceVersion int64 `yaml:"resource_version"`
	}
	if err := yaml.Unmarshal(cur, &meta); err != nil {
		return fmt.Errorf("openshell provider profile export: %v", err)
	}
	if err := os.WriteFile(f.Name(), append([]byte(fmt.Sprintf("resource_version: %d\n", meta.ResourceVersion)), doc...), 0o600); err != nil {
		return err
	}
	if out, err := s.openshell(ctx, nil, "provider", "profile", "update", "-f", f.Name(), id); err != nil {
		return fmt.Errorf("openshell provider profile update: %v %s", err, clipText(strings.TrimSpace(string(out)), 200))
	}
	return nil
}

func (s *sandboxCredentials) mint(g control.CredentialGrant) (*control.Credential, error) {
	resp, err := controlCall(control.Request{Op: control.OpCredentialMint, Credential: &control.CredentialRequest{
		GrantID: g.ID, Agent: s.agent, Sandbox: s.sandbox, TTLSeconds: g.MaxTTLSeconds}})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("%s", resp.Error)
	}
	var cred control.Credential
	if err := json.Unmarshal(resp.Data, &cred); err != nil || cred.AccessToken == "" {
		return nil, fmt.Errorf("the daemon answered without a token")
	}
	return &cred, nil
}

func (s *sandboxCredentials) revoke(jti string) {
	if jti != "" {
		_, _ = controlCall(control.Request{Op: control.OpCredentialRevoke, Credential: &control.CredentialRequest{JTI: jti}})
	}
}

// cleanup revokes the tokens and deletes the providers, and says which
// providers it could not delete.
func (s *sandboxCredentials) cleanup() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var left []string
	for _, c := range s.items {
		// The token dies first, whatever happens to the provider.
		s.revoke(c.jti)
		// OpenShell refuses to delete a provider while a sandbox that uses it
		// is still being torn down, so a refusal is tried again for a while.
		var out []byte
		var err error
		for try := 0; try < providerDeleteTries; try++ {
			if out, err = s.openshell(ctx, nil, "provider", "delete", c.provider); err == nil {
				break
			}
			select {
			case <-ctx.Done():
			case <-time.After(s.retryWait):
			}
		}
		if err != nil {
			msg, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
			left = append(left, fmt.Sprintf("could not delete OpenShell provider %s (its AuthSec token is revoked): %s; remove it with: openshell provider delete %s",
				c.provider, msg, c.provider))
		}
	}
	return left
}

// providerDeleteTries bounds the wait for a sandbox to let go of a provider.
const providerDeleteTries = 10
