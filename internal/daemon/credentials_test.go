package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/control"
	"github.com/authsec-ai/authsec-cli/internal/events"
)

type fakeCredLink struct {
	grants    []control.CredentialGrant
	available bool
	minted    []control.CredentialRequest
	revoked   []string
}

func (f *fakeCredLink) CredentialGrants(context.Context, string) ([]control.CredentialGrant, bool, error) {
	return f.grants, f.available, nil
}

func (f *fakeCredLink) MintCredential(_ context.Context, r control.CredentialRequest) (*control.Credential, error) {
	f.minted = append(f.minted, r)
	return &control.Credential{AccessToken: "tok-secret", JTI: "jti-" + r.GrantID, ExpiresAt: time.Now().Add(10 * time.Minute)}, nil
}

func (f *fakeCredLink) RevokeCredential(_ context.Context, jti string) error {
	f.revoked = append(f.revoked, jti)
	return nil
}

func TestCredentialDesk(t *testing.T) {
	link := &fakeCredLink{available: true, grants: []control.CredentialGrant{
		{ID: "g-dev", ResourceURI: "https://flights.example.com/mcp", LocalUser: "dev"},
		{ID: "g-ops", ResourceURI: "https://billing.example.com/mcp", LocalUser: "ops"},
	}}
	var logged []events.Record
	d := newCredentialDesk(link, func(r events.Record) { logged = append(logged, r) })
	d.lookupUser = func(uid int) (string, error) {
		switch uid {
		case 1000:
			return "dev", nil
		case 1001:
			return "ops", nil
		}
		return "", errors.New("no such user")
	}
	dev := control.Peer{UID: 1000, Known: true}
	ops := control.Peer{UID: 1001, Known: true}
	root := control.Peer{UID: 0, Known: true}
	ctx := context.Background()
	grants := func(p control.Peer) []control.CredentialGrant {
		r := d.handle(ctx, control.Request{Op: control.OpCredentialGrants, Agent: "codex"}, p)
		if !r.OK {
			t.Fatalf("grants: %+v", r)
		}
		var out []control.CredentialGrant
		_ = json.Unmarshal(r.Data, &out)
		return out
	}
	if g := grants(dev); len(g) != 1 || g[0].ID != "g-dev" {
		t.Errorf("dev sees %+v", g)
	}
	if g := grants(root); len(g) != 2 {
		t.Errorf("root sees %+v", g)
	}
	mint := func(p control.Peer, grant string) control.Response {
		return d.handle(ctx, control.Request{Op: control.OpCredentialMint,
			Credential: &control.CredentialRequest{GrantID: grant, Agent: "codex", Sandbox: "authsec-codex-1"}}, p)
	}
	// Another account's grant looks like no grant.
	if r := mint(dev, "g-ops"); r.OK || !strings.Contains(r.Error, "no such grant") || len(link.minted) != 0 {
		t.Fatalf("dev minted ops's grant: %+v", r)
	}
	r := mint(dev, "g-dev")
	var cred control.Credential
	_ = json.Unmarshal(r.Data, &cred)
	if !r.OK || cred.AccessToken != "tok-secret" || len(link.minted) != 1 {
		t.Fatalf("dev's own grant: %+v", r)
	}
	// The log says a token was issued, never what it is.
	if len(logged) != 1 || strings.Contains(logged[0].Note, "tok-secret") || !strings.Contains(logged[0].Note, "flights.example.com") {
		t.Errorf("log: %+v", logged)
	}
	// Only who was given a token (or root) revokes it.
	revoke := func(p control.Peer, jti string) control.Response {
		return d.handle(ctx, control.Request{Op: control.OpCredentialRevoke, Credential: &control.CredentialRequest{JTI: jti}}, p)
	}
	if r := revoke(ops, cred.JTI); r.OK || len(link.revoked) != 0 {
		t.Errorf("ops revoked dev's token: %+v", r)
	}
	if r := revoke(dev, cred.JTI); !r.OK || len(link.revoked) != 1 {
		t.Errorf("dev revoking its token: %+v", r)
	}
	if r := revoke(dev, cred.JTI); r.OK {
		t.Error("a token was revoked twice")
	}
	// Unknown callers, bad agents, no console link, tokens off.
	if r := d.handle(ctx, control.Request{Op: control.OpCredentialGrants, Agent: "codex"}, control.Peer{}); r.OK {
		t.Error("an unknown caller was answered")
	}
	if r := d.handle(ctx, control.Request{Op: control.OpCredentialGrants, Agent: "../x"}, dev); r.OK {
		t.Error("a bad agent id was answered")
	}
	if r := newCredentialDesk(nil, nil).handle(ctx, control.Request{Op: control.OpCredentialGrants, Agent: "codex"}, dev); r.OK || !strings.Contains(r.Error, "not connected") {
		t.Errorf("no link: %+v", r)
	}
	link.available = false
	if r := d.handle(ctx, control.Request{Op: control.OpCredentialGrants, Agent: "codex"}, dev); r.OK || !strings.Contains(r.Error, "XAA_NATIVE_SEALER") {
		t.Errorf("tokens off: %+v", r)
	}
}
