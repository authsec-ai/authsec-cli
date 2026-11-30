package daemon

// AuthSec credentials for agents in sandboxes. The daemon holds the
// machine's actuation credential (root-only, /etc/authsec), so a runner
// (`authsec-cli run --sandbox openshell`, run as the user) asks the daemon
// for a token. A grant names the machine account the agent must run as; the
// daemon answers only a caller running as that account, or root, so another
// account on a shared machine cannot get tokens that act for the grant's
// user. Tokens pass through; they are never logged.
//
// These calls go to the control plane, so they run off the daemon's loop.

import (
	"context"
	"fmt"
	"os/user"
	"strconv"
	"sync"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/control"
	"github.com/authsec-ai/authsec-cli/internal/events"
)

// credentialer is the console link's side of credentials.
type credentialer interface {
	CredentialGrants(ctx context.Context, agent string) ([]control.CredentialGrant, bool, error)
	MintCredential(ctx context.Context, r control.CredentialRequest) (*control.Credential, error)
	RevokeCredential(ctx context.Context, jti string) error
}

// maxIssued bounds the tokens the daemon remembers to check revocations.
const maxIssued = 4096

type credentialDesk struct {
	link       credentialer // nil: no console link
	write      func(events.Record)
	lookupUser func(uid int) (string, error)

	mu     sync.Mutex
	issued map[string]issuedToken // jti -> who was given it
}

type issuedToken struct {
	uid int
	exp time.Time
}

func newCredentialDesk(link credentialer, write func(events.Record)) *credentialDesk {
	return &credentialDesk{link: link, write: write, issued: map[string]issuedToken{},
		lookupUser: func(uid int) (string, error) {
			u, err := user.LookupId(strconv.Itoa(uid))
			if err != nil {
				return "", err
			}
			return u.Username, nil
		}}
}

func isCredentialOp(op string) bool {
	return op == control.OpCredentialGrants || op == control.OpCredentialMint || op == control.OpCredentialRevoke
}

func (d *credentialDesk) handle(ctx context.Context, req control.Request, peer control.Peer) control.Response {
	if d.link == nil {
		return control.Fail("this machine is not connected to the console (authsec-cli connect)")
	}
	if !peer.Known {
		return control.Fail("credentials: the caller cannot be identified")
	}
	account := "root"
	if !peer.Privileged() {
		name, err := d.lookupUser(peer.UID)
		if err != nil {
			return control.Fail("credentials: uid %d has no account name", peer.UID)
		}
		account = name
	}
	may := func(g control.CredentialGrant) bool { return peer.Privileged() || g.LocalUser == account }

	switch req.Op {
	case control.OpCredentialGrants:
		if !agentIDRe.MatchString(req.Agent) || req.Agent == "*" {
			return control.Fail("credentials: name one agent")
		}
		grants, available, err := d.link.CredentialGrants(ctx, req.Agent)
		if err != nil {
			return control.Fail("%v", err)
		}
		if !available {
			return control.Fail("the console does not issue AuthSec tokens on this deployment (XAA_NATIVE_SEALER is off)")
		}
		out := []control.CredentialGrant{}
		for _, g := range grants {
			if may(g) {
				out = append(out, g)
			}
		}
		return control.OK(out)

	case control.OpCredentialMint:
		r := req.Credential
		if r == nil || r.GrantID == "" || !agentIDRe.MatchString(r.Agent) || r.Agent == "*" {
			return control.Fail("credentials: grant_id and agent are required")
		}
		grants, _, err := d.link.CredentialGrants(ctx, r.Agent)
		if err != nil {
			return control.Fail("%v", err)
		}
		var g *control.CredentialGrant
		for i := range grants {
			if grants[i].ID == r.GrantID {
				g = &grants[i]
			}
		}
		if g == nil || !may(*g) {
			// Another account's grant looks like no grant.
			return control.Fail("credentials: no such grant for %s", r.Agent)
		}
		cred, err := d.link.MintCredential(ctx, control.CredentialRequest{GrantID: r.GrantID, Agent: r.Agent,
			Sandbox: clean(r.Sandbox, 63), TTLSeconds: r.TTLSeconds})
		if err != nil {
			return control.Fail("%v", err)
		}
		d.remember(cred.JTI, peer.UID, cred.ExpiresAt)
		d.write(events.Record{Time: time.Now(), Type: events.Decision, Kind: "agent", Action: "credential", Source: "openshell",
			Enforced: true, Agent: &events.Agent{ID: r.Agent, Name: r.Agent},
			Note: fmt.Sprintf("AuthSec token for %s issued to %s in sandbox %s (for %s, until %s; token %s)",
				g.ResourceURI, r.Agent, clean(r.Sandbox, 63), account, cred.ExpiresAt.UTC().Format(time.RFC3339), cred.JTI)})
		return control.OK(cred)

	case control.OpCredentialRevoke:
		r := req.Credential
		if r == nil || r.JTI == "" {
			return control.Fail("credentials: jti is required")
		}
		d.mu.Lock()
		it, ok := d.issued[r.JTI]
		d.mu.Unlock()
		if !ok || (it.uid != peer.UID && !peer.Privileged()) {
			return control.Fail("credentials: no such token")
		}
		if err := d.link.RevokeCredential(ctx, r.JTI); err != nil {
			return control.Fail("%v", err)
		}
		d.mu.Lock()
		delete(d.issued, r.JTI)
		d.mu.Unlock()
		return control.OK(nil)
	}
	return control.Fail("unknown op %q", req.Op)
}

func (d *credentialDesk) remember(jti string, uid int, exp time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for k, v := range d.issued {
		if v.exp.Before(now) {
			delete(d.issued, k)
		}
	}
	if len(d.issued) < maxIssued {
		d.issued[jti] = issuedToken{uid: uid, exp: exp}
	}
}
