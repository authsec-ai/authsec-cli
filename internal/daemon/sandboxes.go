package daemon

// Sandboxes started by `authsec-cli run --sandbox openshell`. The runner,
// which runs as the user, reports its sandbox when it starts, every
// control.SandboxRefresh while it runs, and when it ends. The daemon keeps
// them so the console sees which agents run sandboxed, logs when one starts
// and ends, and forgets one whose runner went quiet (it was killed, or the
// machine slept).

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/control"
	"github.com/authsec-ai/authsec-cli/internal/events"
)

// maxSandboxes bounds what any number of users can make the daemon keep.
const maxSandboxes = 64

var (
	sandboxNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	agentIDRe     = regexp.MustCompile(`^[a-z0-9*][a-z0-9._-]{0,63}$`)
)

type sandboxEntry struct {
	s    control.Sandbox
	uid  int
	seen time.Time
}

type sandboxRegistry struct {
	byName map[string]*sandboxEntry
}

func newSandboxRegistry() *sandboxRegistry {
	return &sandboxRegistry{byName: map[string]*sandboxEntry{}}
}

// report applies one OpSandbox call. It returns the record to log when a
// sandbox starts or ends, nil for a refresh. A sandbox belongs to the user
// who reported it first: another user cannot refresh or end it.
func (r *sandboxRegistry) report(s control.Sandbox, peer control.Peer, now time.Time) (*events.Record, error) {
	if !peer.Known {
		return nil, errors.New("sandbox: the caller cannot be identified")
	}
	if !sandboxNameRe.MatchString(s.Name) {
		return nil, fmt.Errorf("sandbox: bad name %q", clean(s.Name, 80))
	}
	if !agentIDRe.MatchString(s.Agent) {
		return nil, fmt.Errorf("sandbox: bad agent id %q", clean(s.Agent, 80))
	}
	if s.Runtime != "openshell" {
		return nil, fmt.Errorf("sandbox: unknown runtime %q", clean(s.Runtime, 40))
	}
	if s.Mode != "" && s.Mode != "enforce" && s.Mode != "monitor" {
		return nil, fmt.Errorf("sandbox: bad mode %q", clean(s.Mode, 40))
	}
	e := r.byName[s.Name]
	if e != nil && e.uid != peer.UID && !peer.Privileged() {
		return nil, fmt.Errorf("sandbox %s belongs to another user", s.Name)
	}
	if s.Ended {
		if e == nil {
			return nil, nil
		}
		delete(r.byName, s.Name)
		return sandboxRecord(e.s, "sandbox_end", "OpenShell sandbox "+e.s.Name+" ended"), nil
	}
	if e != nil {
		e.seen = now
		return nil, nil
	}
	if len(r.byName) >= maxSandboxes {
		return nil, errors.New("sandbox: too many sandboxes")
	}
	s.Image = clean(s.Image, 200)
	if s.Started.IsZero() || s.Started.After(now) {
		s.Started = now
	}
	r.byName[s.Name] = &sandboxEntry{s: s, uid: peer.UID, seen: now}
	mode := s.Mode
	if mode == "" {
		mode = "enforce"
	}
	return sandboxRecord(s, "sandbox", fmt.Sprintf("started in OpenShell sandbox %s from %s (policy mode %s, by uid %d)",
		s.Name, s.Image, mode, peer.UID)), nil
}

// prune forgets sandboxes not heard from in control.SandboxExpiry and
// returns the records to log.
func (r *sandboxRegistry) prune(now time.Time) []events.Record {
	var out []events.Record
	for name, e := range r.byName {
		if now.Sub(e.seen) > control.SandboxExpiry {
			delete(r.byName, name)
			out = append(out, *sandboxRecord(e.s, "sandbox_end",
				fmt.Sprintf("OpenShell sandbox %s: no word from its runner for %s, taken as ended", name, control.SandboxExpiry)))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Note < out[j].Note })
	return out
}

// list is what the console is told, by name.
func (r *sandboxRegistry) list() []control.Sandbox {
	out := make([]control.Sandbox, 0, len(r.byName))
	for _, e := range r.byName {
		out = append(out, e.s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func sandboxRecord(s control.Sandbox, action, note string) *events.Record {
	return &events.Record{Time: time.Now(), Type: events.Decision, Kind: "agent", Action: action, Source: "openshell",
		Enforced: s.Mode != "monitor", Agent: &events.Agent{ID: s.Agent, Name: s.Agent}, Note: note}
}
