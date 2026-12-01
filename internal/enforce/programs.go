package enforce

// Programs: the exec guard (internal/execguard) in the engine. An agent
// whose policy's programs are rehearsed or enforced gets a group (network
// rules only if the policy enforces); the guard checks every exec in that
// group against the list. Lists are kept per policy and home folder, and
// resolved again when a listed file is replaced or a refused program
// matches the list's patterns (a new file in a listed folder).
//
// enforce arms only a list that has rehearsed, unchanged, without a refusal
// for MinRehearsal; until then it is rehearsed and the log says why.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/events"
	"github.com/authsec-ai/authsec-cli/internal/execguard"
	"github.com/authsec-ai/authsec-cli/internal/policy"
)

// ExecGuard is the part of execguard.Guard the engine uses (faked in tests).
type ExecGuard interface {
	Identify(paths []string) (map[string]execguard.Ident, map[string]error)
	SetAllowed(slot uint32, ids []execguard.Ident) error
	DropList(slot uint32)
	SetAgent(cgroup uint64, slot uint32, mode execguard.Mode) error
	RemoveAgent(cgroup uint64)
}

// Limits.
const (
	reexpandEvery = 10 * time.Minute // a list's patterns are listed again
	refusalQuiet  = 10 * time.Second // one log line per agent and program in this time
)

type programList struct {
	key      string
	slot     uint32
	policy   string
	patterns []string
	files    map[string]os.FileInfo // path -> the file when identified
	ids      []execguard.Ident
	expanded time.Time
	stale    bool
	missing  int // listed paths that could not be identified
	trunc    bool
}

// rehearsal is a list's record towards enforce (persisted).
type rehearsal struct {
	Hash        string    `json:"hash"`
	Since       time.Time `json:"since"`
	LastRefusal time.Time `json:"last_refusal,omitempty"`
}

type progState struct {
	lists      map[string]*programList // by key
	bySlot     map[uint32]*programList
	nextSlot   uint32
	applied    map[uint64]execSetting // cgroup -> what the guard has
	rehearsals map[string]*rehearsal  // policy id -> record
	said       map[string]string      // policy id -> last note logged about arming
	quiet      map[string]time.Time   // agent/program -> last refusal logged
	dirty      bool
}

type execSetting struct {
	slot uint32
	mode execguard.Mode
}

func newProgState() *progState {
	return &progState{lists: map[string]*programList{}, bySlot: map[uint32]*programList{}, nextSlot: 1,
		applied: map[uint64]execSetting{}, rehearsals: map[string]*rehearsal{}, said: map[string]string{}, quiet: map[string]time.Time{}}
}

// programsOn reports whether exec checks may run at all.
func (e *Engine) programsOn() bool {
	return e.Active() && e.cfg.ExecGuard != nil && e.cfg.CgroupID != nil
}

// wantsPrograms reports whether a policy's programs need the guard.
func wantsPrograms(p *policy.Policy) bool {
	return p != nil && p.ProgramsMode() != policy.ProgramsObserve
}

func listHash(p *policy.Policy) string {
	allow := append([]string(nil), p.Programs.Allow...)
	sort.Strings(allow)
	h := sha256.Sum256([]byte(p.Agent.ID + "\x00" + strings.Join(allow, "\x00")))
	return hex.EncodeToString(h[:8])
}

// guardMode is the mode the guard applies to a policy: enforce only once
// the list has rehearsed cleanly for MinRehearsal.
func (e *Engine) guardMode(p *policy.Policy) execguard.Mode {
	pr := e.prog
	now := e.cfg.Now()
	mode := p.ProgramsMode()
	if mode == policy.ProgramsObserve {
		return 0
	}
	hash := listHash(p)
	r := pr.rehearsals[p.Agent.ID]
	if r == nil || r.Hash != hash {
		r = &rehearsal{Hash: hash, Since: now}
		pr.rehearsals[p.Agent.ID] = r
		e.saveState()
	}
	if mode == policy.ProgramsRehearse {
		e.sayPrograms(p.Agent.ID, "rehearse", fmt.Sprintf("programs of %s: rehearsing (refusals are logged, nothing is refused)", p.Agent.ID))
		return execguard.Rehearse
	}
	from := r.Since
	if r.LastRefusal.After(from) {
		from = r.LastRefusal
	}
	if left := e.cfg.MinRehearsal - now.Sub(from); left > 0 {
		why := fmt.Sprintf("programs of %s: enforce waits for a clean rehearsal; rehearsing until %s (%s without a refusal)",
			p.Agent.ID, from.Add(e.cfg.MinRehearsal).Local().Format("Jan 2 15:04"), e.cfg.MinRehearsal)
		if !r.LastRefusal.IsZero() && r.LastRefusal.After(r.Since) {
			why += fmt.Sprintf("; last would-be refusal %s", r.LastRefusal.Local().Format("Jan 2 15:04"))
		}
		e.sayPrograms(p.Agent.ID, "wait", why)
		return execguard.Rehearse
	}
	e.sayPrograms(p.Agent.ID, "armed", fmt.Sprintf("programs of %s: enforced (programs not listed are refused)", p.Agent.ID))
	return execguard.Enforce
}

// sayPrograms logs a note about a policy's programs once per state.
func (e *Engine) sayPrograms(id, state, note string) {
	if e.prog.said[id] == state {
		return
	}
	e.prog.said[id] = state
	e.cfg.Log(events.Record{Type: events.Sensor, Kind: "program", Note: note})
}

// listFor returns (resolving it if needed) the list of a policy for a home.
func (e *Engine) listFor(p *policy.Policy, home string) *programList {
	pr := e.prog
	exp := p.Expand(home, "")
	key := p.Agent.ID + "\x00" + home + "\x00" + strings.Join(exp.Programs.Allow, "\x00")
	l := pr.lists[key]
	if l == nil {
		l = &programList{key: key, slot: pr.nextSlot, policy: p.Agent.ID, patterns: exp.Programs.Allow, stale: true}
		pr.nextSlot++
		pr.lists[key] = l
		pr.bySlot[l.slot] = l
	}
	if l.stale || e.cfg.Now().Sub(l.expanded) > reexpandEvery {
		e.resolve(l)
	}
	return l
}

// resolve lists and identifies a list's files and gives them to the guard.
func (e *Engine) resolve(l *programList) {
	files, trunc := execguard.Expand(l.patterns)
	ids, errs := e.cfg.ExecGuard.Identify(files)
	l.files = map[string]os.FileInfo{}
	l.ids = l.ids[:0]
	for _, f := range files {
		id, ok := ids[f]
		if !ok {
			continue
		}
		l.ids = append(l.ids, id)
		if st, err := os.Stat(f); err == nil {
			l.files[f] = st
		}
	}
	if err := e.cfg.ExecGuard.SetAllowed(l.slot, l.ids); err != nil {
		e.fail("programs of %s: %v", l.policy, err)
	}
	if trunc && !l.trunc {
		e.cfg.Log(events.Record{Type: events.Sensor, Kind: "program",
			Note: fmt.Sprintf("programs of %s: the list's patterns name more than %d files; the rest are not allowed", l.policy, execguard.MaxFiles)})
	}
	l.trunc, l.missing = trunc, len(errs)
	l.expanded, l.stale = e.cfg.Now(), false
}

// checkReplaced marks lists whose files were replaced (a new inode: a
// package upgrade) or removed since they were identified.
func (e *Engine) checkReplaced() {
	for _, l := range e.prog.lists {
		for f, was := range l.files {
			if st, err := os.Stat(f); err != nil || !sameVersion(st, was) {
				l.stale = true
				break
			}
		}
		if l.stale {
			e.prog.dirty = true
		}
	}
}

// syncPrograms gives the guard what each group's agent may start.
func (e *Engine) syncPrograms() {
	if !e.programsOn() || !e.prog.dirty {
		return
	}
	e.prog.dirty = false
	want := map[uint64]execSetting{}
	used := map[uint32]bool{}
	add := func(g *group, policyID string) {
		p := e.Policy(policyID)
		if !wantsPrograms(p) || g.quarantined {
			return
		}
		mode := e.guardMode(p)
		if mode == 0 {
			return
		}
		cg, err := e.cfg.CgroupID(g.name)
		if err != nil {
			return
		}
		home := ""
		if e.cfg.Home != nil {
			home = e.cfg.Home(g.agent.User)
		}
		l := e.listFor(p, home)
		used[l.slot] = true
		want[cg] = execSetting{slot: l.slot, mode: mode}
	}
	for top, g := range e.groups {
		if g.active || g.exec {
			add(g, e.policyID(top))
		}
	}
	for _, g := range e.retired {
		if g.active || g.exec {
			add(g, g.agent.ID)
		}
	}
	for cg := range e.prog.applied {
		if _, ok := want[cg]; !ok {
			e.cfg.ExecGuard.RemoveAgent(cg)
			delete(e.prog.applied, cg)
		}
	}
	for cg, s := range want {
		if e.prog.applied[cg] != s {
			if err := e.cfg.ExecGuard.SetAgent(cg, s.slot, s.mode); err != nil {
				e.fail("programs: %v", err)
				continue
			}
			e.prog.applied[cg] = s
		}
	}
	for key, l := range e.prog.lists {
		if !used[l.slot] {
			e.cfg.ExecGuard.DropList(l.slot)
			delete(e.prog.lists, key)
			delete(e.prog.bySlot, l.slot)
		}
	}
}

// ProgramRefused logs what the guard refused (or would have) and keeps the
// rehearsal record. A refused program the list's patterns name is a file
// the list has not identified yet: the list is resolved again.
func (e *Engine) ProgramRefused(r execguard.Refusal) {
	if !e.programsOn() {
		return
	}
	var g *group
	for _, cand := range append(e.groupList(), e.retired...) {
		if cg, err := e.cfg.CgroupID(cand.name); err == nil && cg == r.Cgroup {
			g = cand
			break
		}
	}
	l := e.prog.bySlot[r.Slot]
	policyID := ""
	if l != nil {
		policyID = l.policy
	}
	if r.Mode == execguard.Rehearse && policyID != "" {
		if rec := e.prog.rehearsals[policyID]; rec != nil {
			rec.LastRefusal = e.cfg.Now()
			e.saveState()
			if e.prog.said[policyID] == "wait" {
				e.prog.said[policyID] = "" // say again when it will arm
			}
			e.prog.dirty = true
		}
	}
	if l != nil {
		for _, pat := range l.patterns {
			if policy.PathGlobMatch(pat, r.Path) {
				l.stale = true
				e.prog.dirty = true
				break
			}
		}
	}
	var agent *events.Agent
	if g != nil {
		a := g.agent
		agent = &a
	}
	qk := fmt.Sprintf("%d/%d/%d/%d", r.Cgroup, r.Ident.Dev, r.Ident.Ino, r.Ident.Gen) // one program, whatever it is called
	if t, ok := e.prog.quiet[qk]; ok && e.cfg.Now().Sub(t) < refusalQuiet {
		return
	}
	if len(e.prog.quiet) > 4096 {
		e.prog.quiet = map[string]time.Time{}
	}
	e.prog.quiet[qk] = e.cfg.Now()
	note := "not in the policy's programs: refused"
	if r.Mode == execguard.Rehearse {
		note = "not in the policy's programs: would be refused (rehearse)"
	}
	e.cfg.Log(events.Record{Type: events.Decision, Kind: "program", Action: policy.Deny, Enforced: r.Mode == execguard.Enforce,
		Source: "daemon", Agent: agent, PID: r.PID, Comm: r.Comm, Exe: r.Path, Rule: "programs.allow", Note: note})
}

// ProgramStatus is one policy's programs list as the guard has it.
type ProgramStatus struct {
	Policy   string    `json:"policy"`
	Mode     string    `json:"mode"` // what the guard does: rehearse | enforce
	Asked    string    `json:"asked"`
	Files    int       `json:"files"`
	Missing  int       `json:"missing,omitempty"`
	Since    time.Time `json:"rehearsing_since,omitempty"`
	Refusal  time.Time `json:"last_rehearsal_refusal,omitempty"`
	Waits    time.Time `json:"enforce_from,omitempty"`
	Instance int       `json:"instances"`
}

func (e *Engine) programStatus() []ProgramStatus {
	by := map[uint32]*ProgramStatus{}
	for _, s := range e.prog.applied {
		l := e.prog.bySlot[s.slot]
		if l == nil {
			continue
		}
		ps := by[s.slot]
		if ps == nil {
			ps = &ProgramStatus{Policy: l.policy, Mode: s.mode.String(), Files: len(l.ids), Missing: l.missing}
			if p := e.Policy(l.policy); p != nil {
				ps.Asked = p.ProgramsMode()
			}
			if r := e.prog.rehearsals[l.policy]; r != nil {
				ps.Since, ps.Refusal = r.Since, r.LastRefusal
				if s.mode == execguard.Rehearse && ps.Asked == policy.ProgramsEnforce {
					from := r.Since
					if r.LastRefusal.After(from) {
						from = r.LastRefusal
					}
					ps.Waits = from.Add(e.cfg.MinRehearsal)
				}
			}
			by[s.slot] = ps
		}
		ps.Instance++
	}
	out := make([]ProgramStatus, 0, len(by))
	for _, ps := range by {
		out = append(out, *ps)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Policy < out[j].Policy })
	return out
}

// sameVersion reports whether a listed file is still the one identified. A
// file deleted and created again can get the same inode number, so its size
// and times are compared too (the guard itself tells the two apart by the
// inode generation: until resolved again, the new file is refused).
func sameVersion(now, was os.FileInfo) bool {
	return os.SameFile(now, was) && now.Size() == was.Size() && now.ModTime().Equal(was.ModTime()) &&
		changeTime(now) == changeTime(was)
}
