package cli

// run --enforce --sandbox openshell: the agent runs in an NVIDIA OpenShell
// sandbox built from its policy. Checked against OpenShell v0.1.9 (Docker
// compute driver): the project is uploaded (Docker has no bind mounts), the
// agent runs in it with a terminal, OpenShell's denials go to the AuthSec
// log, and the agent's copy of the project is downloaded when it exits.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/authsec-ai/authsec-cli/internal/control"
	"github.com/authsec-ai/authsec-cli/internal/events"
	"github.com/authsec-ai/authsec-cli/internal/policy"
)

// openshellImageHint is how to get an image with the agents in it.
const openshellImageHint = "build one with the agents in it: docker build -t authsec/openshell-agents -f build/openshell/agents.Dockerfile build/openshell"

func runOpenShell(cmd *cobra.Command, p *policy.Policy, id string, args []string, o runOptions) error {
	errOut := cmd.ErrOrStderr()
	if o.image == "" {
		return usageErr("--sandbox openshell needs --image: an OCI image with %s installed (%s)", args[0], openshellImageHint)
	}
	osBin, err := exec.LookPath("openshell")
	if err != nil && !o.dryRun {
		return usageErr("openshell is not installed (https://github.com/ai-openshell/openshell); or use --sandbox landlock")
	}
	exp, err := policy.ExportOpenShell(p, policy.OpenShellOptions{Source: filepath.Join(o.dir, id+".yaml"), Binaries: o.binaries})
	if err != nil {
		return usageErr("%v", err)
	}
	for _, n := range exp.Notes {
		fmt.Fprintf(errOut, "authsec: note: %s\n", n)
	}
	name := sandboxName(id, os.Getpid())
	work := "/sandbox/" + filepath.Base(o.project) // where `--upload <dir>` puts it
	create, execArgs := openshellCommands(name, o.image, "<policy>", o.project, work, o.providers, args)
	if o.dryRun {
		fmt.Fprintf(cmd.OutOrStdout(), "openshell %s\nopenshell %s\n\n%s", strings.Join(create, " "), strings.Join(execArgs, " "), exp.YAML)
		return nil
	}
	tmp, err := os.CreateTemp("", "authsec-openshell-*.yaml")
	if err != nil {
		return ioErr(err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(exp.YAML); err != nil {
		return ioErr(err)
	}
	tmp.Close()
	// AuthSec credentials the console granted the agent: OpenShell providers
	// the sandbox starts with. Deleted (and the tokens revoked) after the
	// sandbox is.
	relay := newDenialRelay(id, name, errOut)
	creds := newSandboxCredentials(osBin, name, id)
	credProviders, credNotes := creds.setup(context.Background())
	defer func() {
		for _, n := range creds.cleanup() {
			fmt.Fprintf(errOut, "authsec: %s\n", n)
		}
	}()
	for _, n := range credNotes {
		fmt.Fprintf(errOut, "authsec: %s\n", n)
	}
	create, execArgs = openshellCommands(name, o.image, tmp.Name(), o.project, work, append(append([]string(nil), o.providers...), credProviders...), args)

	run := func(a []string, interactive bool) error {
		c := exec.Command(osBin, a...)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		if interactive {
			c.Stdin = os.Stdin
		}
		return c.Run()
	}
	fmt.Fprintf(errOut, "authsec: creating OpenShell sandbox %s from %s; the agent works on a copy of %s at %s\n", name, o.image, o.project, work)
	if err := run(create, false); err != nil {
		// A sandbox that failed to start can still exist (phase Error), and
		// the providers it was given cannot be deleted while it does.
		_ = exec.Command(osBin, "sandbox", "delete", name).Run()
		return ioErr(fmt.Errorf("openshell sandbox create: %w", err))
	}
	if !o.keep {
		defer func() { _ = exec.Command(osBin, "sandbox", "delete", name).Run() }()
	}

	// OpenShell's decisions go to the AuthSec log while the agent runs.
	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	// The daemon, when it runs, shows the sandbox in the console.
	box := control.Sandbox{Name: name, Runtime: "openshell", Agent: id, Image: o.image, Mode: string(p.Mode), Started: time.Now()}
	reportSandbox(box)
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(control.SandboxRefresh)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				reportSandbox(box)
			}
		}
	}()
	defer func() { box.Ended = true; reportSandbox(box) }()

	// Policy changes (the console's, or the policy folder's) reach the
	// running sandbox: its network rules are replaced live.
	follower := &policyFollower{osBin: osBin, name: name, id: id, first: exp, opt: policy.OpenShellOptions{Source: filepath.Join(o.dir, id+".yaml"), Binaries: o.binaries},
		reload: o.reload, log: relay.log}
	follower.applied, _, _ = policy.OpenShellLive(exp, exp)
	if o.reload != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			follower.follow(ctx, policyPoll)
		}()
	}
	if logs := exec.CommandContext(ctx, osBin, "logs", name, "--tail", "--source", "sandbox", "--color", "never"); logs != nil {
		if out, err := logs.StdoutPipe(); err == nil && logs.Start() == nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				relay.read(out)
				_ = logs.Wait()
			}()
		}
	}

	runErr := run(execArgs, true)
	time.Sleep(time.Second) // the last log lines
	stop()
	wg.Wait()
	if n, failed := follower.counts(); n+failed > 0 {
		fmt.Fprintf(errOut, "authsec: the sandbox's network rules were updated %d time(s) while the agent ran", n)
		if failed > 0 {
			fmt.Fprintf(errOut, "; %d update(s) failed", failed)
		}
		fmt.Fprintf(errOut, " (details in the AuthSec log)\n")
	}
	if n := relay.count(); n > 0 {
		fmt.Fprintf(errOut, "authsec: OpenShell denied %d connection(s); they are in the AuthSec log (%s)\n", n, relay.where())
	}

	// The agent's work is in the sandbox: copy it out, never over the project.
	if !o.noDownload {
		dest := filepath.Join(sandboxStateDir(), name)
		if err := os.MkdirAll(dest, 0o700); err == nil {
			if err := exec.Command(osBin, "sandbox", "download", name, work, dest).Run(); err == nil {
				fmt.Fprintf(errOut, "authsec: the agent's copy of the project is in %s\nauthsec:   compare: diff -ru --exclude=.git %s %s\n", dest, o.project, dest)
			} else {
				fmt.Fprintf(errOut, "authsec: could not download the agent's work (%v)\n", err)
			}
		}
	}
	if o.keep {
		fmt.Fprintf(errOut, "authsec: sandbox %s is kept; delete it with: openshell sandbox delete %s\n", name, name)
	}

	var ee *exec.ExitError
	if errors.As(runErr, &ee) {
		return &ExitError{Code: ee.ExitCode(), Err: fmt.Errorf("%s exited with %d", args[0], ee.ExitCode())}
	}
	return runErr
}

// openshellCommands are the create and exec arguments. The project is
// uploaded at creation (OpenShell does not allow a command with --upload), and
// the agent is started in it with exec.
func openshellCommands(name, image, policyFile, project, work string, providers, args []string) (create, run []string) {
	create = []string{"sandbox", "create", "--name", name, "--from", image, "--policy", policyFile, "--upload", project}
	for _, p := range providers {
		create = append(create, "--provider", p)
	}
	create = append(create, "--detach")
	run = append([]string{"sandbox", "exec", "-n", name, "--workdir", work, "--tty", "--"}, args...)
	return create, run
}

// maxSandboxName is OpenShell's limit on sandbox names (v0.1.9: "name
// exceeds maximum length (20 > 19)").
const maxSandboxName = 19

// sandboxName is "authsec-<agent>-<pid in base 36>", the agent id cut to fit.
// reportSandbox tells the daemon about a sandbox; without a daemon there is
// no one to tell, and the agent runs all the same.
func reportSandbox(s control.Sandbox) {
	_, _ = control.Call(controlSocket(), control.Request{Op: control.OpSandbox, Sandbox: &s}, 3*time.Second)
}

func sandboxName(id string, pid int) string {
	var b strings.Builder
	for _, r := range strings.ToLower(id) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	suffix := "-" + strconv.FormatInt(int64(pid), 36)
	agent := strings.Trim(b.String(), "-")
	if room := maxSandboxName - len("authsec-") - len(suffix); len(agent) > room {
		agent = strings.TrimRight(agent[:max(room, 0)], "-")
	}
	if agent == "" {
		agent = "agent"
	}
	return "authsec-" + agent + suffix
}

// sandboxStateDir is where agents' work is downloaded.
func sandboxStateDir() string {
	return filepath.Join(filepath.Dir(events.DefaultPath()), "sandboxes")
}

// OpenShell log lines (`openshell logs`, OCSF shorthand, v0.1.9):
//
//	[1795506056.557] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/bash(0) -> example.com:443 [reason:transparent_tcp_policy_denied]
//	[...] [sandbox] [OCSF ] [ocsf] HTTP:GET [MED] DENIED GET https://api.github.com/repos/x [policy:github ...]
var (
	osNetDenied  = regexp.MustCompile(`^\[(\d+)(?:\.(\d+))?\].*\bNET:OPEN \[\w+\] DENIED (\S+?)(?:\(\d+\))? -> (\S+):(\d+)(?: \[(?:reason|policy):([^\] ]+)[^\]]*\])?`)
	osHTTPDenied = regexp.MustCompile(`^\[(\d+)(?:\.(\d+))?\].*\bHTTP:\w+ \[\w+\] DENIED (\w+) (https?://\S+)(?: \[(?:reason|policy):([^\] ]+)[^\]]*\])?`)
)

// parseOpenShellLine turns one OpenShell denial into an AuthSec decision
// record, or false for any other line.
func parseOpenShellLine(line, agentID, sandbox string) (events.Record, bool) {
	at := func(sec, frac string) time.Time {
		s, err := strconv.ParseInt(sec, 10, 64)
		if err != nil {
			return time.Now()
		}
		ms, _ := strconv.Atoi((frac + "000")[:3])
		return time.Unix(s, int64(ms)*int64(time.Millisecond))
	}
	rec := events.Record{Type: events.Decision, Action: "deny", Enforced: true, Source: "openshell",
		Agent: &events.Agent{ID: agentID, Name: agentID}}
	if m := osNetDenied.FindStringSubmatch(line); m != nil {
		port, _ := strconv.Atoi(m[5])
		rec.Time, rec.Kind = at(m[1], m[2]), "network"
		rec.Exe = m[3]
		rec.Dst = &events.Dst{Host: m[4], Port: port}
		rec.Rule = "openshell: " + orDefault(m[6], "not allowed by the sandbox policy")
		rec.Note = "in OpenShell sandbox " + sandbox
		return rec, true
	}
	if m := osHTTPDenied.FindStringSubmatch(line); m != nil {
		rec.Time, rec.Kind = at(m[1], m[2]), "web"
		host, port := m[4], 443
		if strings.HasPrefix(host, "http://") {
			port = 80
		}
		host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
		if i := strings.IndexByte(host, '/'); i >= 0 {
			host = host[:i]
		}
		rec.Dst = &events.Dst{Host: host, Port: port}
		rec.Rule = "openshell: " + orDefault(m[5], "request not allowed by the sandbox policy")
		rec.Note = fmt.Sprintf("%s %s in OpenShell sandbox %s", m[3], clipText(m[4], 200), sandbox)
		return rec, true
	}
	return events.Record{}, false
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// denialRelay sends OpenShell's denials to the daemon (which forwards them
// to the console and the SIEM), or writes them to the user's own log when no
// daemon is running.
type denialRelay struct {
	agent, sandbox string
	errOut         io.Writer
	mu             sync.Mutex
	n              int
	local          *events.Writer
	toDaemon       bool
	report         func(events.Record) error // the daemon; tests replace it
}

func newDenialRelay(agent, sandbox string, errOut io.Writer) *denialRelay {
	r := &denialRelay{agent: agent, sandbox: sandbox, errOut: errOut, toDaemon: true}
	r.report = func(rec events.Record) error {
		_, err := control.Call(controlSocket(), control.Request{Op: control.OpReport, Record: &rec}, 5*time.Second)
		return err
	}
	return r
}

func (r *denialRelay) read(in io.Reader) {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if rec, ok := parseOpenShellLine(sc.Text(), r.agent, r.sandbox); ok {
			r.record(rec)
		}
	}
}

func (r *denialRelay) record(rec events.Record) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	r.send(rec)
}

// log sends a record that is not a denial (a policy update).
func (r *denialRelay) log(rec events.Record) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.send(rec)
}

func (r *denialRelay) send(rec events.Record) {
	if r.toDaemon {
		if err := r.report(rec); err == nil {
			return
		}
		r.toDaemon = false // no daemon: this user's log from now on
	}
	if r.local == nil {
		w, err := events.Open(events.DefaultPath())
		if err != nil {
			return
		}
		r.local = w
	}
	_ = r.local.Write(rec)
}

func (r *denialRelay) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n
}

func (r *denialRelay) where() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.toDaemon {
		return "via the daemon, and the console when connected"
	}
	return events.DefaultPath()
}

// policyPoll is how often a running sandbox's policy is read again. The
// machine pulls the console's policies every 30 seconds, so a change saved in
// the console reaches the sandbox within about 40.
const policyPoll = 10 * time.Second

// policyFollower replaces a running sandbox's network rules when the agent's
// policy changes. What OpenShell sets at startup (files) stays as it was.
type policyFollower struct {
	osBin, name, id string
	first           *policy.OpenShellExport
	opt             policy.OpenShellOptions
	reload          func() (*policy.Policy, error)
	log             func(events.Record)
	set             func(policyFile string) ([]byte, error) // openshell policy set; tests replace it

	mu                         sync.Mutex
	applied                    []byte // the live policy the sandbox has
	updates, failed            int
	startupNoted, reloadFailed bool
}

func (f *policyFollower) follow(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f.check(ctx)
		}
	}
}

// check reads the policy again and, when the sandbox's network rules would
// change, applies the new ones.
func (f *policyFollower) check(ctx context.Context) {
	p, err := f.reload()
	if err != nil || p == nil {
		if !f.reloadFailed {
			f.reloadFailed = true
			f.record(fmt.Sprintf("the policy of sandbox %s could not be read again (%v); the sandbox keeps the rules it has", f.name, orNone(err)))
		}
		return
	}
	f.reloadFailed = false
	enforced := *p
	enforced.Mode = policy.Enforce
	next, err := policy.ExportOpenShell(&enforced, f.opt)
	if err != nil {
		return
	}
	doc, startupChanged, err := policy.OpenShellLive(f.first, next)
	if err != nil {
		return
	}
	f.mu.Lock()
	same := bytes.Equal(doc, f.applied)
	f.mu.Unlock()
	if same {
		return
	}
	out, err := f.apply(ctx, doc)
	f.mu.Lock()
	f.applied = doc // a failed update is logged once, not retried every poll
	if err != nil {
		f.failed++
	} else {
		f.updates++
	}
	noteStartup := startupChanged && !f.startupNoted
	if noteStartup {
		f.startupNoted = true
	}
	f.mu.Unlock()
	if err != nil {
		f.record(fmt.Sprintf("the changed policy could not be applied to sandbox %s: %v %s", f.name, err, clipText(strings.TrimSpace(string(out)), 300)))
		return
	}
	note := fmt.Sprintf("the network rules of sandbox %s were updated from the changed policy", f.name)
	if noteStartup {
		note += "; its file rules changed too, and apply when the agent is started again"
	}
	f.record(note)
}

func (f *policyFollower) apply(ctx context.Context, doc []byte) ([]byte, error) {
	tmp, err := os.CreateTemp("", "authsec-openshell-*.yaml")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(doc); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()
	if f.set != nil {
		return f.set(tmp.Name())
	}
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	return exec.CommandContext(cctx, f.osBin, "policy", "set", f.name, "--policy", tmp.Name(), "--wait", "--timeout", "60").CombinedOutput()
}

func (f *policyFollower) record(note string) {
	if f.log == nil {
		return
	}
	f.log(events.Record{Time: time.Now(), Type: events.Decision, Kind: "agent", Action: "sandbox_policy", Source: "openshell",
		Enforced: true, Agent: &events.Agent{ID: f.id, Name: f.id}, Note: note})
}

func (f *policyFollower) counts() (updates, failed int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.updates, f.failed
}

func orNone(err error) string {
	if err == nil {
		return "no policy for the agent"
	}
	return err.Error()
}
