//go:build linux

package execguard

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestGuardKernel loads the guard for real: root, BPF LSM active, cgroup v2
// writable. It runs in a privileged container (scripts/execguard-smoke.sh).
// The check is attached machine-wide but acts only in the test's own
// cgroup; every child is started inside it (CLONE_INTO_CGROUP), so its
// first exec is the one checked.
func TestGuardKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if err := Available(); err != nil {
		t.Skip(err)
	}
	g, err := Open()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer g.Close()

	cgDir := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("authsec-guard-test-%d", os.Getpid()))
	if err := os.Mkdir(cgDir, 0o755); err != nil {
		t.Skipf("cannot create a cgroup: %v", err)
	}
	defer os.Remove(cgDir)
	cg, err := CgroupID(cgDir)
	if err != nil {
		t.Fatal(err)
	}
	cgFD, err := syscall.Open(cgDir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(cgFD)

	dir := t.TempDir()
	cp := func(name string) string {
		p := filepath.Join(dir, name)
		src, _ := os.Open("/bin/true")
		defer src.Close()
		dst, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o755)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(dst, src)
		dst.Close()
		return p
	}
	ok, denied := cp("ok"), cp("denied")
	alias := filepath.Join(dir, "alias") // a link to the unlisted file
	_ = os.Symlink(denied, alias)
	okLink := filepath.Join(dir, "ok-link") // a link to the allowed file
	_ = os.Symlink(ok, okLink)
	okCopy := cp("ok-copy") // same contents, another file

	ids, errs := g.Identify([]string{ok})
	if len(errs) > 0 {
		t.Fatalf("identify: %v", errs)
	}
	if err := g.SetAllowed(1, []Ident{ids[ok]}); err != nil {
		t.Fatal(err)
	}

	run := func(path string, inGroup bool) error {
		c := exec.Command(path)
		if inGroup {
			c.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgFD}
		}
		return c.Run()
	}
	refused := func(err error) bool { return errors.Is(err, syscall.EPERM) }

	// Enforce.
	if err := g.SetAgent(cg, 1, Enforce); err != nil {
		t.Fatal(err)
	}
	if err := run(ok, true); err != nil {
		t.Errorf("allowed program refused: %v", err)
	}
	if err := run(okLink, true); err != nil {
		t.Errorf("a link to the allowed program refused: %v", err)
	}
	for _, p := range []string{denied, alias, okCopy} {
		if err := run(p, true); !refused(err) {
			t.Errorf("%s: want EPERM, got %v", filepath.Base(p), err)
		}
	}
	// Outside the agent's cgroup nothing is checked.
	if err := run(denied, false); err != nil {
		t.Errorf("outside the cgroup: %v", err)
	}
	expectRefusal(t, g, Enforce, denied)

	// Rehearse: reported, not refused.
	if err := g.SetAgent(cg, 1, Rehearse); err != nil {
		t.Fatal(err)
	}
	if err := run(denied, true); err != nil {
		t.Errorf("rehearse refused: %v", err)
	}
	expectRefusal(t, g, Rehearse, denied)

	// The list changes: the file is allowed now.
	ids, _ = g.Identify([]string{ok, denied})
	_ = g.SetAllowed(1, []Ident{ids[ok], ids[denied]})
	_ = g.SetAgent(cg, 1, Enforce)
	if err := run(denied, true); err != nil {
		t.Errorf("newly allowed program refused: %v", err)
	}
	// And out again.
	_ = g.SetAllowed(1, []Ident{ids[ok]})
	if err := run(denied, true); !refused(err) {
		t.Errorf("removed program: want EPERM, got %v", err)
	}
	g.RemoveAgent(cg)
	if err := run(denied, true); err != nil {
		t.Errorf("after RemoveAgent: %v", err)
	}
}

func expectRefusal(t *testing.T, g *Guard, mode Mode, path string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case r := <-g.Refusals():
			if r.Mode == mode && r.Path == path {
				return
			}
		case <-deadline:
			t.Errorf("no %s refusal reported for %s", mode, path)
			return
		}
	}
}
