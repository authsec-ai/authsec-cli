// Package execguard is the kernel side of a policy's programs list: a BPF
// LSM check at exec, applied in the cgroups of agents the daemon enforces.
//
// A program is identified the way the kernel sees it (device, inode,
// generation), learned by opening each allowed file while a short-lived
// file_open hook records what the kernel saw. A list is resolved again when
// a file in it is replaced (a package upgrade gives a binary a new inode).
//
// Limits: an allowed interpreter runs any script handed to it as an
// argument (sh script.sh, python -c), and the dynamic loader runs any file
// (policy validation warns about it). A file the agent can write keeps its
// identity when rewritten in place.
package execguard

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/policy"
)

// Mode is what the kernel does with an exec that is not allowed.
type Mode uint32

const (
	Rehearse Mode = 1 // report it
	Enforce  Mode = 2 // refuse it (EPERM) and report it
)

func (m Mode) String() string {
	switch m {
	case Rehearse:
		return policy.ProgramsRehearse
	case Enforce:
		return policy.ProgramsEnforce
	}
	return "off"
}

// Ident is a file as the kernel identifies it.
type Ident struct {
	Dev uint32 // kernel dev_t (major << 20 | minor)
	Gen uint32
	Ino uint64
}

// Refusal is an exec the guard refused (enforce) or would have (rehearse).
type Refusal struct {
	Time   time.Time
	Cgroup uint64
	Slot   uint32
	Mode   Mode
	PID    int // in the daemon's PID namespace (0: not in it)
	PPID   int // the kernel's number when the daemon runs in the kernel's namespace, else 0
	Ident  Ident
	Comm   string
	Path   string // as the caller named it
}

// ErrUnavailable: this kernel cannot run the guard.
var ErrUnavailable = errors.New("exec guard unavailable")

// MaxFiles bounds the files one list's patterns may expand to.
const MaxFiles = 20000

// Expand lists the regular, executable files the patterns name (patterns
// already expanded for {home} and {project}). A plain path is listed as it
// is, symbolic links included: the kernel check uses the file it leads to.
// truncated is set when the patterns named more than MaxFiles files.
func Expand(patterns []string) (files []string, truncated bool) {
	seen := map[string]bool{}
	add := func(p string) bool {
		if !seen[p] {
			if len(files) >= MaxFiles {
				truncated = true
				return false
			}
			seen[p] = true
			files = append(files, p)
		}
		return true
	}
	for _, pat := range patterns {
		if !strings.Contains(pat, "*") {
			if executable(pat) {
				add(filepath.Clean(pat))
			}
			continue
		}
		root := policy.GlobRoot(pat)
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable folders are skipped
			}
			if d.IsDir() {
				if p != root && !couldMatch(pat, p) {
					return filepath.SkipDir
				}
				return nil
			}
			if policy.PathGlobMatch(pat, p) && executable(p) {
				if !add(p) {
					return filepath.SkipAll
				}
			}
			return nil
		})
		if truncated {
			break
		}
	}
	sort.Strings(files)
	return files, truncated
}

// couldMatch reports whether files below dir may match pat: dir's elements
// match the pattern's leading elements, or the pattern has ** by then.
func couldMatch(pat, dir string) bool {
	pe := strings.Split(strings.Trim(filepath.Clean(pat), "/"), "/")
	de := strings.Split(strings.Trim(filepath.Clean(dir), "/"), "/")
	for i, d := range de {
		if i < len(pe) && pe[i] == "**" {
			return true
		}
		if i >= len(pe)-1 { // the last pattern element names files
			return false
		}
		if !policy.PathGlobMatch(pe[i], d) {
			return false
		}
	}
	return true
}

// executable reports whether path leads to a regular file with an execute
// bit.
func executable(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}
