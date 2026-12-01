package policy

// Programs: the binaries an agent may run (an exec allowlist), checked by
// the kernel at exec for an agent the daemon enforces.
//
// A list ships disarmed and is armed in three steps:
//
//	observe   nothing is checked; every exec is logged (the default)
//	rehearse  the kernel checks every exec and logs what it would refuse
//	enforce   the kernel refuses an exec that is not listed (EPERM)
//
// The daemon arms enforce only for a list it has rehearsed unchanged for a
// while (see the daemon's --min-rehearsal).

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// Programs modes.
const (
	ProgramsObserve  = "observe"
	ProgramsRehearse = "rehearse"
	ProgramsEnforce  = "enforce"
)

// Programs is the policy's exec allowlist.
type Programs struct {
	Mode  string   `yaml:"mode,omitempty"`
	Allow []string `yaml:"allow,omitempty"`
}

// ProgramsMode is the mode the kernel applies to the policy's programs:
// observe unless set, and never more than rehearse for a policy in monitor
// mode, which blocks nothing.
func (p *Policy) ProgramsMode() string {
	switch p.Programs.Mode {
	case ProgramsRehearse:
		return ProgramsRehearse
	case ProgramsEnforce:
		if p.Mode == Enforce {
			return ProgramsEnforce
		}
		return ProgramsRehearse
	}
	return ProgramsObserve
}

// DecideProgram reports whether the list allows running the program at
// path (absolute, symbolic links resolved, placeholders expanded). It says
// what the list says, whatever the mode; ProgramsMode says whether the
// kernel acts on it.
func (p *Policy) DecideProgram(path string) Decision {
	path = filepath.Clean(path)
	for i, pat := range p.Programs.Allow {
		if PathGlobMatch(pat, path) {
			return Decision{Allow, fmt.Sprintf("programs.allow[%d]", i)}
		}
	}
	return Decision{Deny, "programs.allow (not listed)"}
}

// PathGlobMatch matches a path against a pattern where '*' is any run of
// characters within one path element and a '**' element is any number of
// elements (none included). Everything else is literal.
func PathGlobMatch(pattern, path string) bool {
	return matchElems(splitPath(pattern), splitPath(path))
}

func splitPath(p string) []string {
	return strings.Split(strings.Trim(filepath.Clean(p), "/"), "/")
}

func matchElems(pat, elems []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(elems); i++ {
				if matchElems(pat[1:], elems[i:]) {
					return true
				}
			}
			return false
		}
		if len(elems) == 0 || !matchElem(pat[0], elems[0]) {
			return false
		}
		pat, elems = pat[1:], elems[1:]
	}
	return len(elems) == 0
}

// matchElem matches one element: '*' is any run of characters.
func matchElem(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	last := parts[len(parts)-1]
	return len(s) >= len(last) && strings.HasSuffix(s, last)
}

// GlobRoot is the directory a pattern's matches live under: its elements up
// to the first wildcard. A pattern without wildcards is its own root.
func GlobRoot(pattern string) string {
	elems := splitPath(pattern)
	for i, e := range elems {
		if strings.Contains(e, "*") {
			return "/" + strings.Join(elems[:i], "/")
		}
	}
	return filepath.Clean(pattern)
}

// loaderName matches the dynamic loader (ld-linux-x86-64.so.2, ld.so,
// ld-musl-x86_64.so.1): it runs any file handed to it, so allowing it
// allows everything.
var loaderName = regexp.MustCompile(`^ld(-[a-z0-9_.-]+)?\.so(\.[0-9.]+)?$|^ld-linux[a-z0-9_.-]*$|^ld-musl[a-z0-9_.-]*$`)

// IsLoader reports whether a path or pattern names the dynamic loader.
func IsLoader(path string) bool { return loaderName.MatchString(filepath.Base(path)) }

func (p *Policy) validatePrograms(add func(warn bool, field string, path []any, format string, a ...any)) {
	switch p.Programs.Mode {
	case "", ProgramsObserve, ProgramsRehearse, ProgramsEnforce:
	default:
		add(false, "programs.mode", []any{"programs", "mode"}, "%q is not a mode; use %q, %q or %q",
			p.Programs.Mode, ProgramsObserve, ProgramsRehearse, ProgramsEnforce)
	}
	for i, pat := range p.Programs.Allow {
		field := fmt.Sprintf("programs.allow[%d]", i)
		at := []any{"programs", "allow", i}
		rest := strings.TrimPrefix(strings.TrimPrefix(pat, "{home}"), "{project}")
		switch {
		case strings.TrimSpace(pat) == "":
			add(false, field, at, "empty path")
		case !(strings.HasPrefix(pat, "/") || placeholderStart(pat, "{home}") || placeholderStart(pat, "{project}")):
			add(false, field, at, "%q must be absolute, or {home} or {project} followed by /", pat)
		case strings.Contains(rest, "{"):
			add(false, field, at, "%q: {home} and {project} may only start a path", pat)
		case strings.Contains(pat, ".."):
			add(false, field, at, "%q must not contain ..", pat)
		case strings.ContainsAny(pat, "?[]"):
			add(false, field, at, "%q: only * (within a folder) and ** (any depth) are wildcards", pat)
		case badDoubleStar(rest):
			add(false, field, at, "%q: ** must be a whole path element (/dir/**/tool, /dir/**)", pat)
		case pat == "/**" || pat == "/*":
			add(true, field, at, "%q allows every program: the list checks nothing", pat)
		case IsLoader(pat):
			add(true, field, at, "%q is the dynamic loader, which runs any file it is given (ld.so /path/to/file): this allows every program", pat)
		}
	}
	mode := p.Programs.Mode
	if (mode == ProgramsRehearse || mode == ProgramsEnforce) && len(p.Programs.Allow) == 0 {
		add(true, "programs.allow", []any{"programs"}, "nothing is allowed: every program the agent starts would be refused")
	}
	if mode == ProgramsEnforce && p.Mode != Enforce {
		add(true, "programs.mode", []any{"programs", "mode"}, "the policy is in monitor mode, which blocks nothing: programs are rehearsed, not refused")
	}
}

// badDoubleStar reports a '**' that is not a whole element.
func badDoubleStar(p string) bool {
	for _, e := range strings.Split(p, "/") {
		if strings.Contains(e, "**") && e != "**" {
			return true
		}
	}
	return false
}

// DecideProgramFile is DecideProgram for a file on this machine, matched the
// way the kernel matches it: by the file a path leads to. A symbolic link in
// the list allows the file it points to, and running that file by another
// name is the same program.
func (p *Policy) DecideProgramFile(path string) Decision {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		target = path
	}
	for _, cand := range []string{path, target} {
		if d := p.DecideProgram(cand); d.Action == Allow {
			return d
		}
	}
	for i, pat := range p.Programs.Allow {
		if strings.Contains(pat, "*") {
			continue
		}
		if t, err := filepath.EvalSymlinks(pat); err == nil && t == target {
			return Decision{Allow, fmt.Sprintf("programs.allow[%d] (%s leads to it)", i, pat)}
		}
	}
	return Decision{Deny, "programs.allow (not listed)"}
}
