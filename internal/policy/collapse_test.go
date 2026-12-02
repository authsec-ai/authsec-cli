package policy

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/access"
)

// What an agent did once and will not do again the same way (a test server's
// random port, a test binary in a fresh build folder, a settings file's
// temporary copy) is not listed one by one.
func TestGenerateCollapsesOneOffs(t *testing.T) {
	act := &access.Summary{
		Destinations: []access.Destination{
			{IP: "127.0.0.1", Port: 39477, Category: "localhost", Count: 2},
			{IP: "127.0.0.1", Port: 43871, Category: "localhost", Count: 3},
			{IP: "127.0.0.1", Port: 18670, Category: "localhost", Count: 4},
			{IP: "::1", Port: 5432, Category: "localhost", Count: 1}, // a fixed port only: listed as it is
			{Host: "crm.localhost", IP: "127.0.0.1", Port: 40001, Category: "localhost", Count: 1},
			{Host: "github.com", IP: "140.82.112.3", Port: 443, Category: "internet", Count: 5},
		},
		Files: []access.File{
			{Path: "/home/dev/.claude.json.tmp.105639.76284263bd70", Access: "write", Count: 1},
			{Path: "/home/dev/.claude.json.tmp.14490.cbf7f9147723", Access: "write", Count: 1},
			{Path: "/home/dev/notes.txt~", Access: "write", Count: 1},
		},
		Commands: []access.Command{
			{Program: "git", Paths: []string{"/usr/bin/git"}, Count: 9},
			{Program: "x.test", Paths: []string{"/tmp/go-build123/b001/x.test", "/tmp/go-build456/b001/x.test"}, Count: 2},
			{Program: "tool", Paths: []string{"/var/tmp/tool"}, Count: 1},
		},
	}
	g := Generate(GenInput{AgentID: "claude-code", Activity: act, Home: "/home/dev", Now: time.Now(),
		IsRepo: func(string) bool { return false }})
	p := g.Policy
	back, issues := Parse(Render(g))
	for _, i := range issues {
		t.Errorf("rendered policy: %s", i)
	}
	if back == nil {
		t.Fatal("rendered policy does not parse")
	}
	x, _ := Marshal(back)
	y, _ := Marshal(p)
	if string(x) != string(y) {
		t.Errorf("rendered policy reads back differently:\n%s\nwant\n%s", x, y)
	}

	var rules []string
	for _, r := range p.Network.Allow {
		rules = append(rules, r.Host+r.CIDR+":"+strconv.Itoa(r.Port))
	}
	got := strings.Join(rules, " ")
	for _, want := range []string{"127.0.0.1/32:0", "::1/128:5432", "crm.localhost:40001", "github.com:443"} {
		if !strings.Contains(" "+got+" ", " "+want+" ") {
			t.Errorf("network.allow %q: missing %s", got, want)
		}
	}
	for _, r := range p.Network.Allow {
		if r.CIDR == "127.0.0.1/32" && r.Port != 0 {
			t.Errorf("per-port loopback rule %+v left beside the any-port one", r)
		}
	}
	note := ""
	for k, v := range g.Notes {
		if strings.HasPrefix(k, "network.allow[") && strings.Contains(v, "any port") {
			note = v
		}
	}
	if !strings.Contains(note, "9 times on 3 ports") {
		t.Errorf("any-port note = %q", note)
	}

	if strings.Join(p.Programs.Allow, " ") != "/usr/bin/git" {
		t.Errorf("programs.allow = %v, want only /usr/bin/git", p.Programs.Allow)
	}
	if n := g.Notes["programs"]; !strings.Contains(n, "3 programs run from temporary directories") || !strings.Contains(n, "/tmp/go-build*/**") {
		t.Errorf("programs note = %q", n)
	}

	files := strings.Join(p.Filesystem.ReadWrite, " ")
	if strings.Contains(files, ".tmp.") || strings.Contains(files, "~") {
		t.Errorf("read_write lists temporary save files: %s", files)
	}
	for _, want := range []string{"{home}/.claude.json", "{home}/notes.txt"} {
		if !strings.Contains(" "+files+" ", " "+want+" ") {
			t.Errorf("read_write %q: missing %s", files, want)
		}
	}
}

func TestSaveTarget(t *testing.T) {
	for in, want := range map[string]string{
		"/home/dev/.claude.json.tmp.105639.76284263bd70":   "/home/dev/.claude.json",
		"/home/dev/.claude/.credentials.json.tmp.7cdc7ec5": "/home/dev/.claude/.credentials.json",
		"/srv/app/config.yaml.tmp":                         "/srv/app/config.yaml",
		"/srv/app/main.go~":                                "/srv/app/main.go",
		"/srv/app/main.go":                                 "/srv/app/main.go",
		"/srv/app/.tmp":                                    "/srv/app/.tmp",
		"/srv/app/~":                                       "/srv/app/~",
		"/srv/app/tmp":                                     "/srv/app/tmp",
	} {
		if got := saveTarget(in); got != want {
			t.Errorf("saveTarget(%s) = %s, want %s", in, got, want)
		}
	}
}
