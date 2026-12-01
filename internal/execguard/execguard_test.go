package execguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpand(t *testing.T) {
	dir := t.TempDir()
	mk := func(rel string, mode os.FileMode) string {
		p := filepath.Join(dir, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte("x"), mode)
		return p
	}
	git := mk("bin/git", 0o755)
	mk("bin/README", 0o644) // not executable
	deep := mk("lib/node_modules/a/b/cli.js", 0o755)
	mk("lib/other/tool", 0o755)
	link := filepath.Join(dir, "bin/g")
	_ = os.Symlink(git, link)

	files, trunc := Expand([]string{filepath.Join(dir, "bin/*"), filepath.Join(dir, "lib/node_modules/**"), filepath.Join(dir, "missing")})
	if trunc {
		t.Fatal("truncated")
	}
	got := strings.Join(files, ",")
	for _, want := range []string{git, link, deep} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %v", want, files)
		}
	}
	for _, not := range []string{"README", "other/tool", "missing"} {
		if strings.Contains(got, not) {
			t.Errorf("%s listed: %v", not, files)
		}
	}
	// A plain path is listed as given (a link is followed when identified).
	files, _ = Expand([]string{link})
	if len(files) != 1 || files[0] != link {
		t.Errorf("plain link: %v", files)
	}
}

func TestCouldMatch(t *testing.T) {
	for _, c := range []struct {
		pat, dir string
		want     bool
	}{
		{"/usr/lib/**/bin/x", "/usr/lib/a/b", true},
		{"/usr/lib/*/bin/x", "/usr/lib/a", true},
		{"/usr/lib/*/bin/x", "/usr/lib/a/bin", true},
		{"/usr/lib/*/bin/x", "/usr/lib/a/sbin", false},
		{"/usr/bin/*", "/usr/bin/sub", false}, // * stays in its folder
		{"/usr/lib/node_modules/**", "/usr/lib/node_modules/a/b", true},
	} {
		if got := couldMatch(c.pat, c.dir); got != c.want {
			t.Errorf("couldMatch(%q, %q) = %v", c.pat, c.dir, got)
		}
	}
}
