package events

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A rotated file last written before the window is not read: the records
// planted in it (timed inside the window, which a real one never is) do not
// come back.
func TestReadSkipsRotatedFilesBeforeTheWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	now := time.Now().UTC().Truncate(time.Millisecond)
	write := func(p string, recs ...Record) {
		t.Helper()
		w, err := Open(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if err := w.Write(r); err != nil {
				t.Fatal(err)
			}
		}
		w.Close()
	}
	write(path+".2", Record{Time: now.Add(-time.Minute), Type: File, Path: "/planted"})
	write(path+".1", Record{Time: now.Add(-30 * time.Minute), Type: File, Path: "/kept-rotated"})
	write(path, Record{Time: now.Add(-10 * time.Minute), Type: File, Path: "/kept-current"})
	old := now.Add(-3 * time.Hour)
	if err := os.Chtimes(path+".2", old, old); err != nil {
		t.Fatal(err)
	}

	recs, err := Read(path, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, r := range recs {
		got = append(got, r.Path)
	}
	if fmt.Sprint(got) != "[/kept-rotated /kept-current]" {
		t.Errorf("read %v", got)
	}
	// Reading everything still opens every file.
	all, _ := Read(path, time.Time{})
	if len(all) != 3 {
		t.Errorf("read all: %d records", len(all))
	}
}

// A long log is read from about where the window begins, and the result is
// the same as filtering every line: records a little out of order at the
// boundary, and lines another writer wrote with ts elsewhere, are kept.
func TestReadSeeksToTheWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	const n = 20000 // one a second, about 2 MB
	since := t0.Add(15000 * time.Second)
	for i := 0; i < n; i++ {
		r := Record{Time: t0.Add(time.Duration(i) * time.Second), Type: Network, PID: i,
			Dst: &Dst{IP: "160.79.104.10", Port: 443, Host: "api.anthropic.com", LLM: true}}
		if i == 15060 {
			// Queued a while before it was written: inside the window, but
			// behind a line that is not.
			r.Time = since.Add(30 * time.Second)
			r.PID = -1
			if err := w.Write(Record{Time: since.Add(-2 * time.Minute), Type: Network, PID: -2}); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Write(r); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, `{"type":"file","path":"/other-writer","ts":%q}`+"\n", t0.Add(n*time.Second).Format(time.RFC3339Nano))
	f.Close()

	// The search starts at a line start, well into the file, before every
	// line of the window.
	f, _ = os.Open(path)
	off := windowStart(f, since.Add(-readSlack))
	if off < 1<<20 {
		t.Errorf("window starts at %d: the search did not seek", off)
	}
	sc := bufio.NewScanner(f)
	pos := int64(0)
	f.Seek(0, 0)
	for sc.Scan() {
		if pos >= off {
			break
		}
		if ts, ok := lineTime(sc.Bytes()); !ok || !ts.Before(since.Add(-readSlack)) {
			t.Fatalf("line at %d (%v) is before the window start %d", pos, ts, off)
		}
		pos += int64(len(sc.Bytes())) + 1
	}
	if pos != off {
		t.Errorf("window start %d is not a line start (next line at %d)", off, pos)
	}
	f.Close()

	recs, err := Read(path, since)
	if err != nil {
		t.Fatal(err)
	}
	want := n - 15000 + 1 // lines 15000..19999 (15060 moved, still inside), plus /other-writer; not the one before the window
	if len(recs) != want {
		t.Fatalf("read %d records, want %d", len(recs), want)
	}
	if recs[0].Time != since {
		t.Errorf("first record %v, want %v", recs[0].Time, since)
	}
	var queued, otherWriter bool
	for _, r := range recs {
		queued = queued || r.PID == -1
		otherWriter = otherWriter || r.Path == "/other-writer"
		if r.PID == -2 {
			t.Error("record before the window returned")
		}
	}
	if !queued || !otherWriter {
		t.Errorf("queued record kept %v, other writer's line kept %v", queued, otherWriter)
	}
}

func TestLineTime(t *testing.T) {
	want := time.Date(2026, 12, 14, 9, 30, 0, 123e6, time.UTC)
	for _, line := range []string{
		`{"ts":"2026-12-14T09:30:00.123Z","type":"file"}`,
		`{"type":"file","ts":"2026-12-14T09:30:00.123Z"}`,
	} {
		if got, ok := lineTime([]byte(line)); !ok || !got.Equal(want) {
			t.Errorf("%s: %v %v", line, got, ok)
		}
	}
	for _, line := range []string{`{"type":"file"}`, `not json`, `{"ts":"yesterday"}`} {
		if _, ok := lineTime([]byte(line)); ok {
			t.Errorf("%s: read a time", line)
		}
	}
}

func TestSensitivePath(t *testing.T) {
	for path, want := range map[string]bool{
		"/home/u/.kube/config":   true,
		"/home/u/.kube/k3s.yaml": true,
		"/home/u/.kube/cache/discovery/159.69.60.117_6443/apps/v1/serverresources.json": false,
		"/home/u/.kube/http-cache/.diskv-temp/12345":                                    false,
		"/home/u/.ssh/id_ed25519":                                                       true,
		"/home/u/proj/cache/main.go":                                                    false,
	} {
		if SensitivePath(path) != want {
			t.Errorf("%s: want %v", path, want)
		}
	}
}
