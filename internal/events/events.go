// Package events is the agent event log: one JSON object per line, written
// by the daemon and read by `access`, `policy generate` and `push`. Records
// carry names, paths and scrubbed command lines, never secret values.
package events

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Record types.
const (
	AgentStarted = "agent_started" // an agent began (or was found running at start)
	AgentStopped = "agent_stopped"
	Process      = "process" // an agent started a program
	Network      = "network" // an agent connected somewhere
	File         = "file"    // an agent opened a file
	Sensor       = "sensor"  // the daemon started, stopped or lost events
	Detection    = "detection"
	Decision     = "decision" // an enforcement decision (allow, deny, quarantine)
)

// Agent identifies the agent a record is about. PID is the agent's top
// process.
type Agent struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	PID        int    `json:"pid"`
	User       string `json:"user,omitempty"`
	Confidence string `json:"confidence,omitempty"`
}

// Dst is a network destination.
type Dst struct {
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Host    string `json:"host,omitempty"`
	Service string `json:"service,omitempty"`
	LLM     bool   `json:"llm,omitempty"`
}

// Record is one line of the log.
type Record struct {
	Time      time.Time `json:"ts"`
	Type      string    `json:"type"`
	Agent     *Agent    `json:"agent,omitempty"`
	PID       int       `json:"pid,omitempty"`
	Comm      string    `json:"comm,omitempty"`
	Exe       string    `json:"exe,omitempty"`
	Args      []string  `json:"args,omitempty"` // scrubbed
	Dst       *Dst      `json:"dst,omitempty"`
	Path      string    `json:"path,omitempty"`
	Access    string    `json:"access,omitempty"` // read | write
	Sensitive bool      `json:"sensitive,omitempty"`
	Via       string    `json:"via,omitempty"`
	Version   string    `json:"version,omitempty"`
	Evidence  []string  `json:"evidence,omitempty"`
	Threat    bool      `json:"threat,omitempty"`
	Rule      string    `json:"rule,omitempty"`     // detection or policy rule
	Severity  string    `json:"severity,omitempty"` // detections
	Action    string    `json:"action,omitempty"`   // decisions: allow, deny, ask, quarantine, release, kill
	Kind      string    `json:"kind,omitempty"`     // decisions: network, file, command, mcp, web, agent
	Enforced  bool      `json:"enforced,omitempty"` // decisions: the action was blocked (not only logged)
	Source    string    `json:"source,omitempty"`   // decisions: daemon, claude-hook, run, console
	Note      string    `json:"note,omitempty"`
}

// Writer appends records to a file and rotates it at MaxBytes, keeping Keep
// old files (path.1 is the newest).
type Writer struct {
	Path     string
	MaxBytes int64
	Keep     int

	mu   sync.Mutex
	f    *os.File
	size int64
	// Tee receives every record after it is written (SIEM, console).
	Tee func(Record)
}

// Open opens (creating) the log for appending. The file is 0600: it names
// the files and hosts of every user's agents.
func Open(path string) (*Writer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Writer{Path: path, MaxBytes: 50 << 20, Keep: 3, f: f, size: st.Size()}, nil
}

// Write appends one record.
func (w *Writer) Write(r Record) error {
	if r.Time.IsZero() {
		r.Time = time.Now()
	}
	r.Time = r.Time.UTC().Truncate(time.Millisecond)
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	w.mu.Lock()
	if w.size+int64(len(b)) > w.MaxBytes {
		if err := w.rotate(); err != nil {
			w.mu.Unlock()
			return err
		}
	}
	n, err := w.f.Write(b)
	w.size += int64(n)
	tee := w.Tee
	w.mu.Unlock()
	if tee != nil {
		tee(r)
	}
	return err
}

func (w *Writer) rotate() error {
	w.f.Close()
	for i := w.Keep - 1; i >= 1; i-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", w.Path, i), fmt.Sprintf("%s.%d", w.Path, i+1))
	}
	_ = os.Rename(w.Path, w.Path+".1")
	f, err := os.OpenFile(w.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w.f, w.size = f, 0
	return nil
}

// Close closes the file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}

// Read returns the records of the log and its rotated files at or after
// since, oldest first. Lines that do not parse are skipped.
//
// The daemon reads the last hour every few minutes while it is connected to
// the console, and every byte it reads is charged to its memory limit as page
// cache. So a rotated file last written before since is not opened, and each
// file is read from about where since begins (records are appended in time
// order), not from its start.
func Read(path string, since time.Time) ([]Record, error) {
	files := []string{}
	for i := 9; i >= 1; i-- {
		p := fmt.Sprintf("%s.%d", path, i)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		// Every record is timed before it is written, so a file not
		// written to since before since holds nothing at or after it.
		if !since.IsZero() && st.ModTime().Before(since) {
			continue
		}
		files = append(files, p)
	}
	files = append(files, path)
	var out []Record
	found := false
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			if os.IsPermission(err) {
				return nil, fmt.Errorf("the daemon's log %s is readable only by root: run this command with sudo, or pass --log", p)
			}
			return nil, err
		}
		found = true
		var r io.Reader = f
		if !since.IsZero() {
			if off := windowStart(f, since.Add(-readSlack)); off > 0 {
				if _, err := f.Seek(off, io.SeekStart); err != nil {
					f.Close()
					return nil, err
				}
			}
		}
		recs := scan(r, since)
		f.Close()
		out = append(out, recs...)
	}
	if !found {
		return nil, fmt.Errorf("no event log at %s (is the daemon running? `sudo authsec-cli daemon`)", path)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}

// readSlack is how far out of time order records may be written: writers
// time a record before queueing it, so lines can be a little out of order.
// The search for where a window begins aims this much earlier, and the
// lines it reads too many are dropped by their time.
const readSlack = 5 * time.Minute

// seekChunk is the span below which the search stops and the rest is read.
const seekChunk = 64 << 10

// windowStart returns the offset of a line start in f at or before the
// first line timed at or after cutoff, found by bisecting on line times.
// Every line before the offset is timed before cutoff, assuming lines are in
// time order. It returns 0 when in doubt.
func windowStart(f *os.File, cutoff time.Time) int64 {
	st, err := f.Stat()
	if err != nil {
		return 0
	}
	lo, hi := int64(0), st.Size() // lo is always a line start
	for hi-lo > seekChunk {
		mid := lo + (hi-lo)/2
		start, end, t, ok := lineAfter(f, mid)
		switch {
		case !ok || start >= hi:
			hi = mid
		case t.Before(cutoff):
			lo = end
		default:
			hi = mid
		}
	}
	return lo
}

// lineAfter reads the first whole line starting after off: its start, the
// offset after it and its time. ok is false at the end of the file or when
// the line has no readable time.
func lineAfter(f *os.File, off int64) (start, end int64, t time.Time, ok bool) {
	br := bufio.NewReaderSize(io.NewSectionReader(f, off, 1<<62), 32<<10)
	n, err := skipLine(br)
	if err != nil {
		return 0, 0, time.Time{}, false
	}
	start = off + n
	line, err := br.ReadSlice('\n')
	if err != nil {
		// A partial last line, or a line too long to buffer: no answer.
		return 0, 0, time.Time{}, false
	}
	t, ok = lineTime(line)
	return start, start + int64(len(line)), t, ok
}

// skipLine reads past the next newline and returns how many bytes it read.
func skipLine(br *bufio.Reader) (int64, error) {
	var n int64
	for {
		b, err := br.ReadSlice('\n')
		n += int64(len(b))
		if err == bufio.ErrBufferFull {
			continue
		}
		return n, err
	}
}

// tsPrefix starts every line the Writer writes: Record's first field.
var tsPrefix = []byte(`{"ts":"`)

// lineTime reads a line's time without decoding the rest of it.
func lineTime(line []byte) (time.Time, bool) {
	if bytes.HasPrefix(line, tsPrefix) {
		rest := line[len(tsPrefix):]
		if i := bytes.IndexByte(rest, '"'); i > 0 {
			if t, err := time.Parse(time.RFC3339Nano, string(rest[:i])); err == nil {
				return t, true
			}
		}
	}
	var r struct {
		Time time.Time `json:"ts"`
	}
	if json.Unmarshal(line, &r) != nil || r.Time.IsZero() {
		return time.Time{}, false
	}
	return r.Time, true
}

func scan(r io.Reader, since time.Time) []Record {
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		// Lines before since are dropped by their time alone, so they are
		// not decoded.
		if !since.IsZero() && bytes.HasPrefix(line, tsPrefix) {
			if t, ok := lineTime(line); ok && t.Before(since) {
				continue
			}
		}
		var rec Record
		if json.Unmarshal(line, &rec) != nil {
			continue
		}
		if !since.IsZero() && rec.Time.Before(since) {
			continue
		}
		out = append(out, rec)
	}
	return out
}

// DefaultPath is where the daemon writes: /var/lib/authsec when root,
// otherwise the user's state directory.
func DefaultPath() string {
	if os.Geteuid() == 0 {
		return SystemPath
	}
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "authsec", "events.jsonl")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "authsec", "events.jsonl")
}

// ReadablePath returns the log a reader should use: the system log if it is
// readable, else the user's. When the user has no log of their own and the
// system log exists but only root may read it, it returns the system log, so
// that reading it says so instead of reporting no log at all.
func ReadablePath() string {
	return readablePath(SystemPath, DefaultPath())
}

// SystemPath is the system daemon's log.
const SystemPath = "/var/lib/authsec/events.jsonl"

func readablePath(sys, own string) string {
	f, err := os.Open(sys)
	if err == nil {
		f.Close()
		return sys
	}
	if os.IsPermission(err) {
		if _, err := os.Stat(own); os.IsNotExist(err) {
			return sys
		}
	}
	return own
}
