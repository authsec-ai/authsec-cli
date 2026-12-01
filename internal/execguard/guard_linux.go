//go:build linux

package execguard

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

//go:embed bpf/execguard.o
var object []byte

type objects struct {
	ExecCheck *ebpf.Program `ebpf:"exec_check"`
	LearnOpen *ebpf.Program `ebpf:"learn_open"`
	Agents    *ebpf.Map     `ebpf:"agents"`
	Allowed   *ebpf.Map     `ebpf:"allowed"`
	Refusals  *ebpf.Map     `ebpf:"refusals"`
	Learner   *ebpf.Map     `ebpf:"learner"`
	Learned   *ebpf.Map     `ebpf:"learned"`
	Reporter  *ebpf.Map     `ebpf:"reporter"`
	Lost      *ebpf.Map     `ebpf:"lost"`
}

// Map layouts (execguard.c).
type agentVal struct {
	Slot uint32
	Mode uint32
}

type learnerID struct {
	NsDev uint64
	NsIno uint64
	TID   uint32
	Pad   uint32
}

type pidNS struct {
	Dev uint64
	Ino uint64
}

type progKey struct {
	Slot uint32
	Gen  uint32
	Dev  uint32
	Pad  uint32
	Ino  uint64
}

type rawRefusal struct {
	Cgroup uint64
	Slot   uint32
	Mode   uint32
	PID    uint32
	PPID   uint32
	Ident  Ident
	Comm   [16]byte
	Path   [256]byte
}

// LSMPath lists the active security modules.
var LSMPath = "/sys/kernel/security/lsm"

// Available reports whether this kernel can run the guard: BPF LSM active
// (CONFIG_BPF_LSM and "bpf" in the lsm= boot list) and BTF for CO-RE.
func Available() error {
	b, err := os.ReadFile(LSMPath)
	if err != nil {
		return fmt.Errorf("%w: cannot read %s: %v", ErrUnavailable, LSMPath, err)
	}
	active := false
	for _, m := range strings.Split(strings.TrimSpace(string(b)), ",") {
		active = active || m == "bpf"
	}
	if !active {
		return fmt.Errorf("%w: the BPF LSM is not active (%s lists %s); add bpf to the kernel's lsm= boot parameter",
			ErrUnavailable, LSMPath, strings.TrimSpace(string(b)))
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return fmt.Errorf("%w: the kernel has no BTF (/sys/kernel/btf/vmlinux)", ErrUnavailable)
	}
	return nil
}

// Guard is the loaded exec check.
type Guard struct {
	objs objects
	exec link.Link
	rd   *ringbuf.Reader
	out  chan Refusal

	mu    sync.Mutex
	slots map[uint32]map[Ident]bool // what each list allows, as in the map
	learn sync.Mutex                // one learner at a time
}

// Open loads the guard and attaches the exec check. Nothing is checked
// until an agent's cgroup is given a list (SetAgent).
func Open() (*Guard, error) {
	if err := Available(); err != nil {
		return nil, err
	}
	_ = rlimit.RemoveMemlock()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("exec guard: %w", err)
	}
	g := &Guard{out: make(chan Refusal, 256), slots: map[uint32]map[Ident]bool{}}
	if err := spec.LoadAndAssign(&g.objs, nil); err != nil {
		return nil, fmt.Errorf("exec guard: load: %w", err)
	}
	// Refusals name processes as this daemon sees them.
	var ns unix.Stat_t
	if unix.Stat("/proc/self/ns/pid", &ns) == nil {
		_ = g.objs.Reporter.Put(uint32(0), pidNS{Dev: ns.Dev, Ino: ns.Ino})
	}
	if g.exec, err = link.AttachLSM(link.LSMOptions{Program: g.objs.ExecCheck}); err != nil {
		g.closeObjs()
		return nil, fmt.Errorf("exec guard: attach: %w", err)
	}
	if g.rd, err = ringbuf.NewReader(g.objs.Refusals); err != nil {
		g.exec.Close()
		g.closeObjs()
		return nil, fmt.Errorf("exec guard: %w", err)
	}
	go g.read()
	return g, nil
}

func (g *Guard) closeObjs() {
	for _, c := range []interface{ Close() error }{g.objs.ExecCheck, g.objs.LearnOpen, g.objs.Agents, g.objs.Allowed,
		g.objs.Refusals, g.objs.Learner, g.objs.Learned, g.objs.Reporter, g.objs.Lost} {
		if c != nil {
			_ = c.Close()
		}
	}
}

// Close detaches the check: nothing is refused after it.
func (g *Guard) Close() error {
	err := g.exec.Close()
	_ = g.rd.Close()
	g.closeObjs()
	return err
}

// Refusals delivers what the check refused or would have.
func (g *Guard) Refusals() <-chan Refusal { return g.out }

// Lost counts refusals the kernel could not report (full buffer).
func (g *Guard) Lost() uint64 {
	var n uint64
	_ = g.objs.Lost.Lookup(uint32(0), &n)
	return n
}

// Identify learns how the kernel identifies each file: it opens them from
// one thread while the learn hook is attached. A path that cannot be opened
// is left out, with its error.
func (g *Guard) Identify(paths []string) (map[string]Ident, map[string]error) {
	g.learn.Lock()
	defer g.learn.Unlock()
	ids, errs := map[string]Ident{}, map[string]error{}
	if len(paths) == 0 {
		return ids, errs
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	l, err := link.AttachLSM(link.LSMOptions{Program: g.objs.LearnOpen})
	if err != nil {
		for _, p := range paths {
			errs[p] = fmt.Errorf("learn: %w", err)
		}
		return ids, errs
	}
	defer l.Close()
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &ns); err != nil {
		for _, p := range paths {
			errs[p] = fmt.Errorf("learn: %w", err)
		}
		return ids, errs
	}
	if err := g.objs.Learner.Put(uint32(0), learnerID{NsDev: ns.Dev, NsIno: ns.Ino, TID: uint32(unix.Gettid())}); err != nil {
		for _, p := range paths {
			errs[p] = fmt.Errorf("learn: %w", err)
		}
		return ids, errs
	}
	defer g.objs.Learner.Put(uint32(0), learnerID{})
	for _, p := range paths {
		if err := g.objs.Learned.Put(uint32(0), Ident{}); err != nil {
			errs[p] = err
			continue
		}
		fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
		if err != nil {
			errs[p] = err
			continue
		}
		var st unix.Stat_t
		statErr := unix.Fstat(fd, &st)
		_ = unix.Close(fd)
		if statErr != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			errs[p] = errors.New("not a regular file")
			continue
		}
		var id Ident
		if err := g.objs.Learned.Lookup(uint32(0), &id); err != nil || id.Ino == 0 {
			errs[p] = errors.New("the kernel did not report the file")
			continue
		}
		ids[p] = id
	}
	return ids, errs
}

// SetAllowed makes a list allow exactly these files.
func (g *Guard) SetAllowed(slot uint32, ids []Ident) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	want := map[Ident]bool{}
	for _, id := range ids {
		want[id] = true
	}
	have := g.slots[slot]
	var errs []error
	for id := range want {
		if !have[id] {
			if err := g.objs.Allowed.Put(key(slot, id), uint8(1)); err != nil {
				errs = append(errs, err)
				delete(want, id)
			}
		}
	}
	for id := range have {
		if !want[id] {
			_ = g.objs.Allowed.Delete(key(slot, id))
		}
	}
	g.slots[slot] = want
	return errors.Join(errs...)
}

// DropList forgets a list.
func (g *Guard) DropList(slot uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id := range g.slots[slot] {
		_ = g.objs.Allowed.Delete(key(slot, id))
	}
	delete(g.slots, slot)
}

func key(slot uint32, id Ident) progKey {
	return progKey{Slot: slot, Gen: id.Gen, Dev: id.Dev, Ino: id.Ino}
}

// SetAgent checks execs in a cgroup against a list.
func (g *Guard) SetAgent(cgroup uint64, slot uint32, mode Mode) error {
	return g.objs.Agents.Put(cgroup, agentVal{Slot: slot, Mode: uint32(mode)})
}

// RemoveAgent stops checking a cgroup.
func (g *Guard) RemoveAgent(cgroup uint64) { _ = g.objs.Agents.Delete(cgroup) }

// CgroupID is the id the kernel reports for a cgroup v2 folder (its inode).
func CgroupID(dir string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}

func (g *Guard) read() {
	defer close(g.out)
	for {
		rec, err := g.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		var r rawRefusal
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &r); err != nil {
			continue
		}
		g.out <- Refusal{Time: time.Now(), Cgroup: r.Cgroup, Slot: r.Slot, Mode: Mode(r.Mode), PID: int(r.PID), PPID: int(r.PPID),
			Ident: r.Ident, Comm: cstr(r.Comm[:]), Path: cstr(r.Path[:])}
	}
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
