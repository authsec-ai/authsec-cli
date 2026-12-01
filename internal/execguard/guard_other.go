//go:build !linux

package execguard

import "fmt"

// Available: the guard is a Linux BPF LSM program.
func Available() error { return fmt.Errorf("%w: Linux only", ErrUnavailable) }

// Guard is not available here.
type Guard struct{}

// Open always fails here.
func Open() (*Guard, error) { return nil, Available() }

func (g *Guard) Close() error                        { return nil }
func (g *Guard) Refusals() <-chan Refusal            { return nil }
func (g *Guard) Lost() uint64                        { return 0 }
func (g *Guard) SetAllowed(uint32, []Ident) error    { return Available() }
func (g *Guard) DropList(uint32)                     {}
func (g *Guard) SetAgent(uint64, uint32, Mode) error { return Available() }
func (g *Guard) RemoveAgent(uint64)                  {}
func (g *Guard) Identify(paths []string) (map[string]Ident, map[string]error) {
	errs := map[string]error{}
	for _, p := range paths {
		errs[p] = Available()
	}
	return map[string]Ident{}, errs
}

// CgroupID is Linux only.
func CgroupID(string) (uint64, error) { return 0, Available() }
