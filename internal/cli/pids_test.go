package cli

import (
	"testing"

	"github.com/authsec-ai/authsec-cli/internal/access"
)

// The access table lists every pid only when there are few: an agent that
// starts a process per task had thousands on one line.
func TestPidsText(t *testing.T) {
	many := make([]int, 3000)
	for i := range many {
		many[i] = 1000 + i
	}
	for _, c := range []struct {
		s    access.Summary
		want string
	}{
		{access.Summary{PIDs: []int{10, 99}}, "pids [10 99]"},
		{access.Summary{PIDs: many}, "3000 instances (--json for all)"},
		{access.Summary{PIDs: many, RunningPIDs: []int{27600, 27734}}, "3000 instances, running pids [27600 27734] (--json for all)"},
		{access.Summary{PIDs: many, RunningPIDs: many[:10]}, "3000 instances, running pids [1000 1001 1002 1003 1004 1005 1006 1007] … 2 more (--json for all)"},
	} {
		if got := pidsText(c.s); got != c.want {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}
}
