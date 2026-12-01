//go:build linux

package enforce

import (
	"os"
	"syscall"
)

// changeTime is a file's inode change time (ctime), which every write,
// rename or new file sets.
func changeTime(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ctim.Nano()
	}
	return 0
}
