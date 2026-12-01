//go:build !linux

package enforce

import "os"

// changeTime: the exec guard is Linux only.
func changeTime(os.FileInfo) int64 { return 0 }
