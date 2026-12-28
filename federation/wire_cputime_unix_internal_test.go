//go:build unix

package federation

import (
	"syscall"
	"testing"
	"time"
)

// cpuTime returns the CPU time, user and system, this process has used:
// a measure of the work it has done that, unlike elapsed time, doesn't
// grow while other processes have the CPU.
func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatalf("getrusage: %v", err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}
