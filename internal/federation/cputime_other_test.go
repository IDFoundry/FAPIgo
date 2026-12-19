//go:build !unix

package federation

import (
	"testing"
	"time"
)

// cpuStart is what cpuTime counts from.
var cpuStart = time.Now()

// cpuTime stands in for the CPU time this process has used where
// getrusage isn't available, with the time elapsed since it started,
// which also counts time other processes have the CPU.
func cpuTime(*testing.T) time.Duration {
	return time.Since(cpuStart)
}
