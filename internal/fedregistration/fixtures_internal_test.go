package fedregistration

import (
	"time"
)

// fixedTestClock is a federation.Clock that always reads now.
type fixedTestClock struct{ now time.Time }

func (c fixedTestClock) Now() time.Time { return c.now }
