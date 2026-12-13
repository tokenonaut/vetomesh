package observation

import "time"

type ComponentSourceGuard struct{ clockTicks uint64 }

// RunningComponentSample adds the timing needed for a successor comparison
// to one authenticated local observation.
type RunningComponentSample struct {
	Result           RunningComponentResult
	PodName          string
	RuntimeStartedAt time.Time
	AcquiredAt       time.Time
	StartLowerBootNS int64
}

// RunningComponentExit observes readiness of the exact retained original pidfd.
type RunningComponentExit struct {
	AcquiredAt  time.Time
	UpperBootNS int64
}
