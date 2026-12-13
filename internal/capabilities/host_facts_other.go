//go:build !linux

package capabilities

import "time"

// LocalHostFacts reports that the Linux kernel interfaces are unavailable.
func LocalHostFacts() HostFacts {
	now := time.Now().UTC()
	h := HostFacts{Scope: "LOCAL_HOST_FACTS", StartedAt: now, FinishedAt: now}
	h.reject("PLATFORM_UNAVAILABLE")
	return h
}
