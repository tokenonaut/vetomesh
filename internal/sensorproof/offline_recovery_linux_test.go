package sensorproof

import "testing"

func TestWorkerProofAllowsOnlyFixedServiceCgroups(t *testing.T) {
	for _, name := range []string{
		"/system.slice/vetomesh-observe-worker-broker.service",
		"/system.slice/vetomesh-observe-worker-offline-recovery.service",
	} {
		if !allowedCallerCgroup(name) {
			t.Errorf("fixed proof caller denied: %s", name)
		}
	}
	for _, name := range []string{
		"", "/", "/user.slice/vetomesh-observe-worker-offline-recovery.service",
		"/system.slice/vetomesh-observe-worker-offline-recovery@trial.service",
		"/system.slice/vetomesh-observe-worker-offline-recovery.service/children",
		"/system.slice/vetomesh-observe-worker-sensor-proof.service",
		"/system.slice/vetomesh-observe-worker-broker-init.service",
	} {
		if allowedCallerCgroup(name) {
			t.Errorf("unregistered proof caller allowed: %s", name)
		}
	}
}
