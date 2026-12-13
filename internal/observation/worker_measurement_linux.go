package observation

import (
	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	kjson "sigs.k8s.io/json"
)

const workerMeasurementFile = "worker-capability-measurement.json"

// Only fields needed for acquisition belong in the shared worker input.
// The Kubernetes bearer is scoped to the existing named reads.
type workerCapabilityMeasurement struct {
	Version, ServerLeafDigest string
	WorkerEnrollment          *tetragon.Enrollment
	WorkerCRI                 *workerCRIEnrollment
	Peer                      BindingReaderEnrollment
	PodUID, ContainerID       string
	IntentRevision            uint64
	Pin                       ReleasePin
	Kubernetes                *registryAPIEnrollment
	SensorReader              *sensorReaderEnrollment
}

func readWorkerMeasurement(readConfig func(string) ([]byte, error)) (workerCapabilityMeasurement, string, error) {
	raw, err := readConfig(workerMeasurementFile)
	if err != nil {
		return workerCapabilityMeasurement{}, "", errScope
	}
	var m workerCapabilityMeasurement
	issues, err := kjson.UnmarshalStrict(raw, &m)
	if err != nil || len(issues) != 0 || m.Version != "v1alpha1" || m.WorkerEnrollment == nil {
		return workerCapabilityMeasurement{}, "", errScope
	}
	return m, profileDigest(raw), nil
}

func (m workerCapabilityMeasurement) apply(c producerConfig) producerConfig {
	c.WorkerEnrollment, c.WorkerCRI, c.Peer = m.WorkerEnrollment, m.WorkerCRI, m.Peer
	c.PodUID, c.ContainerID, c.IntentRevision, c.Pin = m.PodUID, m.ContainerID, m.IntentRevision, m.Pin
	c.Kubernetes, c.SensorReader = m.Kubernetes, m.SensorReader
	return c
}

func (c producerConfig) loadWorkerMeasurement(kind string, readConfig func(string) ([]byte, error)) (producerConfig, error) {
	if kind != "VMC1" || !capabilityDigest.MatchString(c.WorkerMeasurementDigest) || c.Profile == nil ||
		c.WorkerEnrollment != nil || c.WorkerCRI != nil || c.K3sDigest != "" || c.Peer != (BindingReaderEnrollment{}) ||
		c.PodUID != "" || c.ContainerID != "" || c.IntentRevision != 0 || c.Pin != (ReleasePin{}) || c.Kubernetes != nil || c.SensorReader != nil {
		return producerConfig{}, errScope
	}
	m, pin, err := readWorkerMeasurement(readConfig)
	if err != nil || pin != c.WorkerMeasurementDigest || m.ServerLeafDigest != c.ServerLeafDigest ||
		c.Profile.Profile != workerObserveProfile || c.Profile.Owner != m.WorkerEnrollment.Owner {
		return producerConfig{}, errScope
	}
	return m.apply(c), nil
}

func workerMeasurementCurrent(readConfig func(string) ([]byte, error), expected string) bool {
	raw, err := readConfig(workerMeasurementFile)
	return err == nil && profileDigest(raw) == expected
}
