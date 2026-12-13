package observation

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/tokenonaut/vetomesh/internal/nodeinstall"
)

// WorkerSubjectMeasurement is an unsigned input for the independent source
// owners. Unknown results omit both original objects and their digest.
type WorkerSubjectMeasurement struct {
	Status               string          `json:"status"`
	ActivationAuthorized bool            `json:"activationAuthorized"`
	Reason               string          `json:"reason,omitempty"`
	Missing              []string        `json:"missing,omitempty"`
	Subject              json.RawMessage `json:"subject,omitempty"`
	Live                 json.RawMessage `json:"live,omitempty"`
	LiveDigest           string          `json:"liveDigest,omitempty"`
	StartedAt            *time.Time      `json:"startedAt,omitempty"`
	ObservedAt           *time.Time      `json:"observedAt,omitempty"`
	ExpiresAt            *time.Time      `json:"expiresAt,omitempty"`
}

// ReadInstalledWorkerSubject uses the installed capability view without a
// runtime challenge, evidence file, or publication connection.
func ReadInstalledWorkerSubject(ctx context.Context, roleCurrent func() bool) WorkerSubjectMeasurement {
	return readWorkerSubject(ctx, nodeinstall.Read, roleCurrent, localProbeReads(), producerConfig.sampleWorker)
}

func readWorkerSubject(ctx context.Context, readConfig func(string) ([]byte, error), roleCurrent func() bool, local probeHostReads,
	readCRI func(producerConfig, context.Context, probeHostReads) (criSample, error)) WorkerSubjectMeasurement {
	unknown := WorkerSubjectMeasurement{Status: "UNKNOWN", Reason: "WORKER_ENROLLMENT_UNAVAILABLE"}
	if roleCurrent == nil || !roleCurrent() {
		return unknown
	}
	m, expected, err := readWorkerMeasurement(readConfig)
	if err != nil {
		return unknown
	}
	c := m.apply(producerConfig{
		Version: m.Version, ServerLeafDigest: m.ServerLeafDigest,
		Profile: &installedProfile{Profile: workerObserveProfile, Owner: m.WorkerEnrollment.Owner},
	})
	start := time.Now()
	host, err := local.hostname()
	if err != nil || !c.validSubjectEnrollment(host, start.UTC()) {
		return unknown
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	sample := func() (criSample, error) { return readCRI(c, ctx, local) }
	p, err := c.observeProbe(ctx, "VMC1", start, start.Add(10*time.Second), nil, sample, nil, local)
	if err != nil {
		unknown.Reason = "WORKER_ACQUISITION_UNVERIFIED"
		return unknown
	}
	defer p.close()
	if p.sensor == nil {
		unknown.Reason = "WORKER_SENSOR_UNAVAILABLE"
		unknown.Missing = p.gap.Measurements.missing()
		return unknown
	}
	live, subject, ok := p.liveProfile(c)
	if !ok {
		unknown.Reason = "WORKER_INPUTS_INCOMPLETE"
		unknown.Missing = p.gap.Measurements.missing()
		return unknown
	}
	keep, err := p.recheckProfile(ctx, c, sample, local, true)
	if err != nil || !keep {
		unknown.Reason = "WORKER_INPUTS_CHANGED"
		return unknown
	}
	liveBytes, liveErr := json.Marshal(live)
	subjectBytes, subjectErr := json.Marshal(subject)
	if liveErr != nil || subjectErr != nil {
		unknown.Reason = "WORKER_INPUTS_INCOMPLETE"
		return unknown
	}
	if !p.sensor.current() || !workerMeasurementCurrent(readConfig, expected) || !roleCurrent() ||
		ctx.Err() != nil || !profileTime(start).Before(p.window.expiresAt) {
		unknown.Reason = "WORKER_INPUTS_NO_LONGER_CURRENT"
		return unknown
	}
	return WorkerSubjectMeasurement{
		Status: "UNSIGNED_MEASUREMENT_INPUT", Subject: subjectBytes, Live: liveBytes, LiveDigest: subject.LiveDigest,
		StartedAt: &p.window.startedAt, ObservedAt: &p.window.observedAt, ExpiresAt: &p.window.expiresAt,
		Missing: p.gap.Measurements.missing(),
	}
}

func (c producerConfig) validSubjectEnrollment(host string, now time.Time) bool {
	if c.Version != "v1alpha1" || c.WorkerEnrollment == nil || !c.validWorker(host, "capability") ||
		c.Profile == nil || c.Kubernetes == nil || c.Kubernetes.Sensor == nil || c.SensorReader == nil ||
		!c.SensorReader.BrokerIdentity || c.SensorReader.Profile != sensorReaderProfile ||
		c.SensorReader.LeafDigest != c.ServerLeafDigest || !capabilityDigest.MatchString(c.ServerLeafDigest) ||
		c.IntentRevision == 0 || !capabilityDigest.MatchString(c.Peer.LeafDigest) {
		return false
	}
	leaf, err := hex.DecodeString(c.Peer.LeafDigest[len("sha256:"):])
	if err != nil || len(leaf) != len(digest{}) {
		return false
	}
	p := c.Peer
	enrollment := runtimePeerEnrollment{
		scope:   runtimePeerScope{p.SourceID, p.TenantID, p.ClusterUID, p.NodeUID, p.BootID, p.SourceEpoch, runtimeCapabilityEvidence},
		peerURI: p.PeerURI, enrollmentID: p.EnrollmentID, endpointID: p.EndpointID,
		leafSHA256: digest(leaf), trustRevision: p.TrustRevision, expiresAt: p.ExpiresAt,
	}
	return enrollment.valid(now)
}
