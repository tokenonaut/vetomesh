package exporters

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

type collectorReceipt struct {
	EventID      string             `json:"eventID"`
	Fact         string             `json:"fact"`
	NativeSHA256 string             `json:"nativeSHA256"`
	Digest       string             `json:"digest"`
	Boundary     telemetry.Boundary `json:"boundary"`
	BoundaryID   string             `json:"boundaryID"`
	AckID        string             `json:"ackID"`
	CommittedAt  time.Time          `json:"committedAt"`
}

type collectorProducer struct {
	Stream collectorStream `json:"stream"`
	Format string          `json:"format"`
}

type collectorStream struct {
	telemetry.Stream
	Epoch string `json:"Epoch"`
}

type collectorEvidence struct {
	DestinationProfileID string                 `json:"destinationProfileID"`
	NativeEventID        string                 `json:"nativeEventID"`
	SourceFact           telemetry.ObservedFact `json:"sourceFact"`
	Producer             collectorProducer      `json:"producer"`
	Receipt              collectorReceipt       `json:"receipt"`
}

func decodeCollectorNative(e telemetry.Envelope, source telemetry.Observation, encoding string) (*pb.NativeEnvelope, error) {
	event, err := decodeNative(source.Native, encoding)
	if err != nil {
		return nil, errors.New("invalid enrolled NativeEnvelope")
	}
	node, stream := event.GetNode(), source.Stream
	process := event.GetProcess().GetIdentity()
	if event.GetSchemaVersion() != "v1alpha1" || event.GetTenantId() != stream.TenantID ||
		node.GetClusterUid() != stream.ClusterUID || node.GetNodeUid() != stream.NodeUID || node.GetBootId() != stream.BootID ||
		event.GetAgentInstanceId() != stream.AgentInstanceID || event.GetSequence() != source.Sequence || event.GetEventId() != e.ID() ||
		event.GetEvidence().GetObservedFact().String() != string(source.Fact) ||
		process.GetHostPid() != source.Process.HostPID || process.GetStartTimeNs() != source.Process.StartTimeNS ||
		(process != nil) != (source.Process.HostPID != 0) {
		return nil, errors.New("NativeEnvelope disagrees with the committed collector observation")
	}
	return event, nil
}

// CollectorNative returns the exact bytes after checking the enrolled native schema and origin.
func CollectorNative(e telemetry.Envelope, encoding string, wantDigest string) ([]byte, error) {
	source := e.Source()
	if Reference(source.Native, encoding).Digest != wantDigest {
		return nil, errors.New("native reference digest mismatch")
	}
	if _, err := decodeCollectorNative(e, source, encoding); err != nil {
		return nil, err
	}
	return source.Native, nil
}

// MapCollectorNormalized keeps the received store proof separate from source evidence.
func MapCollectorNormalized(profile, destination, format, encoding string, e telemetry.Envelope, proof telemetry.CommitProof) ([]byte, error) {
	if proof.EventID != e.ID() || proof.Digest != e.Digest() || proof.Boundary != telemetry.FinalDestinationCommit ||
		proof.BoundaryID == "" || proof.AckID == "" || proof.CommittedAt.IsZero() {
		return nil, telemetry.ErrBadCommitProof
	}
	source := e.Source()
	event, err := decodeCollectorNative(e, source, encoding)
	if err != nil {
		return nil, err
	}
	ref := Reference(source.Native, encoding)
	projection := projectNative(event, profile, ref)
	projection.Collector = &collectorEvidence{
		DestinationProfileID: destination, NativeEventID: event.GetEventId(), SourceFact: source.Fact,
		Producer: collectorProducer{Stream: collectorStream{Stream: source.Stream, Epoch: strconv.FormatUint(source.Stream.Epoch, 10)}, Format: format},
		Receipt: collectorReceipt{EventID: proof.EventID, Fact: telemetry.ReceivedDurably, NativeSHA256: strings.TrimPrefix(ref.Digest, "sha256:"),
			Digest: hex.EncodeToString(proof.Digest[:]), Boundary: proof.Boundary, BoundaryID: proof.BoundaryID,
			AckID: proof.AckID, CommittedAt: proof.CommittedAt},
	}
	return mapNormalized(event, projection)
}
