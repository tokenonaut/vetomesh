package observation

import (
	"context"
	"errors"
	"net"
	"time"
	"unicode/utf8"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/sensorproof"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protowire"
)

const serverPolicyListMethod = "/tetragon.FineGuidanceSensors/ListTracingPolicies"
const maxPolicyListBytes = 64 << 10

var errPolicyListWire = errors.New("invalid enrolled Tetragon v1.8.0 policy list")

// WorkerPolicyReader resolves the reader from protected broker and worker
// enrollment. Both roles must name the same original inode and daemon image.
func (c BrokerSensorIdentity) WorkerPolicyReader(e tetragon.Enrollment, tenant, cluster string) (tetragon.WorkerPolicyReader, error) {
	p := e.WorkerSensor
	if e.Worker == nil || !p.Valid() || !c.Valid(e, tenant, cluster) ||
		p.ExecutableDigest != c.ExecutableDigest || p.SocketDevice != c.SocketDevice || p.SocketInode != c.SocketInode {
		return nil, errScope
	}
	enrolled := registrySensorEnrollment{
		PodName: e.SensorPodName, PodUID: e.SensorPodUID, ContainerID: e.SensorContainerID,
		ExecutableDigest: p.ExecutableDigest, SocketDevice: p.SocketDevice, SocketInode: p.SocketInode,
	}
	return func(ctx context.Context) ([]tetragon.SensorPolicy, error) {
		return readEnrolledWorkerPolicies(ctx, enrolled, sensorSocket, sensorSocketCurrent, sensorProcessCurrent, workerSensorVerifier(enrolled))
	}, nil
}

func workerSensorVerifier(e registrySensorEnrollment) sensorExecVerifier {
	pin := sensorproof.SensorPin{
		ContainerID: e.ContainerID, ExecutableDigest: e.ExecutableDigest,
		SocketDevice: e.SocketDevice, SocketInode: e.SocketInode,
	}
	return func(ctx context.Context, conn *net.UnixConn) error {
		return sensorproof.Verify(ctx, conn, pin)
	}
}

func localWorkerSensorVersion(ctx context.Context, e registrySensorEnrollment) (*sensorProof, error) {
	return openSensorVersionVerified(ctx, e, sensorSocket, sensorSocketCurrent, sensorProcessCurrent, workerSensorVerifier(e))
}

func readDaemonPolicies(ctx context.Context, c net.Conn) ([]tetragon.SensorPolicy, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	client, err := singleSensorClient(c)
	if err != nil {
		return nil, nil, err
	}
	var list []tetragon.SensorPolicy
	if err := client.Invoke(ctx, serverPolicyListMethod, struct{}{}, &list, grpc.ForceCodec(policyWire{}),
		grpc.MaxCallRecvMsgSize(maxPolicyListBytes), grpc.MaxCallSendMsgSize(16)); err != nil {
		client.Close()
		return nil, nil, err
	}
	return list, func() { client.Close() }, nil
}

// The v1.8.0 request uses an empty domain to include every owner in the read.
// The response projection follows the pinned sensors.proto wire definition.
// Known non-authoritative counters and hook metadata do not enter the result.
type policyWire struct{}

func (policyWire) Name() string                  { return "proto" }
func (policyWire) Marshal(v any) ([]byte, error) { return versionWire{}.Marshal(v) }
func (policyWire) Unmarshal(b []byte, dst any) error {
	out, ok := dst.(*[]tetragon.SensorPolicy)
	if !ok || len(b) > maxPolicyListBytes {
		return errPolicyListWire
	}
	var list []tetragon.SensorPolicy
	for len(b) > 0 {
		if b[0] != 0x0a || len(list) == 8 {
			return errPolicyListWire
		}
		row, n := protowire.ConsumeBytes(b[1:])
		if n < 0 {
			return errPolicyListWire
		}
		p, err := parseSensorPolicy(row)
		if err != nil {
			return err
		}
		list = append(list, p)
		b = b[n+1:]
	}
	*out = list
	return nil
}

func parseSensorPolicy(b []byte) (tetragon.SensorPolicy, error) {
	var p tetragon.SensorPolicy
	var seen uint16
	for len(b) > 0 {
		field, wire, n := protowire.ConsumeTag(b)
		if n != 1 || field < 1 || field > 14 {
			return tetragon.SensorPolicy{}, errPolicyListWire
		}
		mask := uint16(1) << uint(field)
		if seen&mask != 0 && field != 5 && field != 14 {
			return tetragon.SensorPolicy{}, errPolicyListWire
		}
		seen |= mask
		b = b[n:]
		switch field {
		case 1, 6, 7, 9, 10, 11:
			v, consumed := protowire.ConsumeVarint(b)
			if wire != protowire.VarintType || consumed < 0 || !readPolicyEnum(&p, field, v) {
				return tetragon.SensorPolicy{}, errPolicyListWire
			}
			b = b[consumed:]
		default:
			v, consumed := protowire.ConsumeBytes(b)
			if wire != protowire.BytesType || consumed < 0 {
				return tetragon.SensorPolicy{}, errPolicyListWire
			}
			if !readPolicyBytes(&p, field, v) {
				return tetragon.SensorPolicy{}, errPolicyListWire
			}
			b = b[consumed:]
		}
	}
	if p.Name == "" || p.Domain == "" {
		return tetragon.SensorPolicy{}, errPolicyListWire
	}
	return p, nil
}

func readPolicyEnum(p *tetragon.SensorPolicy, field protowire.Number, v uint64) bool {
	switch field {
	case 6:
		return v <= 1
	case 9:
		names := [...]string{"TP_STATE_UNKNOWN", "TP_STATE_ENABLED", "TP_STATE_DISABLED", "TP_STATE_LOAD_ERROR", "TP_STATE_ERROR",
			"TP_STATE_LOADING", "TP_STATE_UNLOADING", "TP_STATE_SKIPPED", "TP_STATE_PARTIALLY_ENABLED"}
		if v >= uint64(len(names)) {
			return false
		}
		p.State = names[v]
	case 11:
		names := [...]string{"TP_MODE_UNKNOWN", "TP_MODE_ENFORCE", "TP_MODE_MONITOR", "TP_MODE_MONITOR_ONLY"}
		if v >= uint64(len(names)) {
			return false
		}
		p.Mode = names[v]
	}
	return true
}

func readPolicyBytes(p *tetragon.SensorPolicy, field protowire.Number, v []byte) bool {
	if field == 12 || field == 14 {
		// Stats and hook status are opaque to ownership. Reject malformed
		// framing, including deprecated protobuf groups.
		for len(v) > 0 {
			num, wire, n := protowire.ConsumeTag(v)
			if n < 0 || wire == protowire.StartGroupType || wire == protowire.EndGroupType {
				return false
			}
			m := protowire.ConsumeFieldValue(num, wire, v[n:])
			if m < 0 {
				return false
			}
			v = v[n+m:]
		}
		return true
	}
	if len(v) > 4096 || !utf8.Valid(v) {
		return false
	}
	switch field {
	case 2:
		p.Name = string(v)
	case 3:
		p.Namespace = string(v)
	case 5:
		if len(p.Sensors) == 8 {
			return false
		}
		p.Sensors = append(p.Sensors, string(v))
	case 8:
		p.Error = string(v)
	case 13:
		p.Domain = string(v)
	}
	return true
}
