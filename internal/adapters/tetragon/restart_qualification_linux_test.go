package tetragon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestObservationRestartEvidence(t *testing.T) {
	e := sampleEnrollment()
	persisted := manifest(e)
	persisted.Metadata.UID = "51000000-0000-4000-8000-000000000001"
	persisted.Metadata.ResourceVersion, persisted.Metadata.Generation = "19", 1
	row := `{"name":"` + e.PolicyName() + `","namespace":"vm37","domain":"k8s","state":"TP_STATE_ENABLED","mode":"TP_MODE_MONITOR_ONLY","sensors":["generic_tracepoint"]}`
	empty := `{"policies":[]}`
	loaded := `{"policies":[` + row + `]}`
	old := strings.Replace(row, e.PolicyName(), "prior-registration", 1)
	unavailable := errors.New("sensor not available after restart")
	for _, tt := range []struct {
		name        string
		store       *policy
		sensor      string
		sensorError error
		wantUID     string
		known       bool
	}{
		{"both absent", nil, empty, nil, "", true},
		{"both present", persisted, loaded, nil, persisted.Metadata.UID, true},
		{"store retains policy across sensor restart", persisted, empty, nil, "", false},
		{"sensor remains after store loss", nil, loaded, nil, "", false},
		{"sensor unavailable", nil, "", unavailable, "", false},
		{"prior and new registrations overlap", persisted, `{"policies":[` + old + `,` + row + `]}`, nil, "", false},
		{"duplicate registration", persisted, `{"policies":[` + row + `,` + row + `]}`, nil, "", false},
		{"another owner holds the name", persisted, strings.Replace(loaded, `"k8s"`, `"grpc"`, 1), nil, "", false},
		{"conflicting policy lists", nil, `{"policies":[` + row + `],"policies":[]}`, nil, "", false},
		{"conflicting sensor states", persisted, strings.Replace(loaded, `"state":`, `"state":"TP_STATE_LOADING","state":`, 1), nil, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, endObservation := context.WithCancel(t.Context())
			defer endObservation()
			adapter := &Observation{enrollment: e,
				checkIdentity: func(context.Context) error { return nil },
				getPolicy:     func(context.Context) (*policy, error) { return tt.store, nil },
				readSensor: func(_ context.Context, p *policy) error {
					if tt.sensorError != nil {
						return tt.sensorError
					}
					err := policyState([]byte(tt.sensor), e.PolicyName(), namespace, p)
					if errors.Is(err, errConverging) {
						// End this acquisition during the gap, before a later retry can converge.
						endObservation()
					}
					return err
				},
			}
			uid, err := adapter.Inspect(ctx)
			if (err == nil) != tt.known || uid != tt.wantUID {
				t.Fatalf("inspection returned UID %q, error %v", uid, err)
			}
		})
	}
}

func TestObservationRestartEvidenceAcceptsRecordedSensorMetadata(t *testing.T) {
	// Replay the sanitized backend row collected immediately after the vm37 create.
	file, err := os.Open("../../../docs/evidence/observation-owner.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	dec := json.NewDecoder(file)
	for {
		var event struct {
			Created struct{ Backend json.RawMessage }
		}
		if err := dec.Decode(&event); err != nil {
			t.Fatal("reading recorded sensor row", err)
		}
		if event.Created.Backend == nil {
			continue
		}
		var header struct {
			Name, ID string
			Stats    json.RawMessage
		}
		if err := json.Unmarshal(event.Created.Backend, &header); err != nil || header.Name == "" || header.ID == "" || header.Stats == nil {
			t.Fatal("recorded row is missing its additional upstream fields", err)
		}
		reply := append([]byte(`{"policies":[`), event.Created.Backend...)
		reply = append(reply, ']', '}')
		if err := policyState(reply, header.Name, namespace, manifest(sampleEnrollment())); err != nil {
			t.Fatal("rejected recorded status with additional metadata", err)
		}
		return
	}
}
