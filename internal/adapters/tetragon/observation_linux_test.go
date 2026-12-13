package tetragon

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func sampleEnrollment() Enrollment {
	return Enrollment{Owner: strings.Repeat("a", 32), NodeUID: "10000000-0000-4000-8000-000000000001", BootID: "20000000-0000-4000-8000-000000000001", PodUID: "30000000-0000-4000-8000-000000000001", ContainerID: "containerd://" + strings.Repeat("b", 64), SensorPodName: "tetragon-example", SensorPodUID: "40000000-0000-4000-8000-000000000001", SensorContainerID: "containerd://" + strings.Repeat("c", 64), TetraSHA256: tetraDigest}
}

func TestInspectRequiresTheEnrolledResourceAndEnabledSensor(t *testing.T) {
	const uid = "51000000-0000-4000-8000-000000000001"
	e := sampleEnrollment()
	p := manifest(e)
	p.Metadata.UID = uid
	p.Metadata.ResourceVersion = "22"
	p.Metadata.Generation = 1
	o := &Observation{enrollment: e,
		checkIdentity: func(context.Context) error { return nil },
		getPolicy:     func(context.Context) (*policy, error) { return p, nil },
		readSensor:    func(context.Context, *policy) error { return nil },
	}
	got, err := o.Inspect(context.Background())
	if err != nil || got != uid {
		t.Fatalf("got %q, %v", got, err)
	}
	p.Metadata.Annotations[ownerAnnotation] = "foreign"
	if got, err := o.Inspect(context.Background()); err == nil || got != "" {
		t.Fatal("accepted foreign owner")
	}
	p.Metadata.Annotations[ownerAnnotation] = e.Owner
	o.readSensor = func(context.Context, *policy) error { return errors.New("unavailable") }
	if got, err := o.Inspect(context.Background()); err == nil || got != "" {
		t.Fatal("confirmed disconnected backend")
	}
}

func TestDeletePinsUIDAndVersionAcrossReadAndWrite(t *testing.T) {
	const uid = "51000000-0000-4000-8000-000000000001"
	e := sampleEnrollment()
	p := manifest(e)
	p.Metadata.Generation = 1
	p.Metadata.UID = uid
	p.Metadata.ResourceVersion = "19"
	writes := 0
	o := &Observation{enrollment: e, checkIdentity: func(context.Context) error { return nil },
		getPolicy:  func(context.Context) (*policy, error) { return p, nil },
		readSensor: func(context.Context, *policy) error { return nil },
		request: func(_ context.Context, method, path string, body, out any, permit func() error) (int, error) {
			writes++
			b := body.(map[string]any)["preconditions"].(map[string]string)
			if method != "DELETE" || path != policies+"/"+e.PolicyName() || b["uid"] != uid || b["resourceVersion"] != "19" {
				t.Fatalf("unguarded deletion: %v", b)
			}
			return 409, errors.New("version changed")
		}}
	if err := o.Remove(context.Background(), e.PodUID, allow); err == nil || writes != 0 {
		t.Fatal("attempted to delete a foreign replacement")
	}
	if err := o.Remove(context.Background(), uid, allow); err == nil || writes != 1 {
		t.Fatal("delete conflict treated as success")
	}
}

func TestReadbackRejectsReplacementAndChangedEnrollment(t *testing.T) {
	e := sampleEnrollment()
	p := manifest(e)
	p.Metadata.UID = "51000000-0000-4000-8000-000000000001"
	p.Metadata.Generation = 1
	p.Metadata.ResourceVersion = "10"
	checks := 0
	changed := false
	o := &Observation{enrollment: e, checkIdentity: func(context.Context) error {
		checks++
		if changed && checks == 2 {
			return errors.New("pod replaced")
		}
		return nil
	},
		getPolicy:  func(context.Context) (*policy, error) { snapshot := *p; return &snapshot, nil },
		readSensor: func(context.Context, *policy) error { p.Metadata.ResourceVersion = "11"; return nil }}
	if _, err := o.Inspect(context.Background()); err == nil {
		t.Fatal("accepted changed resource version")
	}
	o.readSensor = func(context.Context, *policy) error { return nil }
	changed = true
	checks = 0
	if _, err := o.Inspect(context.Background()); err == nil {
		t.Fatal("accepted replacement workload")
	}
}

func TestUnknownBackendOutputCannotConfirmAbsence(t *testing.T) {
	for _, bad := range []string{"", "null", "[]", `{"wrong":[]}`, `{"policies":null}`, `{"policies":[{}]}`, `{"policies":[],"unknown":true}`} {
		if err := policyState([]byte(bad), "registered", namespace, nil); err == nil {
			t.Fatalf("reported absence from %s", bad)
		}
	}
	for _, valid := range []string{"{}", `{"policies":[]}`} {
		if err := policyState([]byte(valid), "registered", namespace, nil); err != nil {
			t.Fatalf("expected empty list for %s: %v", valid, err)
		}
	}
}

func TestCreateRequiresCorroboratedAbsenceAndReturnsAPIReceipt(t *testing.T) {
	e := sampleEnrollment()
	const uid = "51000000-0000-4000-8000-000000000001"
	var current *policy
	writes := 0
	o := &Observation{enrollment: e, checkIdentity: func(context.Context) error { return nil },
		getPolicy:  func(context.Context) (*policy, error) { return current, nil },
		readSensor: func(context.Context, *policy) error { return nil },
		request: func(_ context.Context, method, path string, body, out any, permit func() error) (int, error) {
			writes++
			if method != "POST" || path != policies {
				t.Fatal("unexpected write")
			}
			p := body.(*policy)
			if p.Spec["tracepoints"].([]any)[0].(map[string]any)["event"] != "sys_enter_getpid" {
				t.Fatal("unexpected hook")
			}
			p.Metadata.UID = uid
			p.Metadata.ResourceVersion = "11"
			p.Metadata.Generation = 1
			*out.(*policy) = *p
			current = p
			return 201, nil
		}}
	got, err := o.Create(context.Background(), allow)
	if err != nil || got != uid {
		t.Fatalf("expected API UID; got %q %v", got, err)
	}
	if _, err := o.Create(context.Background(), allow); err == nil || writes != 1 {
		t.Fatal("duplicate creation")
	}
	current.Metadata.DeletionTimestamp = new(string)
	if _, err := o.Create(context.Background(), allow); err == nil || writes != 1 {
		t.Fatal("created while original resource terminating")
	}
}

func allow() error { return nil }

func TestLoadedPolicyMustCarryTheRegistrationTagAndMonitorOnlyMode(t *testing.T) {
	e := sampleEnrollment()
	p := manifest(e)
	line := `{"policies":[{"name":"` + e.PolicyName() + `","namespace":"vm37","domain":"k8s","state":"TP_STATE_ENABLED","mode":"TP_MODE_MONITOR_ONLY","sensors":["generic_tracepoint"]}]}`
	if err := policyState([]byte(line), e.PolicyName(), namespace, p); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(line, e.PolicyName(), "another-registration", 1), strings.Replace(line, "k8s", "grpc", 1), strings.Replace(line, "TP_MODE_MONITOR_ONLY", "TP_MODE_ENFORCE", 1), strings.Replace(line, "TP_STATE_ENABLED", "TP_STATE_PARTIALLY_ENABLED", 1)} {
		if err := policyState([]byte(bad), e.PolicyName(), namespace, p); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	if err := policyState([]byte(line), e.PolicyName(), namespace, nil); err == nil {
		t.Fatal("confirmed absence of still-loaded backend")
	}
}
