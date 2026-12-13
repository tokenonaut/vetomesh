package observation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWorkerProfileStatementBindsWorkerSnapshotAndSigningDomain(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := "sha256:" + strings.Repeat("a", 64)
	var subject profileSubject
	// Use a literal enrollment to exercise decoding of the signed scope.
	if err := json.Unmarshal([]byte(`{"WorkerSnapshot":"`+snapshot+`"}`), &subject); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	body, err := json.Marshal(profileStatement[platformMeasurement]{
		Subject: subject, ObservedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Second),
		Measurement: platformMeasurement{Provider: "worker-fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		domain string
		want   bool
	}{
		{"vetomesh/enrolled-worker-observe-evidence/v1/platform\n", true},
		{"vetomesh/vm37-observe-evidence/v1/platform\n", false},
	} {
		raw, err := json.Marshal(profileEnvelope{body, ed25519.Sign(key, append([]byte(tc.domain), body...))})
		if err != nil {
			t.Fatal(err)
		}
		pin := profileSourcePin{pub, profileDigest(raw), now.Add(-time.Minute), now.Add(time.Minute)}
		got, _, ok := verifyProfileStatement[platformMeasurement]("platform", raw, pin, subject, now, now)
		if ok != tc.want || ok && got.Provider != "worker-fixture" {
			t.Errorf("domain %q produced (%+v, %v)", tc.domain, got, ok)
		}
		other := subject
		other.WorkerSnapshot = "sha256:" + strings.Repeat("b", 64)
		if _, _, accepted := verifyProfileStatement[platformMeasurement]("platform", raw, pin, other, now, now); accepted {
			t.Error("worker statement accepted for a replacement worker snapshot")
		}
	}
}
