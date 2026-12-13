package collector

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

type receiptTestStore struct {
	entered, release chan struct{}
}

func (s receiptTestStore) Read(string) (telemetry.Envelope, telemetry.CommitProof, error) {
	s.entered <- struct{}{}
	<-s.release
	return telemetry.Envelope{}, telemetry.CommitProof{}, os.ErrNotExist
}

func (s receiptTestStore) Commit(_ context.Context, e telemetry.Envelope) (telemetry.CommitProof, error) {
	return telemetry.CommitProof{EventID: e.ID(), Digest: e.Digest(), Boundary: telemetry.FinalDestinationCommit,
		BoundaryID: "sink", AckID: "sink-ack", CommittedAt: time.Now().UTC()}, nil
}

func TestReceiptReaderBoundsWaitersSeparatelyFromIngest(t *testing.T) {
	store := receiptTestStore{entered: make(chan struct{}, receiptReadLimit), release: make(chan struct{})}
	var workers sync.WaitGroup
	defer func() {
		close(store.release)
		workers.Wait()
	}()
	c, err := telemetry.NewCollector(store, telemetry.FinalDestinationCommit, "sink")
	if err != nil {
		t.Fatal(err)
	}
	stream := telemetry.Stream{TenantID: "tenant", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 1}
	producer, reader := receiptTestLeaf("producer"), receiptTestLeaf("reader")
	producers := []Enrollment{{LeafSHA256: fmt.Sprintf("%x", sha256.Sum256(producer.Raw)), Stream: stream}}
	enroll := ReceiptEnrollment{LeafSHA256: fmt.Sprintf("%x", sha256.Sum256(reader.Raw)), DestinationID: "sink", Stream: stream}
	for _, invalid := range [][]ReceiptEnrollment{
		nil,
		{enroll, enroll},
		{{LeafSHA256: producers[0].LeafSHA256, DestinationID: "sink", Stream: stream}},
		{{LeafSHA256: enroll.LeafSHA256, DestinationID: "different", Stream: stream}},
	} {
		if _, err := NewReceiverWithReadback(c, producers, store, "sink", invalid); err == nil {
			t.Fatalf("accepted invalid or overlapping reader enrollment: %+v", invalid)
		}
	}
	h, err := NewReceiverWithReadback(c, producers, store, "sink", []ReceiptEnrollment{enroll})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, cert *x509.Certificate) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert},
			VerifiedChains: [][]*x509.Certificate{{cert}}}
		return r
	}
	const key = "tenant/cluster/node/boot/agent/1/1"
	for range receiptReadLimit {
		workers.Go(func() {
			h.ServeHTTP(httptest.NewRecorder(), request("GET", "/v1/receipts/"+key, "", reader))
		})
		select {
		case <-store.entered:
		case <-time.After(time.Second):
			t.Fatal("enrolled read did not reach the store")
		}
	}
	excess := make(chan *httptest.ResponseRecorder, 1)
	workers.Go(func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request("GET", "/v1/receipts/"+key, "", reader))
		excess <- w
	})
	select {
	case waiting := <-excess:
		if waiting.Code != http.StatusServiceUnavailable || waiting.Body.Len() != 0 {
			t.Fatalf("extra read was queued or disclosed data: %+v", waiting)
		}
	case <-time.After(time.Second):
		t.Fatal("extra read waited on storage")
	}
	post := request("POST", "/v1/events/"+key, "approved content", producer)
	post.Header.Set("X-VetoMesh-Fact", "MATCHED")
	post.Header.Set("Content-Type", "application/octet-stream")
	ingest := httptest.NewRecorder()
	h.ServeHTTP(ingest, post)
	if ingest.Code != http.StatusOK {
		t.Fatalf("a saturated receipt queue blocked ingestion: %+v", ingest)
	}
}

func receiptTestLeaf(name string) *x509.Certificate {
	now := time.Now()
	return &x509.Certificate{Raw: []byte(name), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
}
