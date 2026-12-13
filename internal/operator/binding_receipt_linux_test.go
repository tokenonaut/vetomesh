//go:build linux

package operator

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestBindingReceiptPinsOneConcurrentUID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	open := func() *bindingStateDir {
		t.Helper()
		state, err := openBindingState(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(state.close)
		return state
	}
	type result struct {
		receipt bindingReceipt
		kind    bindingReceiptKind
		err     error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for _, candidate := range []bindingReceipt{{"binding-a", bindingObserved}, {"binding-b", bindingAcknowledged}} {
		state := open()
		go func() {
			<-start
			kind, err := state.confirmReceipt("decision", candidate, true)
			results <- result{candidate, kind, err}
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || loser.err == nil || winner.kind != winner.receipt.Kind {
		t.Fatalf("expected one durable receipt, got %+v and %+v", winner, loser)
	}
	state := open()
	if kind, err := state.confirmReceipt("decision", winner.receipt, false); err != nil || kind != winner.kind {
		t.Fatalf("reopened receipt changed UID or provenance: %s %v", kind, err)
	}
	if _, err := state.confirmReceipt("decision", loser.receipt, true); !errors.Is(err, ErrBindingWriteUnknown) {
		t.Fatalf("second UID passed the durable pin: %v", err)
	}
	if err := state.create("interrupted.uid", "\n{\"uid\":\"binding-a\""); err != nil {
		t.Fatal(err)
	}
	if _, err := state.confirmReceipt("interrupted", winner.receipt, true); !errors.Is(err, ErrBindingWriteUnknown) {
		t.Fatalf("torn receipt was treated as a fresh decision: %v", err)
	}
}

func TestBindingReplayRequiresFileAndDirectorySync(t *testing.T) {
	const key = "decision"
	const marker = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		name, want string
		paths      []string
		canPin     bool
		attempt    bool
	}{
		{name: "legacy receipt read", want: string(bindingAcknowledged), paths: []string{key + ".uid", "."}},
		{name: "receipt after exclusive create collision", want: string(bindingObserved), paths: []string{key + ".uid", "."}, canPin: true},
		{name: "replay of existing reservation", want: "REPLAYED", paths: []string{key, ".", key + ".uid", "."}, attempt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Run once for success and once for a failure at each sync boundary.
			for failAt := -1; failAt < len(tc.paths); failAt++ {
				path := filepath.Join(t.TempDir(), "state")
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				receipt := "binding-a"
				if tc.canPin {
					receipt = "\n" + `{"uid":"binding-a","kind":"CONFIRMED"}`
				}
				// These files are visible to readers before any creator fsyncs.
				if err := os.WriteFile(filepath.Join(path, key+".uid"), []byte(receipt), 0600); err != nil {
					t.Fatal(err)
				}
				if tc.attempt {
					if err := os.WriteFile(filepath.Join(path, key), []byte(bindingReservationV2+marker), 0600); err != nil {
						t.Fatal(err)
					}
				}
				state, err := openBindingState(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(state.close)
				type pendingSync struct {
					file    *os.File
					release chan error
				}
				pending := make(chan pendingSync)
				state.syncFile = func(file *os.File) error {
					step := pendingSync{file, make(chan error, 1)}
					select {
					case pending <- step:
					case <-t.Context().Done():
						return t.Context().Err()
					}
					select {
					case err := <-step.release:
						if err != nil {
							return err
						}
					case <-t.Context().Done():
						return t.Context().Err()
					}
					return file.Sync()
				}
				type result struct {
					value string
					err   error
				}
				done := make(chan result, 1)
				go func() {
					if tc.attempt {
						b := api.MitigationBinding{ObjectMeta: metav1.ObjectMeta{UID: "binding-a"},
							Spec: api.MitigationBindingSpec{RequiredEffect: domain.Observe, AdaptationScope: domain.NodeRuntime}}
						value, err := priorBindingAttempt(state, key, marker, &b, b, bindingRevision{State: Absent})
						done <- result{value, err}
						return
					}
					kind, err := state.confirmReceipt(key, bindingReceipt{"binding-a", bindingObserved}, tc.canPin)
					done <- result{string(kind), err}
				}()
				syncFailure := errors.New("injected state sync failure")
				for i, name := range tc.paths {
					select {
					case step := <-pending:
						want, wantErr := os.Stat(filepath.Join(path, name))
						got, gotErr := step.file.Stat()
						if wantErr != nil || gotErr != nil || !os.SameFile(want, got) {
							t.Fatalf("sync %d must cover the validated %s descriptor, got %s (%v, %v)", i, name, step.file.Name(), wantErr, gotErr)
						}
						select {
						case got := <-done:
							t.Fatalf("returned before %s sync completed: %+v", name, got)
						default:
						}
						if i == failAt {
							step.release <- syncFailure
						} else {
							step.release <- nil
						}
					case got := <-done:
						t.Fatalf("returned without syncing %s: %+v", name, got)
					case <-time.After(5 * time.Second):
						t.Fatalf("timed out waiting for %s sync", name)
					}
					if i == failAt {
						break
					}
				}
				select {
				case got := <-done:
					if failAt < 0 && (got.err != nil || got.value != tc.want) {
						t.Fatalf("expected successful durable result %s, got %+v", tc.want, got)
					}
					if failAt >= 0 && (!errors.Is(got.err, syncFailure) || got.value != "") {
						t.Fatalf("sync failure at %s returned a favorable outcome: %+v", tc.paths[failAt], got)
					}
				case step := <-pending:
					t.Fatalf("unexpected sync after completed checks: %s", step.file.Name())
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for outcome")
				}
			}
		})
	}
}
