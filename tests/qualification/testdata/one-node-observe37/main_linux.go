// Command vm37-observe exercises one administrator-enrolled observation in a disposable guest.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/journal"
)

const (
	privateDir = "/opt/vm37"
	journalDir = "/var/lib/vetomesh-observe37"
	peer       = "vm37-admin"
	window     = 30 * time.Minute
)

type result struct {
	Operation      string         `json:"operation"`
	JournalState   journal.State  `json:"journalState,omitempty"`
	Generation     *domain.UInt64 `json:"generation,omitempty"`
	Deadline       *time.Time     `json:"deadline,omitempty"`
	BackendPresent *bool          `json:"backendPresent,omitempty"`
	PolicyUIDHash  string         `json:"policyUIDHash,omitempty"`
	ErrorCode      string         `json:"errorCode,omitempty"`
}

func digest(s string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(s))) }

func bindingID(owner string) (string, error) {
	b, err := hex.DecodeString(owner)
	if err != nil || len(b) != 16 || hex.EncodeToString(b) != owner {
		return "", journal.ErrInvalid
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func transaction(binding, kind string) domain.UUID {
	hash := sha256.Sum256([]byte("vm37/observation/v1\n" + binding + "\n" + kind))
	return fmt.Sprintf("%x-%x-%x-%x-%x", hash[:4], hash[4:6], hash[6:8], hash[8:10], hash[10:16])
}

func operation(binding string, kind string, snapshot domain.Digest, issued time.Time) (domain.Method, domain.OperationContext) {
	method, gen := domain.MethodUnload, domain.UInt64(1)
	if kind == "create" {
		method, gen = domain.MethodActivate, 0
	} else if kind == "stale" {
		gen = 0
	}
	plan := digest("vm37/OBSERVE/crd-owner/v1\n" + snapshot)
	intent := digest(kind + "\n" + plan + "\n" + binding)
	return method, domain.OperationContext{TransactionID: transaction(binding, kind), IdempotencyKey: "vm37-" + kind,
		RequestDigest: digest(intent + "\n" + issued.Format(time.RFC3339)), IntentDigest: &intent, PlanDigest: &plan, ExpectedGeneration: &gen,
		FencingEpoch: 1, RecoveryEpoch: 0, TargetSnapshotDigest: &snapshot, RequestedAt: domain.UtcTimestamp(issued.Format(time.RFC3339)),
		NotAfter: domain.UtcTimestamp(issued.Add(window).Format(time.RFC3339)), MaxExecutionMS: uint32(window.Milliseconds())}
}

func privateFile(name string) ([]byte, error) {
	f, err := os.OpenFile(privateDir+"/"+name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !s.Mode().IsRegular() || s.Sys().(*syscall.Stat_t).Uid != 0 || s.Mode().Perm()&0022 != 0 {
		return nil, journal.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if len(data) > 8192 {
		return nil, journal.ErrLimit
	}
	return data, err
}

// Exiting here leaves the actual journal and the backend in their interrupted states.
type interruptRemoval struct{ journal.ObservationBackend }

func (b interruptRemoval) Remove(ctx context.Context, uid string, permit func() error) error {
	if err := b.ObservationBackend.Remove(ctx, uid, permit); err != nil {
		return err
	}
	os.Exit(73)
	return nil
}

func run(ctx context.Context, name string, out *result) error {
	var kind string
	switch name {
	case "init", "inspect":
	case "create", "retry", "status-create":
		kind = "create"
	case "interrupt-unload", "recover", "status-unload":
		kind = "unload"
	case "stale":
		kind = "stale"
	default:
		return journal.ErrInvalid
	}
	host, err := os.Hostname()
	if err != nil || os.Geteuid() != 0 || host != "vm37-node" {
		return journal.ErrInvalid
	}
	st, err := os.Lstat(privateDir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return journal.ErrInvalid
	}
	data, err := privateFile("enrollment.json")
	if err != nil {
		return err
	}
	var e tetragon.Enrollment
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return journal.ErrInvalid
	}
	binding, err := bindingID(e.Owner)
	if err != nil {
		return err
	}
	if name == "inspect" {
		b, err := tetragon.NewObservation(e)
		if err != nil {
			return err
		}
		uid, err := b.Inspect(ctx)
		if err != nil {
			return err
		}
		present := uid != ""
		out.BackendPresent = &present
		if present {
			out.PolicyUIDHash = digest(uid)
		}
		return nil
	}
	if name == "init" {
		if _, err := tetragon.NewObservation(e); err != nil {
			return err
		}
		if err := os.Mkdir(journalDir, 0700); err != nil {
			return err
		}
		dir, err := os.Open("/var/lib")
		if err != nil {
			return err
		}
		defer dir.Close()
		if err := dir.Sync(); err != nil {
			return err
		}
		d, err := journal.CreateDurable(journalDir, binding, 0, 1, 0)
		if err != nil {
			return err
		}
		return d.Close()
	}
	d, err := journal.OpenDurable(journalDir, binding)
	if err != nil {
		return err
	}
	defer d.Close()
	if name == "status-create" || name == "status-unload" {
		rec, err := d.Status(transaction(binding, kind))
		if err == nil {
			out.record(rec)
		}
		return err
	}
	if name == "recover" || name == "retry" {
		if _, err := d.Status(transaction(binding, kind)); err != nil {
			return err
		}
	}
	raw, err := privateFile("granted-at")
	if err != nil {
		return err
	}
	stamp := strings.TrimSpace(string(raw))
	issued, err := time.Parse(time.RFC3339, stamp)
	if err != nil || issued.UTC().Format(time.RFC3339) != stamp {
		return journal.ErrInvalid
	}
	b, err := tetragon.NewObservation(e)
	if err != nil {
		return err
	}
	method, c := operation(binding, kind, b.SnapshotDigest(), issued)
	var backend journal.ObservationBackend = b
	if name == "interrupt-unload" {
		backend = interruptRemoval{backend}
	}
	rec, err := d.Observe(ctx, backend, peer, method, c)
	if rec.TransactionID != "" {
		out.record(rec)
	}
	return err
}

func (r *result) record(rec journal.Record) {
	r.JournalState, r.Generation, r.Deadline = rec.State, &rec.Generation, &rec.Deadline
}

func errorCode(err error) string {
	switch {
	case errors.Is(err, journal.ErrGenerationConflict):
		return "GENERATION_CONFLICT"
	case errors.Is(err, journal.ErrReconcile):
		return "RECONCILIATION_REQUIRED"
	case errors.Is(err, journal.ErrConflict):
		return "CONFLICT"
	case errors.Is(err, journal.ErrNotFound):
		return "NOT_FOUND"
	case errors.Is(err, journal.ErrExpired), errors.Is(err, journal.ErrClock):
		return "CLOCK_OR_DEADLINE"
	default:
		return "UNVERIFIED"
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "expected one vm37 operation")
		os.Exit(2)
	}
	out := result{Operation: os.Args[1]}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	err := run(ctx, out.Operation, &out)
	if err != nil {
		out.ErrorCode = errorCode(err)
		fmt.Fprintln(os.Stderr, err)
	}
	if json.NewEncoder(os.Stdout).Encode(out) != nil || err != nil {
		os.Exit(1)
	}
}
