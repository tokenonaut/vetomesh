package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/exporters"
)

type OTLPDelivery struct {
	store   *Store
	client  *exporters.OTLPClient
	state   *os.File
	key     string
	tenants map[string]struct{}
}

func NewOTLPDelivery(store *Store, client *exporters.OTLPClient, allowedTenants []string) (*OTLPDelivery, error) {
	if store == nil || client == nil || len(allowedTenants) == 0 || len(allowedTenants) > 4096 {
		return nil, errors.New("provide a collector, OTLP client and a bounded tenant allowlist")
	}
	tenants := make(map[string]struct{}, len(allowedTenants))
	for _, tenant := range allowedTenants {
		if !part.MatchString(tenant) {
			return nil, errors.New("invalid OTLP tenant identifier")
		}
		if _, exists := tenants[tenant]; exists {
			return nil, errors.New("duplicate OTLP tenant identifier")
		}
		tenants[tenant] = struct{}{}
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if store.dir == nil {
		return nil, os.ErrClosed
	}
	key := client.DestinationKey()
	name := ".otlp-" + key
	root := int(store.dir.Fd())
	if err := syscall.Mkdirat(root, name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	state, err := openDirectoryAt(root, name)
	if err != nil {
		return nil, err
	}
	st, err := state.Stat()
	if err == nil && (st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid())) {
		err = os.ErrPermission
	}
	if err == nil {
		err = syscall.Flock(int(state.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err == nil {
		err = discardPending(state, nil)
	}
	if err == nil {
		err = errors.Join(state.Sync(), store.dir.Sync())
	}
	if err != nil {
		_ = state.Close()
		return nil, err
	}
	return &OTLPDelivery{store: store, client: client, state: state, key: key, tenants: tenants}, nil
}

func openDirectoryAt(parent int, name string) (*os.File, error) {
	fd, err := syscall.Openat(parent, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (d *OTLPDelivery) Close() error {
	d.client.Close()
	return d.state.Close()
}

// Run delivers committed observations using one request and one durable result
// at a time. report receives status without exposing native bytes or server messages.
func (d *OTLPDelivery) Run(ctx context.Context, report func(error)) error {
	var dir *os.File
	defer func() {
		if dir != nil {
			_ = dir.Close()
		}
	}()
	for ctx.Err() == nil {
		if dir == nil {
			opened, err := d.openScan()
			if err != nil {
				return err
			}
			dir = opened
		}
		end, err := d.scan(ctx, dir, report)
		if err != nil {
			return err
		}
		if end {
			if err := dir.Close(); err != nil {
				return err
			}
			dir = nil
		}
		if err := wait(ctx, time.Second); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (d *OTLPDelivery) openScan() (*os.File, error) {
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	if d.store.dir == nil {
		return nil, os.ErrClosed
	}
	return openDirectoryAt(int(d.store.dir.Fd()), ".")
}

func (d *OTLPDelivery) scan(ctx context.Context, dir *os.File, report func(error)) (bool, error) {
	const scanBatch = 64
	names, err := dir.Readdirnames(scanBatch)
	if err != nil && err != io.EOF {
		return false, err
	}
	for _, name := range names {
		id, ok := strings.CutSuffix(name, ".event")
		if !ok || !eventID.MatchString(id) {
			continue
		}
		if err := d.deliver(ctx, id, report); err != nil {
			return false, err
		}
	}
	return err == io.EOF || len(names) < scanBatch, nil
}

func (d *OTLPDelivery) deliver(ctx context.Context, id string, report func(error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	filename := id + ".result"
	var state deliveryResult
	prior, err := readFile(d.state, filename, 256)
	if err == nil {
		var ok bool
		state, ok = parseDeliveryResult(d.key, id, prior)
		if !ok {
			return fmt.Errorf("invalid OTLP checkpoint for event %s", id)
		}
		if state.status == "accepted" || state.status == "unconfirmed" {
			return nil
		}
		if _, allowed := d.tenants[state.tenant]; !allowed || state.nextAttempt.After(time.Now()) {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	envelope, proof, err := d.store.Read(id)
	if err != nil {
		return fmt.Errorf("read committed event %s: %w", id, err)
	}
	tenant := envelope.Source().Stream.TenantID
	digest := fmt.Sprintf("%x", envelope.Digest())
	if state.tenant != "" && (state.tenant != tenant || state.digest != digest) {
		return fmt.Errorf("OTLP checkpoint no longer matches committed event %s", id)
	}
	state.tenant, state.digest = tenant, digest
	if _, allowed := d.tenants[tenant]; !allowed {
		state.status = "excluded"
		return persist(d.state, filename, state.encode(d.key, id))
	}

	outcome, err := d.client.Export(ctx, envelope, proof.CommittedAt)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		report(fmt.Errorf("OTLP event %s: %w", id, err))
	}
	switch {
	case outcome.Retry:
		state.status = "retry"
		backoff := min(time.Second<<state.attempts, time.Minute)
		state.attempts = min(state.attempts+1, maxRetryStep)
		state.nextAttempt = time.Now().Add(max(backoff+rand.N(backoff/2), outcome.RetryAfter))
	case outcome.Accepted:
		state.status = "accepted"
		if outcome.Warning {
			report(fmt.Errorf("OTLP receiver accepted event %s with a warning", id))
		}
	default:
		state.status = "unconfirmed"
	}
	return persist(d.state, filename, state.encode(d.key, id))
}

func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
