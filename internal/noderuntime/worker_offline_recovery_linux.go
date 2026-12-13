package noderuntime

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// RunWorkerOfflineRecovery handles one request from the installed worker unit.
// It returns a bounded status, never the request or the broker reply.
func RunWorkerOfflineRecovery(ctx context.Context) (status string, outcome error) {
	if os.Geteuid() != 0 {
		return "", errDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	r, err := readWorkerRecoveryRequest("/run")
	if err != nil {
		return "", err
	}
	cfg, current, err := configuration()
	if err != nil {
		return "", err
	}
	b, err := newInstalledBroker(ctx, cfg, current)
	if err != nil {
		return "", err
	}
	if err := b.openWorkerRecoveryJournal(ctx, r, journalDir); err != nil {
		return "", err
	}
	defer func() {
		outcome = errors.Join(outcome, b.store.Close(), ctx.Err())
		if outcome != nil {
			status = ""
		}
	}()
	return runWorkerRecovery(ctx, b, r)
}

func (b *broker) openWorkerRecoveryJournal(ctx context.Context, r Request, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.cfg.Enrollment.Worker == nil || r.Command != "execute" {
		return errDenied
	}
	// Reopening may clean an interrupted journal staging file. Authenticate
	// the signed scope before any journal access. Execute rechecks authorization
	// and evaluates current time, ownership and epochs under the journal lock.
	if _, err := b.grant(r, true); err != nil {
		return err
	}
	return b.openJournal(dir)
}

func runWorkerRecovery(ctx context.Context, b *broker, r Request) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if b.cfg.Enrollment.Worker == nil || r.Command != "execute" {
		return "", errDenied
	}
	reply, err := b.execute(ctx, r, true, nil)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	switch reply.Status {
	case "RECOVERY_EPOCH_RECORDED", "OWNED_OBSERVATION_ABSENT":
		return reply.Status, nil
	default:
		return "", ErrReply
	}
}

func readWorkerRecoveryRequest(run string) (Request, error) {
	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	parent, err := unix.Open(run, dirFlags, 0)
	if err != nil {
		return Request{}, errDenied
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if unix.Fstat(parent, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		return Request{}, errDenied
	}
	dir, err := unix.Openat(parent, "vetomesh-recovery", dirFlags, 0)
	if err != nil {
		return Request{}, errDenied
	}
	defer unix.Close(dir)
	if unix.Fstat(dir, &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode != unix.S_IFDIR|0700 {
		return Request{}, errDenied
	}
	fd, err := unix.Openat(dir, "request.json", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return Request{}, errDenied
	}
	f := os.NewFile(uintptr(fd), "worker-recovery-request")
	defer f.Close()
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 ||
		st.Size <= 0 || st.Size > maxPacket {
		return Request{}, errDenied
	}
	return readOfflineRequest(f)
}
