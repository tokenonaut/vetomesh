package noderuntime

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"golang.org/x/sys/unix"
	kjson "sigs.k8s.io/json"
)

const (
	approvalOfferFile = "offer.json"
	approvalInputFile = "signed-request.json"
	maxApprovalState  = 2*((maxPacket+2)/3*4) + 512
)

type approvalSnapshot struct {
	ConfigSHA256 string `json:"configSHA256"`
	OfferSHA256  string `json:"offerSHA256"`
	Offer        []byte `json:"offer"`
	Approved     []byte `json:"approved,omitempty"`
}

func openApprovalMailbox(path string, cfg supervisorConfig, current func() bool, clock func() (time.Time, int64, string, error)) (*approvalMailbox, error) {
	if !shaPattern.MatchString(cfg.approvalConfigDigest) || !signatures.ValidEd25519Key(cfg.ApprovalPrimaryKey) {
		return nil, errDenied
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		f.Close()
		return nil, errDenied
	}
	return &approvalMailbox{state: f, cfg: cfg, current: current, clock: clock}, nil
}

func (m *approvalMailbox) readPrivate(name string, limit int) ([]byte, error) {
	fd, err := unix.Openat(int(m.state.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&(unix.S_IFMT|0777) != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size < 1 || st.Size > int64(limit) {
		return nil, errDenied
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || int64(len(data)) != st.Size {
		return nil, errDenied
	}
	return data, nil
}

func (m *approvalMailbox) readSnapshot() (approvalSnapshot, error) {
	var snapshot approvalSnapshot
	raw, err := m.readPrivate(approvalOfferFile, maxApprovalState)
	if errors.Is(err, unix.ENOENT) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	if issues, err := kjson.UnmarshalStrict(raw, &snapshot); err != nil || len(issues) != 0 || !shaPattern.MatchString(snapshot.ConfigSHA256) ||
		len(snapshot.Offer) == 0 || len(snapshot.Offer) > maxPacket || snapshot.OfferSHA256 != sum(snapshot.Offer) || len(snapshot.Approved) > maxPacket {
		return approvalSnapshot{}, errDenied
	}
	return snapshot, nil
}

// Replacing the complete snapshot atomically discards the previous approval.
// A replay of that older offer cannot retrieve its superseded decision.
func (m *approvalMailbox) saveSnapshot(snapshot approvalSnapshot) error {
	data, err := json.Marshal(snapshot)
	if err != nil || len(data) > maxApprovalState {
		return errDenied
	}
	dir := int(m.state.Fd())
	const stage = ".offer-pending"
	if err := unix.Unlinkat(dir, stage, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	fd, err := unix.Openat(dir, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), stage)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := unix.Renameat(dir, stage, dir, approvalOfferFile); err != nil {
		return err
	}
	return m.state.Sync()
}
