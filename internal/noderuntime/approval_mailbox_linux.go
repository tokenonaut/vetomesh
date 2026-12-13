package noderuntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"golang.org/x/sys/unix"
	kjson "sigs.k8s.io/json"
)

const approvalDirectory = "/var/lib/vetomesh/node-binding-approval"

type approvalMailbox struct {
	state   *os.File
	cfg     supervisorConfig
	current func() bool
	clock   func() (time.Time, int64, string, error)
}

func installedApprovalMailbox() (*approvalMailbox, error) {
	cfg, current, err := readSupervisorConfig()
	if err != nil || uint32(os.Geteuid()) != cfg.ApprovalUID || !supervisorPathDirectory(filepath.Dir(approvalDirectory), 0) {
		return nil, errDenied
	}
	return openApprovalMailbox(approvalDirectory, cfg, current, nodeClock)
}

// ServeBindingApproval stages offers from the installed supervisor and
// forwards original envelopes approved by the enrolled mailbox owner.
func ServeBindingApproval(ctx context.Context) error {
	m, err := installedApprovalMailbox()
	if err != nil {
		return err
	}
	defer m.state.Close()
	peer := m.cfg.peers().approval
	dir := filepath.Dir(peer.path)
	if !supervisorPathDirectory(filepath.Dir(dir), 0) || !supervisorPathDirectory(dir, m.cfg.ApprovalUID) {
		return errDenied
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: peer.path, Net: "unixpacket"})
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chmod(peer.path, 0660); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for m.current() && ctx.Err() == nil {
		if err := l.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var op *net.OpError
			if errors.As(err, &op) && op.Timeout() {
				continue
			}
			return err
		}
		m.handle(ctx, c)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errDenied
}

// SupplyBindingApproval attaches the owner's original externally signed
// request to the current exact offer. It has no signer or broker access.
func SupplyBindingApproval(ctx context.Context, digest string) error {
	m, err := installedApprovalMailbox()
	if err != nil {
		return err
	}
	defer m.state.Close()
	return m.supply(ctx, digest)
}

func (m *approvalMailbox) handle(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if uid, err := peerUID(c); err != nil || uid != m.cfg.SupervisorUID || c.SetDeadline(time.Now().Add(5*time.Second)) != nil || !m.current() {
		return
	}
	wire, err := packet(c)
	if err != nil || ctx.Err() != nil {
		return
	}
	reply, err := m.stage(wire)
	if err == nil && ctx.Err() == nil && m.current() {
		_, _ = c.Write(reply)
	}
}

func (m *approvalMailbox) stage(wire []byte) ([]byte, error) {
	offer, r, err := m.validateOffer(wire)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(m.state.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return []byte("WAIT"), nil
		}
		return nil, err
	}
	defer unix.Flock(int(m.state.Fd()), unix.LOCK_UN)
	staged, err := m.readSnapshot()
	if err != nil {
		return nil, err
	}
	digest := sum(wire)
	if staged.ConfigSHA256 != m.cfg.approvalConfigDigest || staged.OfferSHA256 != digest || !bytes.Equal(staged.Offer, wire) {
		err := m.saveSnapshot(approvalSnapshot{ConfigSHA256: m.cfg.approvalConfigDigest, OfferSHA256: digest, Offer: wire})
		return []byte("WAIT"), err
	}
	if len(staged.Approved) == 0 {
		return []byte("WAIT"), nil
	}
	// Sync the existing name before relaying after a possibly interrupted save.
	if err := m.state.Sync(); err != nil {
		return nil, err
	}
	if m.validateGrant(offer, r, staged.Approved) != nil {
		return []byte("WAIT"), nil
	}
	return staged.Approved, nil
}

func (m *approvalMailbox) supply(ctx context.Context, digest string) error {
	if !shaPattern.MatchString(digest) || ctx.Err() != nil || !m.current() {
		return errDenied
	}
	if err := unix.Flock(int(m.state.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	defer unix.Flock(int(m.state.Fd()), unix.LOCK_UN)
	staged, err := m.readSnapshot()
	if err != nil || staged.ConfigSHA256 != m.cfg.approvalConfigDigest || staged.OfferSHA256 != digest {
		return errDenied
	}
	offer, r, err := m.validateOffer(staged.Offer)
	if err != nil {
		return err
	}
	raw, err := m.readPrivate(approvalInputFile, maxPacket)
	if err != nil || m.validateGrant(offer, r, raw) != nil || ctx.Err() != nil || !m.current() {
		return errDenied
	}
	if len(staged.Approved) > 0 {
		if !bytes.Equal(staged.Approved, raw) {
			return errDenied
		}
		return m.state.Sync()
	}
	staged.Approved = raw
	return m.saveSnapshot(staged)
}

func (m *approvalMailbox) validateOffer(wire []byte) (BindingOffer, bindingRead, error) {
	var o BindingOffer
	if issues, err := kjson.UnmarshalStrict(wire, &o); err != nil || len(issues) != 0 {
		return o, bindingRead{}, errDenied
	}
	canonical, err := json.Marshal(o)
	now, elapsed, boot, clockErr := m.clock()
	s := o.Selection
	if err != nil || !bytes.Equal(wire, canonical) || clockErr != nil || !m.current() || s.Workload.BootID != boot ||
		o.BootNS <= 0 || o.BootNS > elapsed || elapsed-o.BootNS > int64(time.Minute) || !now.Before(o.ValidUntil) || s.Spec.NotAfter.Sub(now.UTC()) > time.Minute ||
		s.Version != "binding-selection-v1" || !uuidText.MatchString(s.UID) || s.Generation <= 0 || s.DesiredGeneration == 0 ||
		s.Spec.RequiredEffect != domain.Observe || s.Spec.AdaptationScope != domain.NodeRuntime || !shaPattern.MatchString(s.ApprovalDigest) ||
		o.BindingResourceVersion == "" || o.BindingResourceVersion == "0" || len(o.BindingResourceVersion) > 256 || !shaPattern.MatchString(o.BackendSnapshot) ||
		o.MaxLeaseMS <= 0 || o.MaxLeaseMS > (30*time.Minute).Milliseconds() {
		return o, bindingRead{}, errDenied
	}
	r, err := readBindingSelection(s, o.BindingResourceVersion, now)
	if err != nil || r.digest != o.BindingSelectionDigest || r.transaction != o.TransactionID || r.key != o.IdempotencyKey ||
		!r.matches(o.LocalProposal) || o.LocalProposal.PlanDigest != o.LocalPlanDigest {
		return o, bindingRead{}, errDenied
	}
	until := o.LocalProposal.ValidUntil
	if s.Spec.NotAfter.Time.Before(until) {
		until = s.Spec.NotAfter.Time
	}
	if !o.ValidUntil.Equal(until) {
		return o, bindingRead{}, errDenied
	}
	o.localUntil = now.Add(o.ValidUntil.Sub(now.UTC()))
	return o, r, nil
}

func (m *approvalMailbox) validateGrant(o BindingOffer, r bindingRead, raw []byte) error {
	a := bindingAgent{cfg: BindingAgentConfig{BootID: o.Selection.Workload.BootID, PrimaryKey: m.cfg.ApprovalPrimaryKey}, current: m.current, clock: m.clock}
	_, g, err := a.signed(r, bytes.NewReader(raw))
	if err != nil || g.BindingResourceVersion != o.BindingResourceVersion {
		return errDenied
	}
	return a.admit(r, g, &o)
}
