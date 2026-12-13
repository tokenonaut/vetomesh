package noderuntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/nodeinstall"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	kjson "sigs.k8s.io/json"
)

const (
	supervisorConfigFile = "node-binding-supervisor.json"
	supervisorDirectory  = "/var/lib/vetomesh/node-binding-supervisor"
	supervisorCycle      = 30 * time.Second
)

type supervisorConfig struct {
	Version                                                               string
	SupervisorUID, BindingProducerUID, CapabilityProducerUID, ApprovalUID uint32
	ApprovalPrimaryKey                                                    []byte `json:",omitempty"`
	approvalConfigDigest                                                  string
}

func readSupervisorConfig() (supervisorConfig, func() bool, error) {
	raw, err := nodeinstall.Read(supervisorConfigFile)
	if err != nil {
		return supervisorConfig{}, nil, err
	}
	cfg, err := decodeSupervisorConfig(raw)
	if err != nil {
		return cfg, nil, err
	}
	cfg.approvalConfigDigest = sum(raw)
	return cfg, func() bool {
		next, err := nodeinstall.Read(supervisorConfigFile)
		return err == nil && bytes.Equal(raw, next)
	}, nil
}

func decodeSupervisorConfig(raw []byte) (supervisorConfig, error) {
	var c supervisorConfig
	if issues, err := kjson.UnmarshalStrict(raw, &c); err != nil || len(issues) != 0 || c.Version != "v1alpha1" {
		return c, errDenied
	}
	seen := map[uint32]bool{0: true, ^uint32(0): true}
	for _, uid := range [...]uint32{c.SupervisorUID, c.BindingProducerUID, c.CapabilityProducerUID, c.ApprovalUID} {
		if seen[uid] {
			return c, errDenied
		}
		seen[uid] = true
	}
	if c.ApprovalPrimaryKey != nil && !signatures.ValidEd25519Key(c.ApprovalPrimaryKey) {
		return c, errDenied
	}
	return c, nil
}

type supervisorPeers struct {
	binding, capability, approval localSupervisorPeer
}

func (c supervisorConfig) peers() supervisorPeers {
	return supervisorPeers{
		binding:    localSupervisorPeer{path: "/run/vetomesh/binding-producer/supervision.sock", uid: c.BindingProducerUID},
		capability: localSupervisorPeer{path: "/run/vetomesh/capability-producer/supervision.sock", uid: c.CapabilityProducerUID},
		approval:   localSupervisorPeer{path: "/run/vetomesh/binding-approval/supervision.sock", uid: c.ApprovalUID},
	}
}

// RunBindingSupervisor repeatedly uses the existing Binding consumer for one
// installed enrollment. The supervisor uses neither a signer nor recovery access.
func RunBindingSupervisor(ctx context.Context, out io.Writer) error {
	cfg, current, err := readSupervisorConfig()
	if err != nil || uint32(os.Geteuid()) != cfg.SupervisorUID {
		return errDenied
	}
	a, err := installedBindingAgent()
	if err != nil {
		return err
	}
	defer a.client.CloseIdleConnections()
	bindingCurrent := a.current
	a.current = func() bool { return current() && bindingCurrent() }
	if !supervisorPathDirectory(filepath.Dir(supervisorDirectory), 0) {
		return errDenied
	}
	state, err := openSupervisorState(supervisorDirectory, a.cfg)
	if err != nil {
		return err
	}
	defer state.Close()
	status, err := installedBindingStatusWriter(a.cfg.Token)
	if err != nil {
		return err
	}
	return (&bindingSupervisor{agent: a, peers: cfg.peers(), state: state, status: status}).run(ctx, out)
}

func supervisorPathDirectory(path string, uid uint32) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode().Perm()&0022 == 0 && info.Sys().(*syscall.Stat_t).Uid == uid
}

type bindingSupervisor struct {
	agent  *bindingAgent
	peers  supervisorPeers
	state  *supervisorState
	offer  *BindingOffer
	status *bindingStatusWriter
}

func (s *bindingSupervisor) run(ctx context.Context, out io.Writer) error {
	enc := json.NewEncoder(out)
	var previous BindingAgentResult
	delay := time.Second
	for ctx.Err() == nil {
		cycle, cancel := context.WithTimeout(ctx, supervisorCycle)
		result := s.step(cycle)
		if s.status != nil && result.readback != nil {
			result.Publication = s.status.publish(cycle, s.agent, result.readback)
		}
		cancel()
		if ctx.Err() != nil {
			break
		}
		result.Offer, result.Gap, result.readback = nil, nil, nil
		if result != previous {
			if err := enc.Encode(result); err != nil {
				return err
			}
			previous = result
			delay = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
		delay = min(2*delay, 8*time.Second)
	}
	return ctx.Err()
}

func (s *bindingSupervisor) step(ctx context.Context) BindingAgentResult {
	hold := BindingAgentResult{Dispatch: "WITHHELD", Handle: "UNKNOWN"}
	held := func(status string) BindingAgentResult { hold.Status = status; return hold }
	raw, err := s.state.read()
	if err != nil {
		return held("GRANT_STATE_UNAVAILABLE")
	}
	if len(raw) != 0 {
		result, _ := s.agent.reconcile(ctx, "submit", bytes.NewReader(raw), nil)
		return result
	}
	if s.offer == nil {
		result, err := s.agent.reconcile(ctx, "offer", nil, func(r Reply) error { return s.dispatch(ctx, *r.Challenge) })
		if err != nil {
			return result
		}
		s.offer = result.Offer
	}
	offer := s.offer
	hold.BindingUID, hold.TransactionID = offer.Selection.UID, offer.TransactionID
	if _, err := s.checkOffer(ctx, offer); err != nil {
		s.offer = nil
		return held("BINDING_OR_SOURCE_CHANGED")
	}
	wire, err := json.Marshal(offer)
	if err != nil {
		return held("PROPOSAL_MISMATCH")
	}
	raw, err = s.peers.approval.exchange(ctx, wire)
	if err != nil {
		return held("APPROVAL_UNAVAILABLE")
	}
	if bytes.Equal(raw, []byte("WAIT")) {
		return held("WAITING_FOR_APPROVAL")
	}
	first, err := s.checkOffer(ctx, offer)
	if err != nil {
		s.offer = nil
		return held("BINDING_OR_SOURCE_CHANGED")
	}
	_, g, err := s.agent.signed(first, bytes.NewReader(raw))
	if err != nil || g.BindingResourceVersion != offer.BindingResourceVersion || s.agent.admit(first, g, offer) != nil {
		return held("GRANT_REJECTED")
	}
	if ctx.Err() != nil {
		return held("SUBMISSION_WITHHELD")
	}
	if err := s.state.save(raw); err != nil {
		return held("GRANT_STATE_UNAVAILABLE")
	}
	s.offer = nil
	result, _ := s.agent.reconcile(ctx, "submit", bytes.NewReader(raw), nil)
	return result
}

func (s *bindingSupervisor) checkOffer(ctx context.Context, offer *BindingOffer) (bindingRead, error) {
	first, err := s.agent.read(ctx)
	if err != nil || first.resourceVersion != offer.BindingResourceVersion || first.digest != offer.BindingSelectionDigest {
		return bindingRead{}, errSelection
	}
	now, _, err := s.agent.currentAt(first)
	if err != nil || !now.Before(offer.localUntil) || !now.Before(offer.ValidUntil) {
		return bindingRead{}, errSelection
	}
	reply, err := s.agent.call(ctx, Request{Command: "current-proposal"}, nil, nil)
	if err != nil {
		return bindingRead{}, err
	}
	latest, err := s.agent.buildOffer(first, reply)
	if err != nil || latest.LocalPlanDigest != offer.LocalPlanDigest || latest.BackendSnapshot != offer.BackendSnapshot ||
		!latest.ValidUntil.Equal(offer.ValidUntil) || latest.MaxLeaseMS != offer.MaxLeaseMS {
		return bindingRead{}, errSelection
	}
	return first, s.agent.finalRead(ctx, first)
}

func (s *bindingSupervisor) dispatch(ctx context.Context, challenge observation.NodeChallenge) error {
	peer := s.peers.binding
	switch challenge.Kind {
	case "VMR2":
	case "VMC1":
		peer = s.peers.capability
	default:
		return errDenied
	}
	wire, err := json.Marshal(challenge)
	if err != nil || len(wire) > maxSupervisedChallenge {
		return errDenied
	}
	ack, err := peer.exchange(ctx, wire)
	if err != nil || !bytes.Equal(ack, []byte("PUBLISHED")) {
		return errors.Join(errDenied, err)
	}
	return nil
}
