package noderuntime

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestApprovalMailboxStagesExactOfferAndForwardsExternalGrant(t *testing.T) {
	f, offer, grant := approvalFixture(t)
	m := testApprovalMailbox(t, f)
	peer := connectApprovalMailbox(t, m)
	if got, err := peer.exchange(t.Context(), offer); err != nil || string(got) != "WAIT" {
		t.Fatal("unsigned offer should wait", err)
	}
	snapshot, err := m.readSnapshot()
	if err != nil || snapshot.OfferSHA256 != sum(offer) || !bytes.Equal(snapshot.Offer, offer) {
		t.Fatal("offer not staged exactly", err)
	}
	rawGrant := approvalRequest(t, f, grant)
	writeApprovalInput(t, m, rawGrant)
	if err := m.supply(t.Context(), sum(append(bytes.Clone(offer), ' '))); err == nil {
		t.Fatal("approved a different offer digest")
	}
	if err := m.supply(t.Context(), sum(offer)); err != nil {
		t.Fatal(err)
	}
	if got, err := peer.exchange(t.Context(), offer); err != nil || !bytes.Equal(got, rawGrant) {
		t.Fatal("original signed bytes not relayed", err)
	}
	restart, err := openApprovalMailbox(m.state.Name(), m.cfg, m.current, m.clock)
	if err != nil {
		t.Fatal(err)
	}
	defer restart.state.Close()
	if got, err := connectApprovalMailbox(t, restart).exchange(t.Context(), offer); err != nil || !bytes.Equal(got, rawGrant) {
		t.Fatal("exact grant did not survive restart", err)
	}
	writeApprovalInput(t, m, append(bytes.Clone(rawGrant), ' '))
	if err := m.supply(t.Context(), sum(offer)); err == nil {
		t.Fatal("replaced already accepted original envelope bytes")
	}
	variant := decodeMailboxOfferForTest(t, offer)
	variant.BootNS--
	changed := encodeMailboxOfferForTest(t, variant)
	if got, err := peer.exchange(t.Context(), changed); err != nil || string(got) != "WAIT" {
		t.Fatal("approval reused for different exact offer bytes", err)
	}
	if err := m.supply(t.Context(), sum(offer)); err == nil {
		t.Fatal("approved superseded exact offer")
	}
	if got, err := peer.exchange(t.Context(), offer); err != nil || string(got) != "WAIT" {
		t.Fatal("a replay recovered its superseded approval", err)
	}
}

func TestApprovalMailboxRejectsUnsafeInputAndExpiredOffer(t *testing.T) {
	f, offer, grant := approvalFixture(t)
	m := testApprovalMailbox(t, f)
	var shift atomic.Int64
	m.clock = func() (time.Time, int64, string, error) {
		now, elapsed, boot, err := f.a.clock()
		change := shift.Load()
		return now.Add(time.Duration(change)), elapsed + change, boot, err
	}
	peer := connectApprovalMailbox(t, m)
	if got, err := peer.exchange(t.Context(), offer); err != nil || string(got) != "WAIT" {
		t.Fatal("valid offer should wait", err)
	}
	input := filepath.Join(m.state.Name(), approvalInputFile)
	original := filepath.Join(t.TempDir(), "file")
	rawGrant := approvalRequest(t, f, grant)
	if err := os.WriteFile(original, rawGrant, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original, input); err != nil {
		t.Fatal(err)
	}
	if err := m.supply(t.Context(), sum(offer)); err == nil {
		t.Fatal("accepted signed input from symlink")
	}
	if err := os.Remove(input); err != nil {
		t.Fatal(err)
	}
	writeApprovalInput(t, m, rawGrant)
	if err := m.supply(t.Context(), sum(offer)); err != nil {
		t.Fatal(err)
	}
	shift.Store(int64(45 * time.Second))
	if got, err := peer.exchange(t.Context(), offer); err != nil || string(got) != "WAIT" {
		t.Fatal("expired signed request was relayed", err)
	}
	shift.Store(int64(time.Minute))
	if _, err := peer.exchange(t.Context(), offer); err == nil {
		t.Fatal("expired offer was accepted")
	}
}

func TestApprovalMailboxRejectsWrongPeerStaleGrantsAndRotatedConfig(t *testing.T) {
	f, offer, grant := approvalFixture(t)
	m := testApprovalMailbox(t, f)
	var current atomic.Bool
	current.Store(true)
	m.current = current.Load
	wrong := *m
	wrong.cfg.SupervisorUID++
	if _, err := connectApprovalMailbox(t, &wrong).exchange(t.Context(), offer); err == nil {
		t.Fatal("wrong supervisor UID was accepted")
	}
	if _, err := os.Lstat(filepath.Join(m.state.Name(), approvalOfferFile)); !os.IsNotExist(err) {
		t.Fatal("wrong peer had an observable offer staged", err)
	}
	peer := connectApprovalMailbox(t, m)
	if _, err := peer.exchange(t.Context(), append(bytes.Clone(offer), ' ')); err == nil {
		t.Fatal("accepted malformed offer bytes")
	}
	if got, err := peer.exchange(t.Context(), offer); err != nil || string(got) != "WAIT" {
		t.Fatal("valid offer should wait", err)
	}
	for _, change := range []string{"version", "selection", "desired-generation", "plan", "snapshot", "expiry"} {
		t.Run(change, func(t *testing.T) {
			substituted := grant
			other := sum([]byte("different"))
			switch change {
			case "version":
				substituted.BindingResourceVersion = "999"
			case "selection":
				substituted.BindingSelectionDigest = other
			case "desired-generation":
				substituted.IntentRevision++
			case "plan":
				substituted.Operation.PlanDigest = &other
			case "snapshot":
				substituted.Operation.TargetSnapshotDigest = &other
			case "expiry":
				substituted.BootGrantUntilNS = f.elapsed
			}
			writeApprovalInput(t, m, approvalRequest(t, f, substituted))
			if err := m.supply(t.Context(), sum(offer)); err == nil {
				t.Fatal("accepted substituted or stale grant")
			}
		})
	}
	writeApprovalInput(t, m, approvalRequest(t, f, grant))
	if err := m.supply(t.Context(), sum(offer)); err != nil {
		t.Fatal(err)
	}
	cfg := m.cfg
	cfg.approvalConfigDigest = sum([]byte("rotated installation"))
	restarted, err := openApprovalMailbox(m.state.Name(), cfg, func() bool { return true }, m.clock)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.state.Close()
	if err := restarted.supply(t.Context(), sum(offer)); err == nil {
		t.Fatal("accepted an offer from the previous configuration")
	}
	if got, err := connectApprovalMailbox(t, restarted).exchange(t.Context(), offer); err != nil || string(got) != "WAIT" {
		t.Fatal("relayed a grant from a different configuration", err)
	}
	current.Store(false)
	if _, err := peer.exchange(t.Context(), offer); err == nil {
		t.Fatal("withdrawing config did not interrupt the old peer")
	}
}

func approvalFixture(t *testing.T) (*agentFixture, []byte, Grant) {
	t.Helper()
	f := newAgentFixture(t)
	result, err := f.run(t, "offer", Request{})
	if err != nil || result.Offer == nil {
		t.Fatal(err, result.Status)
	}
	offer := result.Offer
	grant := f.grant("activate")
	grant.BindingSelectionDigest = offer.BindingSelectionDigest
	grant.BindingResourceVersion = offer.BindingResourceVersion
	grant.Operation.TransactionID = offer.TransactionID
	grant.Operation.IdempotencyKey = offer.IdempotencyKey
	return f, encodeMailboxOfferForTest(t, *offer), grant
}

func testApprovalMailbox(t *testing.T, f *agentFixture) *approvalMailbox {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := supervisorConfig{SupervisorUID: uint32(os.Getuid()), ApprovalPrimaryKey: f.a.cfg.PrimaryKey, approvalConfigDigest: sum([]byte("mailbox fixture config"))}
	m, err := openApprovalMailbox(dir, cfg, func() bool { return true }, f.a.clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.state.Close() })
	return m
}

func connectApprovalMailbox(t *testing.T, m *approvalMailbox) localSupervisorPeer {
	t.Helper()
	return localSupervisorPeer{path: listenAgentFixture(t, func(c *net.UnixConn) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		m.handle(ctx, c)
	}), uid: uint32(os.Getuid())}
}

func encodeMailboxOfferForTest(t *testing.T, o BindingOffer) []byte {
	t.Helper()
	wire, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func decodeMailboxOfferForTest(t *testing.T, raw []byte) BindingOffer {
	t.Helper()
	var o BindingOffer
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func approvalRequest(t *testing.T, f *agentFixture, grant Grant) []byte {
	t.Helper()
	raw, err := json.Marshal(signed(t, grant, f.primary))
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func writeApprovalInput(t *testing.T, m *approvalMailbox, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(m.state.Name(), approvalInputFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
}
