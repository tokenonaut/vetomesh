package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/fleet"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"github.com/tokenonaut/vetomesh/internal/roster"
)

type observeFleetResult struct {
	State  string       `json:"state"`
	Record fleet.Record `json:"record"`
}

var errObserveReaderExpired = errors.New("original OBSERVE presence reader window expired")

func assessObserveFleet(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("assess-observe-fleet", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "protected administrator OBSERVE fleet enrollment")
	request := flags.String("request-id", "", "stable UUID for this assessment invocation")
	previous := flags.Int64("previous-revision", -1, "expected fleet journal revision")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, err = io.WriteString(out, "usage: vetomesh-operator assess-observe-fleet --config FILE --request-id UUID --previous-revision N\n")
			return err
		}
		return errors.New("invalid OBSERVE fleet arguments")
	}
	if flags.NArg() != 0 || *path == "" || *request == "" || *previous < 0 {
		return errors.New("OBSERVE fleet assessment requires config, request ID and previous revision")
	}
	raw, err := observation.ReadAgentPresenceInput(*path)
	var e observeEnrollment
	if err != nil || readJSON(bytes.NewReader(raw), &e) != nil || e.Version != "v1alpha1" || e.TrustRevision == 0 ||
		!observeValidDigest(e.IntentDigest) || !observeValidDigest(e.Release.Digest) || !observeValidDigest(e.TargetDigest) ||
		e.DeploymentName == "" || e.DeploymentTokenPath == "" || e.PodTokenPath == "" || e.NodeTokenPath == "" ||
		e.PodTokenPath == e.NodeTokenPath || e.DeploymentTokenPath == e.PodTokenPath || e.DeploymentTokenPath == e.NodeTokenPath || len(e.Presence) > 16 {
		return errors.New("invalid protected OBSERVE fleet enrollment")
	}
	dsn := os.Getenv("VETOMESH_FLEET_WRITER_DSN")
	if dsn == "" {
		return errors.New("set VETOMESH_FLEET_WRITER_DSN for the enrolled writer")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("invalid fleet writer database configuration")
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	store, err := fleet.Open(ctx, db)
	if err != nil {
		return err
	}
	req := fleet.Request{DeploymentUID: e.DeploymentUID, RequestID: *request, PreviousRevision: *previous,
		Generation: e.Generation, ControllerEpoch: e.ControllerEpoch, RecoveryEpoch: e.RecoveryEpoch,
		Assessment: &fleet.ObserveAssessment{EnrollmentDigest: observeDigest(raw), CohortDigest: e.Cohort.Digest, ReleaseDigest: e.Release.Digest}}
	if record, found, err := store.ReplayObserve(ctx, e.TenantID, req); err != nil || found {
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(observeFleetResult{State: "HISTORICAL_REPLAY", Record: record})
	}
	cohort, err := e.readCohort()
	if err != nil {
		return err
	}
	bundle, err := e.verifyRelease()
	if err != nil {
		return err
	}
	req.Assessment.AuthorityID, req.Assessment.AuthorityKeyDigest = cohort.AuthorityID, observeDigest(e.CohortPublicKey)
	req.Assessment.CompatibilityID, req.Assessment.AttestedReportDigest = cohort.CompatibilityID, bundle.Evidence().EvidenceDigest
	req.Assessment.ReleaseWindow = fleetWindow(bundle.CheckedAt(), bundle.ValidUntil())
	combination, hooks, err := observeCombination(bundle, cohort.CompatibilityID)
	if err != nil {
		return err
	}
	ca, err := e.KubeCA.read()
	if err != nil {
		return err
	}
	podToken, nodeToken, deploymentToken, err := e.readTokens()
	if err != nil {
		return err
	}
	intentReader, err := operator.NewKubernetesIntentWithCA(e.KubeOrigin, e.Namespace, e.DeploymentName, e.DeploymentTokenPath, ca)
	if err != nil {
		return err
	}
	deployment, err := intentReader.ReadDeployment(ctx)
	if err != nil {
		return err
	}
	label, err := e.confirmDeployment(deployment, bundle)
	if err != nil {
		return err
	}
	req.Assessment.Deployment = fleet.ObserveDeployment{Namespace: deployment.Namespace, Name: deployment.Name, UID: string(deployment.UID),
		ResourceVersion: deployment.ResourceVersion, Generation: deployment.Generation, IntentDigest: e.IntentDigest,
		ObservedAt: inventory.Timestamp(time.Now().UnixMilli())}
	intent, _ := hex.DecodeString(strings.TrimPrefix(e.IntentDigest, "sha256:"))
	view, err := observation.ReadExpectedRoster(ctx, observation.ExpectedRosterReadConfig{
		TenantID: e.TenantID, ClusterUID: e.ClusterUID, Origin: e.KubeOrigin, Namespace: e.Namespace,
		PodToken: strings.TrimSpace(string(podToken)), NodeToken: strings.TrimSpace(string(nodeToken)), KubernetesCA: ca,
		IntentRevision: uint64(e.Generation), TrustRevision: e.TrustRevision, IntentDigest: [32]byte(intent), ValidUntil: cohort.ValidUntil,
	})
	if err != nil {
		return err
	}
	originals, err := view.Read()
	if err != nil {
		return err
	}
	expected, err := roster.JoinExpected(view)
	if err != nil {
		return err
	}
	if err := prepareObserveFleet(&req, e, cohort, combination, hooks, originals, expected, label); err != nil {
		return err
	}
	present, err := readFleetPresence(ctx, e, req.Roster)
	if err != nil {
		return err
	}
	for _, row := range present {
		req.Assessment.Presence = append(req.Assessment.Presence, row.fact)
	}
	check := func() error {
		currentDeployment, err := intentReader.ReadDeployment(ctx)
		if err != nil || currentDeployment.ResourceVersion != deployment.ResourceVersion {
			return errors.New("named MitigationDeployment changed or became unavailable before OBSERVE recording")
		}
		if _, err := e.confirmDeployment(currentDeployment, bundle); err != nil {
			return err
		}
		if !observation.AgentPresenceInputCurrent(*path, raw) {
			return errors.New("OBSERVE fleet enrollment changed before recording")
		}
		for _, pin := range []observePin{e.Cohort, e.TrustPolicy, e.Publisher, e.Attestation, e.KubeCA} {
			if _, err := pin.read(); err != nil {
				return err
			}
		}
		for _, row := range present {
			if _, err := row.pin.read(); err != nil {
				return err
			}
		}
		pods, nodes, deploymentCredentials, err := e.readTokens()
		if err != nil || !bytes.Equal(podToken, pods) || !bytes.Equal(nodeToken, nodes) || !bytes.Equal(deploymentToken, deploymentCredentials) {
			return errors.New("Kubernetes reader credentials changed before OBSERVE recording")
		}
		now := time.Now()
		if !now.Before(cohort.ValidUntil) || !now.Before(bundle.ValidUntil()) || !now.Before(bundle.ElapsedDeadline()) {
			return errors.New("OBSERVE cohort or release evidence expired before recording")
		}
		return view.WithCurrentUntil(func(_, cutoff time.Time) error {
			if inventory.Timestamp(cutoff.UnixMilli()) < req.Roster.Window.ExpiresAt {
				return roster.ErrStale
			}
			return nil
		})
	}
	readerCurrent := func() error {
		return withdrawExpiredFleetPresence(req.Assessment.Presence, present)
	}
	for i := 0; i <= len(present); i++ {
		record, err := store.Advance(ctx, req, bundle, check, readerCurrent)
		if errors.Is(err, errObserveReaderExpired) && ctx.Err() == nil {
			continue
		}
		if err != nil {
			return err
		}
		state := "RECORDED"
		if record.Replayed {
			state = "HISTORICAL_REPLAY"
		}
		return json.NewEncoder(out).Encode(observeFleetResult{State: state, Record: record})
	}
	return errObserveReaderExpired
}

func (e observeEnrollment) readTokens() ([]byte, []byte, []byte, error) {
	pods, podErr := operator.ReadKubernetesCredential(e.PodTokenPath, 16<<10)
	nodes, nodeErr := operator.ReadKubernetesCredential(e.NodeTokenPath, 16<<10)
	deployment, deploymentErr := operator.ReadKubernetesCredential(e.DeploymentTokenPath, 16<<10)
	if podErr != nil || nodeErr != nil || deploymentErr != nil || bytes.Equal(bytes.TrimSpace(pods), bytes.TrimSpace(nodes)) ||
		bytes.Equal(bytes.TrimSpace(pods), bytes.TrimSpace(deployment)) || bytes.Equal(bytes.TrimSpace(nodes), bytes.TrimSpace(deployment)) {
		return nil, nil, nil, errors.New("require distinct enrolled Pod, Node and Deployment readers")
	}
	return pods, nodes, deployment, nil
}

func fleetWindow(observed, expires time.Time) inventory.Window {
	return inventory.Window{ObservedAt: inventory.Timestamp(observed.Add(time.Millisecond - time.Nanosecond).UnixMilli()),
		ExpiresAt: inventory.Timestamp(expires.UnixMilli())}
}

func prepareObserveFleet(req *fleet.Request, e observeEnrollment, cohort observeCohort, profile fleet.Combination, hooks []string,
	originals observation.RosterInputs, expected *roster.Result, label string) error {
	keyed, err := indexObserveTargets(e.ClusterUID, cohort.Targets)
	if err != nil {
		return err
	}
	if len(expected.Members()) != len(keyed) {
		return errors.New("independent roster differs from the enrolled OBSERVE cohort")
	}
	pods := make(map[string]kubeinventory.OriginalRow, len(originals.Pods))
	for _, pod := range originals.Pods {
		pods[pod.UID] = pod
	}
	nodes := make(map[string]kubeinventory.OriginalRow, len(originals.Nodes))
	for _, node := range originals.Nodes {
		nodes[node.Name] = node
	}
	eligibility := fleetWindow(cohort.ObservedAt, cohort.ValidUntil)
	var bounds []fleet.ObserveSource
	for _, source := range []observation.RosterSource{originals.PodSource, originals.NodeSource} {
		bounds = append(bounds, fleet.ObserveSource{ID: source.SourceID, Digest: "sha256:" + hex.EncodeToString(source.ContentDigest[:]),
			ResourceVersion: source.ResourceVersion, StartedAt: inventory.Timestamp(source.Window.StartedAt.UnixMilli()),
			Window: fleetWindow(source.Window.ObservedAt, source.Window.ExpiresAt)})
	}
	bounds = append(bounds, fleet.ObserveSource{ID: "eligibility-authority", Digest: e.Cohort.Digest, StartedAt: eligibility.ObservedAt, Window: eligibility})
	window := inventory.Window{ExpiresAt: inventory.Timestamp(originals.ValidUntil.UnixMilli())}
	for _, source := range bounds {
		window.ObservedAt = max(window.ObservedAt, source.Window.ObservedAt)
		window.ExpiresAt = min(window.ExpiresAt, source.Window.ExpiresAt)
	}
	req.Assessment.Sources = bounds
	req.Policy = fleet.Policy{Combinations: []fleet.Combination{profile}, Waves: []int{100}, AuditMS: 1, CanaryMS: 1, WaveMS: 1}
	req.Roster = inventory.SnapshotInput{SourceDigest: expected.Digest(), IntentRevision: strconv.FormatInt(e.Generation, 10), Complete: true, Window: window}
	req.Coverage = inventory.CoverageInput{ScenarioDigest: e.Release.Digest, Effect: domain.Observe}
	for _, member := range expected.Members() {
		t, enrolled := keyed[member.Expected]
		pod := pods[t.PodUID]
		node := nodes[pod.NodeName]
		if !enrolled || pod.Deleting || node.Deleting || node.UID != t.NodeUID || node.BootID != t.BootID ||
			(label != "" && pod.ObservationLabel != label) {
			return errors.New("OBSERVE cohort member did not match the independent Pod and Node identities")
		}
		matchesSlot := false
		for _, slot := range pod.Slots {
			if slot.Name == t.Slot && (slot.ContainerID == "" || slot.ContainerID == t.ContainerID) {
				matchesSlot = true
				break
			}
		}
		if !matchesSlot {
			return errors.New("OBSERVE cohort member does not match the enrolled container slot")
		}
		key := inventory.WorkloadKey(e.ClusterUID, t.NodeUID, t.BootID, t.PodUID, t.ContainerID)
		req.Roster.Targets = append(req.Roster.Targets, inventory.Target{Key: key})
		req.Assignments = append(req.Assignments, fleet.Assignment{Target: key, Combination: profile})
		req.Coverage.Applicability = append(req.Coverage.Applicability, inventory.ApplicabilityEvidence{Target: key,
			SourceDigest: req.Roster.SourceDigest, ScenarioDigest: e.Release.Digest, State: domain.Affected, Window: eligibility, ProofReference: t.ApplicabilityProof})
		req.Coverage.Capabilities = append(req.Coverage.Capabilities, inventory.CapabilityEvidence{Target: key,
			SourceDigest: req.Roster.SourceDigest, ScenarioDigest: e.Release.Digest, Scope: domain.NodeRuntime, Effect: domain.Observe, Window: eligibility, Verified: true})
		req.Coverage.Expectations = append(req.Coverage.Expectations, inventory.OperationExpectation{Target: key, IntentRevision: req.Roster.IntentRevision,
			ScenarioDigest: e.Release.Digest, Scope: domain.NodeRuntime, Effect: domain.Observe, PlanDigest: t.PlanDigest,
			Generation: uint64(e.Generation), RecoveryEpoch: uint64(e.RecoveryEpoch), RequiredHooks: hooks})
	}
	req.PinnedTargetDigest = e.TargetDigest
	if computed, err := fleet.TargetDigest(req.Roster, req.Assignments); err != nil || computed != req.PinnedTargetDigest {
		return errors.New("live OBSERVE target and Registry B assignments differ from enrollment pin")
	}
	return nil
}

type fleetPresenceRow struct {
	pin      observePin
	fact     fleet.ObservePresence
	view     observation.AgentPresence
	identity observation.AgentIdentity
}

func withdrawExpiredFleetPresence(facts []fleet.ObservePresence, issued []fleetPresenceRow) error {
	expired := false
	for i, row := range issued {
		if !facts[i].ReaderExpired {
			if _, current := row.view.Current(row.identity); !current {
				facts[i].ReaderExpired = true
				expired = true
			}
		}
	}
	if expired {
		return errObserveReaderExpired
	}
	return nil
}

func readFleetPresence(ctx context.Context, e observeEnrollment, roster inventory.SnapshotInput) ([]fleetPresenceRow, error) {
	cutoff := time.UnixMilli(int64(roster.Window.ExpiresAt)).Add(-time.Second)
	if !time.Now().Before(cutoff) || len(e.Presence) == 0 {
		return nil, nil
	}
	type node struct{ uid, boot string }
	allowed := make(map[node]bool)
	for _, t := range roster.Targets {
		allowed[node{t.Key.NodeUID, t.Key.BootID}] = true
	}
	type probe struct {
		pin observePin
		cfg observation.AgentPresenceConfig
	}
	probes := make([]probe, 0, len(e.Presence))
	for _, pin := range e.Presence {
		raw, err := pin.read()
		if err != nil {
			continue
		}
		cfg, err := observation.DecodeAgentPresenceConfig(raw)
		if err != nil {
			return nil, err
		}
		id := cfg.Enrollment.AgentIdentity
		key := node{id.NodeUID, id.BootID}
		if id.ClusterUID != e.ClusterUID || id.TenantID != e.TenantID || !allowed[key] {
			return nil, errors.New("presence enrollment differs from the pinned OBSERVE nodes")
		}
		allowed[key] = false
		probes = append(probes, probe{pin, cfg})
	}
	ctx, cancel := context.WithDeadline(ctx, cutoff)
	defer cancel()
	type acquired struct {
		view observation.AgentPresence
		pos  int
	}
	results := make(chan acquired, len(probes))
	for i, p := range probes {
		go func() {
			view, _ := observation.ReadAgentPresence(ctx, p.cfg, nil)
			results <- acquired{view, i}
		}()
	}
	var present []fleetPresenceRow
	for range probes {
		got := <-results
		p := probes[got.pos]
		if observed, ok := got.view.Current(p.cfg.Enrollment.AgentIdentity); ok {
			window := fleetWindow(observed.ObservedAt, observed.ValidUntil)
			if window.ObservedAt < window.ExpiresAt {
				present = append(present, fleetPresenceRow{pin: p.pin, view: got.view, identity: p.cfg.Enrollment.AgentIdentity,
					fact: fleet.ObservePresence{ClusterUID: observed.ClusterUID, NodeUID: observed.NodeUID, BootID: observed.BootID,
						AgentID: observed.AgentID, Epoch: observed.Epoch, EnrollmentDigest: p.pin.Digest, Window: window}})
			}
		}
	}
	slices.SortFunc(present, func(a, b fleetPresenceRow) int { return strings.Compare(a.fact.NodeUID, b.fact.NodeUID) })
	return present, nil
}
