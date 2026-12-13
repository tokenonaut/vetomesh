package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"github.com/tokenonaut/vetomesh/internal/roster"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

type rosterPreparation func(observation.ExpectedRosterView, time.Time) ([]byte, time.Time, error)

// This installation binds a namespace roster to the administrator's current
// intent scope. It carries no authority to adopt a runtime or change a target.
type expectedRosterEnrollment struct {
	Origin         string    `json:"origin"`
	Namespace      string    `json:"namespace"`
	TenantID       string    `json:"tenantID"`
	ClusterUID     string    `json:"clusterUID"`
	IntentRevision uint64    `json:"intentRevision"`
	IntentDigest   string    `json:"intentDigest"`
	TrustRevision  uint64    `json:"trustRevision"`
	ValidUntil     time.Time `json:"validUntil"`
}

func expectedRoster(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("expected-roster", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	enrollment := flags.String("enrollment", "", "administrator enrollment for one target namespace")
	ca := flags.String("kube-ca", "", "pinned Kubernetes API CA PEM file")
	podToken := flags.String("pod-list-token", "", "namespace-scoped Pod LIST/WATCH token file")
	nodeToken := flags.String("node-list-token", "", "Node LIST/WATCH token file")
	presenceFile := flags.String("presence", "", "optional agent presence enrollment for one roster node and boot")
	snapshot := flags.String("console-snapshot", "", "approved unsigned Kubernetes inventory")
	source := flags.String("console-source", "", "assigned console source ID")
	if err := flags.Parse(args); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			return errors.New("invalid expected-roster arguments")
		}
		_, err = io.WriteString(out, "usage: vetomesh-operator expected-roster --enrollment FILE --kube-ca FILE --pod-list-token FILE --node-list-token FILE [--presence FILE | --console-snapshot FILE --console-source ID]\n")
		return err
	}
	if flags.NArg() != 0 || *enrollment == "" || *ca == "" || *podToken == "" || *nodeToken == "" {
		return errors.New("expected-roster requires administrator enrollment, CA and distinct reader tokens")
	}

	var consoleMode, presenceMode bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "console-snapshot", "console-source":
			consoleMode = true
		case "presence":
			presenceMode = true
		}
	})
	if consoleMode && (*snapshot == "" || *source == "" || presenceMode) {
		return errors.New("console comparison requires a snapshot and source without presence")
	}
	type rosterFile struct {
		path string
		max  int64
		read func(string, int64) ([]byte, error)
	}
	files := []rosterFile{
		{*enrollment, scenario.MaxInputBytes, readTargetInput},
		{*ca, 256 << 10, operator.ReadKubernetesCredential},
		{*podToken, 16 << 10, operator.ReadKubernetesCredential},
		{*nodeToken, 16 << 10, operator.ReadKubernetesCredential},
	}
	if consoleMode {
		files = append(files, rosterFile{*snapshot, consoleSnapshotLimit, oci.ReadLocalArtifact})
	}
	data := make([][]byte, len(files))
	for i, file := range files {
		raw, err := file.read(file.path, file.max)
		if err != nil {
			return errors.New("cannot read expected-roster administrator inputs")
		}
		data[i] = raw
	}
	var installed expectedRosterEnrollment
	if err := readJSON(bytes.NewReader(data[0]), &installed); err != nil {
		return errors.New("invalid expected-roster administrator enrollment")
	}
	digest, err := hex.DecodeString(strings.TrimPrefix(installed.IntentDigest, "sha256:"))
	if err != nil || len(digest) != 32 || installed.IntentDigest != "sha256:"+hex.EncodeToString(digest) {
		return errors.New("invalid expected-roster intent digest")
	}
	var prepare rosterPreparation
	if consoleMode {
		prepare, err = prepareConsoleRoster(data[len(data)-1], installed.TenantID, *source, time.Now())
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	view, err := observation.ReadExpectedRoster(ctx, observation.ExpectedRosterReadConfig{
		Origin: installed.Origin, Namespace: installed.Namespace, TenantID: installed.TenantID,
		ClusterUID: installed.ClusterUID, IntentRevision: installed.IntentRevision, IntentDigest: [32]byte(digest),
		TrustRevision: installed.TrustRevision, ValidUntil: installed.ValidUntil, KubernetesCA: data[1],
		PodToken: strings.TrimSpace(string(data[2])), NodeToken: strings.TrimSpace(string(data[3])),
	})
	if err != nil {
		return err
	}
	current, err := roster.JoinExpected(view)
	if err != nil {
		return err
	}
	recheckInputs := func() error {
		for i := len(files) - 1; i >= 0; i-- {
			file := files[i]
			raw, err := file.read(file.path, file.max)
			if err != nil || !bytes.Equal(raw, data[i]) {
				return errors.New("expected-roster administrator inputs changed during collection")
			}
		}
		return nil
	}
	if prepare != nil {
		body, deadline, err := prepare(view, time.UnixMilli(int64(current.ExpiresAt())))
		if err != nil {
			return err
		}
		if err := recheckInputs(); err != nil {
			return err
		}
		// Commit the immutable bytes at a guarded instant. Never perform
		// serialization or transport while holding the source locks.
		var committed []byte
		if err := view.WithCurrentUntil(func(now, cutoff time.Time) error {
			if !now.Before(deadline) || cutoff.Before(deadline) {
				return roster.ErrStale
			}
			committed = body
			return nil
		}); err != nil {
			return err
		}
		n, err := out.Write(committed)
		if err == nil && n != len(committed) {
			return io.ErrShortWrite
		}
		return err
	}
	var presence *presenceDiagnostic
	var presenceView observation.AgentPresence
	var presenceID observation.AgentIdentity
	var presenceEnrollment []byte
	if *presenceFile != "" {
		presence = &presenceDiagnostic{State: "UNAVAILABLE"}
		cfg, originalEnrollment, loadErr := readPresenceConfig(*presenceFile)
		if loadErr == nil {
			presenceEnrollment = originalEnrollment
			presenceID = cfg.Enrollment.AgentIdentity
			original, listErr := view.Read()
			if listErr != nil {
				return listErr
			}
			if presenceID.TenantID == installed.TenantID && presenceID.ClusterUID == installed.ClusterUID {
				for _, n := range original.Nodes {
					if !n.Deleting && n.UID == presenceID.NodeUID && n.BootID == presenceID.BootID {
						// Leave time to publish membership even if no agent answers.
						cutoff := original.ValidUntil.Add(-time.Second)
						if time.Now().Before(cutoff) {
							attempt, stop := context.WithDeadline(ctx, cutoff)
							presenceView, _ = observation.ReadAgentPresence(attempt, cfg, nil)
							stop()
						}
						break
					}
				}
			}
		}
	}
	type expectedMember struct {
		PodUID string        `json:"podUID"`
		Slot   string        `json:"slot"`
		Reason roster.Reason `json:"reason"`
	}
	members := make([]expectedMember, 0)
	for _, member := range current.Members() {
		members = append(members, expectedMember{member.Expected.PodUID, member.Expected.Slot, member.Reason})
	}
	report := struct {
		EvidenceState        string              `json:"evidenceState"`
		Namespace            string              `json:"namespace"`
		ClusterUID           string              `json:"clusterUID"`
		IntentRevision       uint64              `json:"intentRevision"`
		IntentDigest         string              `json:"intentDigest"`
		PodResourceVersion   string              `json:"podResourceVersion"`
		NodeResourceVersion  string              `json:"nodeResourceVersion"`
		ObservedAt           time.Time           `json:"observedAt"`
		PublishedAt          time.Time           `json:"publishedAt"`
		ValidUntil           time.Time           `json:"validUntil"`
		RosterDigest         string              `json:"rosterDigest"`
		Members              []expectedMember    `json:"members"`
		AgentPresence        *presenceDiagnostic `json:"agentPresence,omitempty"`
		AccountingReady      bool                `json:"accountingReady"`
		ActivationAuthorized bool                `json:"activationAuthorized"`
	}{
		EvidenceState: "EXPECTED_ROSTER", Namespace: installed.Namespace, ClusterUID: installed.ClusterUID,
		IntentRevision: installed.IntentRevision, IntentDigest: installed.IntentDigest,
		PodResourceVersion: current.Pods().ResourceVersion, NodeResourceVersion: current.Nodes().ResourceVersion,
		ObservedAt: time.UnixMilli(int64(current.EvaluatedAt())).UTC(), ValidUntil: time.UnixMilli(int64(current.ExpiresAt())).UTC(),
		RosterDigest: current.Digest(), Members: members, AccountingReady: current.AccountingReady(), AgentPresence: presence,
	}
	if err := recheckInputs(); err != nil {
		return err
	}
	presenceCurrent := len(presenceEnrollment) != 0 && observation.AgentPresenceInputCurrent(*presenceFile, presenceEnrollment)
	if err := view.WithCurrentUntil(func(now, cutoff time.Time) error {
		if !now.Before(report.ValidUntil) || cutoff.Before(report.ValidUntil) {
			return roster.ErrStale
		}
		// Commit the report under the source guards. The output writer only
		// transports this immutable point-in-time diagnostic.
		report.PublishedAt = now.UTC()
		if presenceCurrent {
			*presence = describePresence(presenceView, presenceID)
		}
		return nil
	}); err != nil {
		return err
	}
	if presence != nil && presence.Presence != nil && !observation.AgentPresenceInputCurrent(*presenceFile, presenceEnrollment) {
		*presence = presenceDiagnostic{State: "UNAVAILABLE"}
	}
	return json.NewEncoder(out).Encode(report)
}
