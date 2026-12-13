// Package model defines the v1alpha1 console projection. Source reports carry no runtime authority.
package model

import "time"

const MaxIDBytes = 512

type Snapshot struct {
	APIVersion   string       `json:"apiVersion"`
	TenantID     string       `json:"tenantId"`
	SourceID     string       `json:"sourceId"`
	SnapshotID   string       `json:"snapshotId"`
	Revision     int64        `json:"revision"`
	AsOf         time.Time    `json:"asOf"`
	ExpiresAt    time.Time    `json:"expiresAt"`
	Completeness string       `json:"completeness"`
	Gaps         []string     `json:"gaps"`
	Systems      []System     `json:"systems"`
	Hosts        []Host       `json:"hosts"`
	Entities     []Entity     `json:"entities"`
	Software     []Software   `json:"software"`
	Usages       []Usage      `json:"usages"`
	Policies     []Policy     `json:"policies"`
	Assignments  []Assignment `json:"assignments"`
	Alerts       []Alert      `json:"alerts"`
	Recovery     Recovery     `json:"recovery"`
}

type System struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Owner            string   `json:"owner"`
	Scope            string   `json:"scope"`
	SelectorRevision string   `json:"selectorRevision"`
	EntityIDs        []string `json:"entityIds"`
}

type Host struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Kind          string   `json:"kind"`
	BootID        string   `json:"bootId"`
	ClusterUID    string   `json:"clusterUid"`
	NodeUID       string   `json:"nodeUid"`
	OS            string   `json:"os"`
	Version       string   `json:"version"`
	Arch          string   `json:"arch"`
	Kernel        string   `json:"kernel"`
	Runtime       string   `json:"runtime"`
	AgentVersion  string   `json:"agentVersion"`
	Status        string   `json:"status"`
	LastSeen      string   `json:"lastSeen"`
	EntitiesState string   `json:"entitiesState"`
	SoftwareState string   `json:"softwareState"`
	UsagesState   string   `json:"usagesState"`
	Gaps          []string `json:"gaps"`
}

type Entity struct {
	ID           string   `json:"id"`
	HostID       string   `json:"hostId"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	PlacementID  string   `json:"placementId"`
	ParentID     string   `json:"parentId"`
	OwnerID      string   `json:"ownerId"`
	Namespace    string   `json:"namespace"`
	UID          string   `json:"uid"`
	ContainerID  string   `json:"containerId"`
	Role         string   `json:"role"`
	Image        string   `json:"image"`
	ImageDigest  string   `json:"imageDigest"`
	Root         string   `json:"root"`
	StartedAt    string   `json:"startedAt"`
	User         string   `json:"user"`
	Path         string   `json:"path"`
	BuildID      string   `json:"buildId"`
	Status       string   `json:"status"`
	Group        string   `json:"group"`
	PID          int      `json:"pid"`
	NamespacePID int      `json:"namespacePid"`
	Restarts     int      `json:"restarts"`
	Dependencies []string `json:"dependencies"`
}

type Software struct {
	ID           string   `json:"id"`
	HostID       string   `json:"hostId"`
	Root         string   `json:"root"`
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Ecosystem    string   `json:"ecosystem"`
	Arch         string   `json:"arch"`
	Distribution string   `json:"distribution"`
	PURL         string   `json:"purl"`
	Supplier     string   `json:"supplier"`
	License      string   `json:"license"`
	Provenance   string   `json:"provenance"`
	Path         string   `json:"path"`
	Digest       string   `json:"digest"`
	BuildID      string   `json:"buildId"`
	Reason       string   `json:"reason"`
	Dependencies []string `json:"dependencies"`
}

type Usage struct {
	EntityID   string `json:"entityId"`
	SoftwareID string `json:"softwareId"`
	Kind       string `json:"kind"`
	Version    string `json:"version"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	BuildID    string `json:"buildId"`
	Source     string `json:"source"`
	ObservedAt string `json:"observedAt"`
	Quality    string `json:"quality"`
}

type Policy struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Owner           string `json:"owner"`
	Version         string `json:"version"`
	Scenario        string `json:"scenario"`
	Digest          string `json:"digest"`
	Effect          string `json:"effect"`
	Operation       string `json:"operation"`
	Maturity        string `json:"maturity"`
	RequiresRestart bool   `json:"requiresRestart"`
	Suppressed      bool   `json:"suppressed"`
}

type Assignment struct {
	PolicyID   string `json:"policyId"`
	TargetKind string `json:"targetKind"`
	TargetID   string `json:"targetId"`
	Desired    string `json:"desired"`
	Observed   string `json:"observed"`
	Confirmed  string `json:"confirmed"`
	BootID     string `json:"bootId"`
	ExpiresAt  string `json:"expiresAt"`
	Wave       string `json:"wave"`
	Error      string `json:"error"`
}

type Alert struct {
	OriginSnapshotID string   `json:"originSnapshotId,omitempty"`
	EventID          string   `json:"eventId"`
	IncidentID       string   `json:"incidentId"`
	HostID           string   `json:"hostId"`
	BootID           string   `json:"bootId"`
	EntityID         string   `json:"entityId"`
	PolicyID         string   `json:"policyId"`
	Version          string   `json:"version"`
	Scenario         string   `json:"scenario"`
	Digest           string   `json:"digest"`
	Generation       string   `json:"generation"`
	Effect           string   `json:"effect"`
	Measure          string   `json:"measure"`
	Correlation      string   `json:"correlation"`
	ObservedAt       string   `json:"observedAt"`
	ReceivedAt       string   `json:"receivedAt"`
	Severity         string   `json:"severity"`
	Title            string   `json:"title"`
	Status           string   `json:"status"`
	Evidence         []string `json:"evidence"`
	DeliveryGaps     []string `json:"deliveryGaps,omitempty"`
	Gaps             []string `json:"gaps"`
	Actions          []Action `json:"actions"`
	ReceiptAt        string   `json:"receiptAt"`
	Boundary         string   `json:"boundary"`
	Uncertainty      string   `json:"uncertainty"`
}

type Action struct {
	At      string `json:"at"`
	Actor   string `json:"actor"`
	Measure string `json:"measure"`
	Result  string `json:"result"`
}

type Recovery struct {
	Epoch          string   `json:"epoch"`
	RevokedDigests []string `json:"revokedDigests"`
	Outcome        string   `json:"outcome"`
}

type State struct {
	SourceKeyID      string                       `json:"sourceKeyId,omitempty"`
	RecoveryGap      bool                         `json:"recoveryGap"`
	PolicyVersions   map[string]map[string]Policy `json:"policyVersions"`
	Membership       []Membership                 `json:"membership"`
	Snapshot         *Snapshot                    `json:"snapshot"`
	SnapshotDigest   string                       `json:"snapshotDigest"`
	Freshness        string                       `json:"freshness"`
	History          []Summary                    `json:"history"`
	Alerts           []Event                      `json:"alerts"`
	CanExport        bool                         `json:"canExport"`
	CanProposeSystem bool                         `json:"canProposeSystem"`
	CanProposeHost   bool                         `json:"canProposeHost"`
	Proposals        []Preview                    `json:"proposals"`
}

type Summary struct {
	SnapshotID     string    `json:"snapshotId"`
	Revision       int64     `json:"revision"`
	AsOf           time.Time `json:"asOf"`
	ExpiresAt      time.Time `json:"expiresAt"`
	Completeness   string    `json:"completeness"`
	Gaps           []string  `json:"gaps"`
	SnapshotDigest string    `json:"snapshotDigest"`
}

type Event struct {
	Alert
	SnapshotID string `json:"snapshotId"`
}

type Request struct {
	SnapshotDigest string `json:"snapshotDigest"`
	PolicyID       string `json:"policyId"`
	TargetID       string `json:"targetId"`
	TargetKind     string `json:"targetKind"`
}

type Preview struct {
	Request
	Version              string    `json:"version"`
	Owner                string    `json:"owner"`
	Effect               string    `json:"effect"`
	HostIDs              []string  `json:"hostIds"`
	EntityIDs            []string  `json:"entityIds"`
	SystemIDs            []string  `json:"systemIds"`
	Overlaps             []string  `json:"overlaps"`
	Blockers             []string  `json:"blockers"`
	Allowed              bool      `json:"allowed"`
	ActivationAuthorized bool      `json:"activationAuthorized"`
	CreatedAt            time.Time `json:"createdAt"`
}
