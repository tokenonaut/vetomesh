package model

// Checkpoint is an unsigned commitment to one enrolled stream and its local
// drafts. It has value only when compared with an independently retained copy.
type Checkpoint struct {
	Version          string `json:"version"`
	ScopeDigest      string `json:"scopeDigest"`
	SourceKeyID      string `json:"sourceKeyId"`
	ReportCount      int    `json:"reportCount"`
	Revision         int64  `json:"revision"`
	CompleteRevision int64  `json:"completeRevision"`
	ChainDigest      string `json:"chainDigest"`
	DraftCount       int    `json:"draftCount"`
	DraftDigest      string `json:"draftDigest"`
}

// StreamStatus describes a successful read at one instant. An empty or
// partial source and an expired complete cut are independent of availability.
type StreamStatus struct {
	Storage           string `json:"storage"`
	Signed            bool   `json:"signed"`
	Revision          int64  `json:"revision"`
	CompleteRevision  int64  `json:"completeRevision"`
	Freshness         string `json:"freshness"`
	CompleteFreshness string `json:"completeFreshness"`
}
