package nodesource

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/util/validation"
)

// ProjectedMarkerRedactionProfile accepts a labeled v1.8 response and projects
// the approved observation before the local WAL boundary.
const ProjectedMarkerRedactionProfile = "tetragon-1.8-marker-projection-v1"

// ProjectedMarkerEnrollment is independently provisioned with the source.
type ProjectedMarkerEnrollment struct {
	Node, Namespace, Pod, Slot, Marker string
	CRISocket                          string
	CRIPeerUID                         *uint32
	RuntimeVersion                     string
}

var (
	projectedNonce = regexp.MustCompile(`^vetomesh-[a-f0-9]{24}$`)
	runtimePin     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$`)
	sourceSHA256   = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func (p *ProjectedMarkerEnrollment) valid() bool {
	return p != nil && projectedNonce.MatchString(p.Marker) &&
		len(validation.IsDNS1123Subdomain(p.Node)) == 0 && len(validation.IsDNS1123Label(p.Namespace)) == 0 &&
		len(validation.IsDNS1123Subdomain(p.Pod)) == 0 && len(validation.IsDNS1123Label(p.Slot)) == 0 &&
		p.CRIPeerUID != nil && *p.CRIPeerUID != 0 && runtimePin.MatchString(p.RuntimeVersion) &&
		filepath.IsAbs(p.CRISocket) && filepath.Clean(p.CRISocket) == p.CRISocket &&
		len(p.CRISocket) < 108 && p.CRISocket != "/" && !strings.ContainsRune(p.CRISocket, 0)
}

func projectMarker(raw []byte, cfg Config, now time.Time) (markerEvent, []byte) {
	var response struct {
		markerEvent
		Labels json.RawMessage `json:"node_labels"`
	}
	if !utf8.Valid(raw) || !decode(raw, &response) || !validNodeLabels(response.Labels) ||
		response.Time.IsZero() || !time.Unix(0, response.Time.UnixNano()).Equal(response.Time) ||
		!response.markerEvent.matches(cfg, now) {
		return markerEvent{}, nil
	}
	native, err := json.Marshal(response.markerEvent)
	if err != nil {
		return markerEvent{}, nil
	}
	return response.markerEvent, native
}

func validNodeLabels(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	var labels map[string]*string
	if !decode(raw, &labels) || labels == nil || len(labels) > 64 {
		return false
	}
	for key, value := range labels {
		// A Kubernetes label name can carry a 253-byte DNS prefix.
		if len(key) == 0 || len(key) > 317 || value == nil || len(*value) > 63 {
			return false
		}
	}
	return true
}

// A projected reservation can cross the WAL boundary only while the original
// export and the fixed local capture can still prove its exact source range.
func (s *Source) provePendingProjection(state cursorState, pending *intent) error {
	f, err := s.openInput(s.cfg.ExportPath)
	if err != nil {
		return errOrigin
	}
	defer f.Close()
	id, size, err := exportIdentity(f)
	if err != nil || id != state.File || size < pending.Next.Offset {
		return errOrigin
	}
	start := state.Position.Offset
	prior, err := s.anchor(f, start)
	if err != nil || prior != state.Position.Anchor {
		return errOrigin
	}
	var buf [maxLine + 1]byte
	frame := buf[:pending.SourceBytes]
	if _, err := f.ReadAt(frame, start); err != nil || bytes.IndexByte(frame, '\n') != len(frame)-1 {
		return errOrigin
	}
	next, err := s.anchor(f, pending.Next.Offset)
	if err != nil || next != pending.Next.Anchor {
		return errOrigin
	}
	raw := frame[:len(frame)-1]
	now := time.Now()
	event, native := projectMarker(raw, s.cfg, now)
	ref := origin(id, start, pending.Next.Offset, raw)
	c, captureSHA256, err := s.readCapture()
	if err != nil || !bytes.Equal(native, pending.Native) ||
		pending.SourceDigests.Record != hex.EncodeToString(ref.NativeSHA256[:]) ||
		pending.SourceDigests.Capture != hex.EncodeToString(captureSHA256[:]) ||
		!c.matches(s.cfg, ref, event, now) {
		return errOrigin
	}
	return nil
}
