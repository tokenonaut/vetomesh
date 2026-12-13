package nodesource

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

const MarkerRedactionProfile = "tetragon-1.8-vm34-marker-v1"

var (
	markerNonce = regexp.MustCompile("^vm34-[a-f0-9]{24}$")
	containerID = regexp.MustCompile("^containerd://[a-f0-9]{64}$")
	errMarker   = errors.New("invalid enrolled marker capture report")
)

type timing struct {
	Start    int64 `json:"startNs"`
	End      int64 `json:"finishNs"`
	CRIStart int64 `json:"criStartMs"`
	CRIEnd   int64 `json:"criFinishMs"`
}

func (t timing) valid() bool {
	return t.Start > 0 && t.Start <= t.End && t.Start/1e6 <= t.CRIStart && t.CRIStart <= t.CRIEnd && t.CRIEnd <= t.End/1e6
}

type captureSource struct {
	Marker      string  `json:"marker"`
	NodeUID     string  `json:"nodeUID"`
	BootID      string  `json:"bootID"`
	PodUID      string  `json:"podUID"`
	ContainerID string  `json:"containerID"`
	Device      uint64  `json:"device"`
	Inode       uint64  `json:"inode"`
	BirthSecond int64   `json:"birthSecond"`
	BirthNano   *uint32 `json:"birthNano"`
	Start       int64   `json:"start"`
	End         int64   `json:"end"`
	Digest      string  `json:"nativeSHA256"`
}

type markerCapture struct {
	Before            timing        `json:"before"`
	After             timing        `json:"after"`
	ExecStart         int64         `json:"execStartNs"`
	ExecEnd           int64         `json:"execFinishNs"`
	EventUTC          string        `json:"eventUTC"`
	Acquired          int64         `json:"acquiredNs"`
	IdentitiesMatched bool          `json:"identitiesMatched"`
	Exit              *int          `json:"execExit"`
	Source            captureSource `json:"source"`
}

func (s *Source) readCapture() (markerCapture, [sha256.Size]byte, error) {
	var c markerCapture
	f, err := s.openInput(s.cfg.MarkerCapture)
	if err != nil {
		return c, [sha256.Size]byte{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return c, [sha256.Size]byte{}, errMarker
	}
	if s.cfg.RedactionProfile == ProjectedMarkerRedactionProfile && st.Mode() != 0640 ||
		s.cfg.RedactionProfile != ProjectedMarkerRedactionProfile && st.Mode().Perm() != 0600 {
		return c, [sha256.Size]byte{}, errMarker
	}
	const limit = 8 << 10
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit || !decode(raw, &c) {
		return c, [sha256.Size]byte{}, errMarker
	}
	return c, sha256.Sum256(raw), nil
}

type markerEvent struct {
	Node string    `json:"node_name"`
	Time time.Time `json:"time"`
	Exec struct {
		Process struct {
			Binary    string   `json:"binary"`
			Arguments string   `json:"arguments"`
			Pod       eventPod `json:"pod"`
		} `json:"process"`
	} `json:"process_exec"`
}

func markerMatch(raw []byte, cfg Config, now time.Time) (markerEvent, bool) {
	var event markerEvent
	if !decode(raw, &event) {
		return event, false
	}
	return event, event.matches(cfg, now)
}

func (event markerEvent) matches(cfg Config, now time.Time) bool {
	node, namespace, pod, slot := "vm34-node", "vm34", "vm34-observer", "target"
	p := event.Exec.Process
	nonceMatches := markerNonce.MatchString(p.Arguments)
	if enrolled := cfg.ProjectedMarker; enrolled != nil {
		node, namespace, pod, slot = enrolled.Node, enrolled.Namespace, enrolled.Pod, enrolled.Slot
		nonceMatches = p.Arguments == enrolled.Marker
	}
	e := cfg.Enrollment
	return event.Node == node && !event.Time.Before(cfg.NotBefore) && !event.Time.After(now) &&
		(p.Binary == "/bin/echo" || p.Binary == "/bin/busybox") && nonceMatches &&
		p.Pod.Namespace == namespace && p.Pod.Name == pod && p.Pod.UID == e.PodUID &&
		p.Pod.Container.Name == slot &&
		(p.Pod.Container.ID == e.ContainerID || p.Pod.Container.ID == strings.TrimPrefix(e.ContainerID, "containerd://"))
}

func (c markerCapture) matches(cfg Config, ref RecordOrigin, event markerEvent, now time.Time) bool {
	timeFromCapture, err := time.Parse(time.RFC3339Nano, c.EventUTC)
	if err != nil || !strings.HasSuffix(c.EventUTC, "Z") || !timeFromCapture.Equal(event.Time) {
		return false
	}
	observed := event.Time.UnixNano()
	src, enrolled := c.Source, cfg.Enrollment
	return c.IdentitiesMatched && c.Exit != nil && *c.Exit == 0 && c.Before.valid() && c.After.valid() &&
		c.Before.End <= c.ExecStart && c.ExecStart <= observed && observed <= c.ExecEnd &&
		c.ExecEnd <= c.After.Start && c.After.End <= c.Acquired && c.Acquired <= now.UnixNano() &&
		c.Acquired-c.Before.Start <= int64(8*time.Second) && src.Marker == event.Exec.Process.Arguments &&
		src.NodeUID == enrolled.NodeUID && src.BootID == enrolled.BootID && src.PodUID == enrolled.PodUID &&
		src.ContainerID == enrolled.ContainerID && src.Device == ref.Device && src.Inode == ref.Inode &&
		src.BirthSecond == ref.BirthSecond && src.BirthNano != nil && *src.BirthNano == ref.BirthNano &&
		src.Start == ref.Start && src.End == ref.End && src.Digest == hex.EncodeToString(ref.NativeSHA256[:])
}

func (s *Source) readMarker(ctx context.Context, state cursorState, next position, raw []byte) (Result, error) {
	now := time.Now()
	pending := intent{Next: next, Native: raw}
	var event markerEvent
	if s.cfg.RedactionProfile == ProjectedMarkerRedactionProfile {
		event, pending.Native = projectMarker(raw, s.cfg, now)
		pending.SourceBytes = len(raw) + 1
	} else {
		var match bool
		event, match = markerMatch(raw, s.cfg, now)
		if !match {
			return s.exclude(state, next)
		}
	}
	if pending.Native == nil {
		return s.exclude(state, next)
	}
	c, captureSHA256, err := s.readCapture()
	if errors.Is(err, os.ErrNotExist) {
		// The capture helper publishes its proof after the observation.
		return Result{}, nil
	}
	if err != nil {
		return Result{}, err
	}
	ref := origin(state.File, state.Position.Offset, next.Offset, raw)
	if !c.matches(s.cfg, ref, event, time.Now()) {
		return s.exclude(state, next)
	}
	if pending.SourceBytes == 0 {
		pending.Marker = &c
	} else {
		pending.SourceDigests = &sourceDigests{
			Record: hex.EncodeToString(ref.NativeSHA256[:]), Capture: hex.EncodeToString(captureSHA256[:]),
		}
	}
	return s.reserve(ctx, state, &pending)
}
