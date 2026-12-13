package kubeinventory

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

const maxPodSlotEntries = 128

// podSlot is an original LIST identity hint, not an authenticated runtime claim.
type podSlot struct {
	kind, name, reportedContainerID string
}

type podSlotEntry struct {
	Name        string `json:"name"`
	ContainerID string `json:"containerID"`
}

func readPodSlotEntries(raw json.RawMessage) ([]podSlotEntry, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('[') {
		return nil, ErrProtocol
	}
	var entries []podSlotEntry
	for dec.More() {
		if len(entries) == maxPodSlotEntries {
			return nil, ErrLimit
		}
		var entry podSlotEntry
		if err := dec.Decode(&entry); err != nil || !validNamespace(entry.Name) {
			return nil, ErrProtocol
		}
		entries = append(entries, entry)
	}
	if token, err := dec.Token(); err != nil || token != json.Delim(']') {
		return nil, ErrProtocol
	}
	return entries, nil
}

func (o object) declaredPodSlots() ([]podSlot, error) {
	groups := [...]struct {
		kind               string
		declared, statuses json.RawMessage
	}{
		{"regular", o.Spec.Containers, o.Status.ContainerStatuses},
		{"init", o.Spec.InitContainers, o.Status.InitContainerStatuses},
		{"ephemeral", o.Spec.EphemeralContainers, o.Status.EphemeralContainerStatuses},
	}
	var slots []podSlot
	declaredNames := make(map[string]struct{})
	for _, group := range groups {
		declared, err := readPodSlotEntries(group.declared)
		if err != nil {
			return nil, err
		}
		statuses, err := readPodSlotEntries(group.statuses)
		if err != nil {
			return nil, err
		}
		indices := make(map[string]int, len(declared))
		for _, entry := range declared {
			if _, duplicate := declaredNames[entry.Name]; duplicate {
				return nil, ErrProtocol
			}
			declaredNames[entry.Name] = struct{}{}
			indices[entry.Name] = len(slots)
			slots = append(slots, podSlot{kind: group.kind, name: entry.Name})
		}
		for _, status := range statuses {
			i, found := indices[status.Name]
			if !found || (status.ContainerID != "" && !validToken(status.ContainerID, 512)) {
				return nil, ErrProtocol
			}
			delete(indices, status.Name) // also rejects a duplicate empty status
			slots[i].reportedContainerID = status.ContainerID
		}
	}
	slices.SortFunc(slots, func(a, b podSlot) int { return strings.Compare(a.name, b.name) })
	return slots, nil
}
