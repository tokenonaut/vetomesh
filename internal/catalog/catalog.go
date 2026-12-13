// Package catalog indexes release locations for discovery. Its records carry no authority.
package catalog

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
)

const (
	maxRows       = 100_000
	maxIndexBytes = 32 << 20
	maxLineBytes  = 4096
)

type Release struct {
	ScenarioID string `json:"scenarioId"`
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
}

func (r Release) valid() bool {
	if scenario.ValidateDefinition("Identifier", r.ScenarioID) != nil || scenario.ValidateDefinition("Sha256Digest", r.Digest) != nil {
		return false
	}
	_, err := location.Parse(r.Repository)
	return err == nil
}

func compare(a, b Release) int {
	return cmp.Or(cmp.Compare(a.ScenarioID, b.ScenarioID), cmp.Compare(a.Repository, b.Repository), cmp.Compare(a.Digest, b.Digest))
}

// Index is an immutable snapshot. The zero value serves an empty catalog.
type Index struct {
	releases []Release
	snapshot [sha256.Size]byte
}

// Load reads a bounded NDJSON index. An invalid row rejects the entire snapshot.
func Load(r io.Reader) (*Index, error) {
	if r == nil {
		return nil, errors.New("missing catalog index")
	}
	var index Index
	scenarioByDigest := make(map[string]string)
	limited := &io.LimitedReader{R: r, N: maxIndexBytes + 1}
	hash := sha256.New()
	scanner := bufio.NewScanner(io.TeeReader(limited, hash))
	scanner.Buffer(make([]byte, maxLineBytes), maxLineBytes)
	for scanner.Scan() {
		if len(index.releases) >= maxRows {
			return nil, errors.New("too many catalog entries")
		}
		doc, err := scenario.Read(bytes.NewReader(scanner.Bytes()), scenario.JSON)
		var fields map[string]string
		if err != nil || json.Unmarshal(doc.JSON(), &fields) != nil || len(fields) != 3 {
			return nil, fmt.Errorf("invalid catalog object at line %d", len(index.releases)+1)
		}
		item := Release{ScenarioID: fields["scenarioId"], Repository: fields["repository"], Digest: fields["digest"]}
		if !item.valid() {
			return nil, fmt.Errorf("invalid release location at line %d", len(index.releases)+1)
		}
		if previous, found := scenarioByDigest[item.Digest]; found && previous != item.ScenarioID {
			return nil, fmt.Errorf("conflicting scenario ID for manifest digest at line %d", len(index.releases)+1)
		}
		scenarioByDigest[item.Digest] = item.ScenarioID
		index.releases = append(index.releases, item)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read catalog: %w", err)
	}
	if limited.N == 0 {
		return nil, errors.New("catalog exceeds snapshot limit")
	}
	slices.SortFunc(index.releases, compare)
	for i := 1; i < len(index.releases); i++ {
		if index.releases[i-1] == index.releases[i] {
			return nil, errors.New("duplicate catalog release")
		}
	}
	copy(index.snapshot[:], hash.Sum(nil))
	return &index, nil
}
