package inventory

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

const MaxPackageListBytes = 4 << 20

type packageRow struct {
	name, version, arch string
}

func (r packageRow) valid() bool {
	for _, field := range []string{r.name, r.version, r.arch} {
		if len(field) == 0 || len(field) > 512 {
			return false
		}
		for i := range len(field) {
			if field[i] < '!' || field[i] > '~' {
				return false
			}
		}
	}
	header := oneOf(strings.ToLower(r.name), "name", "package") &&
		oneOf(strings.ToLower(r.version), "version", "full-version") &&
		oneOf(strings.ToLower(r.arch), "arch", "architecture")
	return !header
}

// AddPackages attaches an approved package database listing for one filesystem.
// The list describes installations only. Existing usage observations stay intact.
func AddPackages(s model.Snapshot, hostID, bootID, root, distribution, ecosystem string, count int, list []byte) (model.Snapshot, error) {
	if err := Validate(s); err != nil {
		return model.Snapshot{}, err
	}
	if !slices.ContainsFunc(s.Hosts, func(h model.Host) bool {
		return h.ID == hostID && h.BootID == bootID && h.Status == "ONLINE" && reported(h.SoftwareState)
	}) {
		return model.Snapshot{}, errors.New("host outside package reporting scope")
	}
	if !oneOf(ecosystem, "DEB", "RPM", "APK") || len(root) > 512 || len(distribution) > 512 ||
		!text(root, distribution) || strings.TrimSpace(root) != root || strings.TrimSpace(distribution) != distribution {
		return model.Snapshot{}, errors.New("invalid package database identity")
	}
	pending, err := packageRows(count, list)
	if err != nil {
		return model.Snapshot{}, err
	}
	// Preserve the IDs of existing installations, including any consumer links.
	for _, c := range s.Software {
		if c.HostID != hostID || c.Root != root || c.Kind != "INSTALLED" || c.Ecosystem != ecosystem {
			continue
		}
		row := packageRow{c.Name, c.Version, c.Arch}
		if !pending[row] || c.Distribution != distribution {
			return model.Snapshot{}, errors.New("package list conflicts with an existing installation")
		}
		delete(pending, row)
	}
	// Sorting establishes a reproducible encoding, never vendor version order.
	rows := slices.Collect(maps.Keys(pending))
	slices.SortFunc(rows, func(a, b packageRow) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.version, b.version), cmp.Compare(a.arch, b.arch))
	})
	s.Software = slices.Grow(slices.Clip(s.Software), len(rows))
	// The repeated encoded fields alone give a lower bound before the caller
	// encodes and checks the full report. Never expand oversized root metadata.
	budget := MaxPackageListBytes
	for _, row := range rows {
		key, err := json.Marshal([7]string{hostID, root, distribution, ecosystem, row.name, row.version, row.arch})
		if err != nil || len(key) > budget {
			return model.Snapshot{}, errors.New("package identities exceed report limit")
		}
		budget -= len(key)
		s.Software = append(s.Software, model.Software{
			ID: fmt.Sprintf("pkg-%x", sha256.Sum256(key)), Kind: "INSTALLED",
			HostID: hostID, Root: root, Distribution: distribution, Ecosystem: ecosystem,
			Name: row.name, Version: row.version, Arch: row.arch, Provenance: "PACKAGE_DB:" + ecosystem,
		})
	}
	if err := Validate(s); err != nil {
		return model.Snapshot{}, err
	}
	return s, nil
}

func packageRows(count int, list []byte) (set[packageRow], error) {
	if len(list) > MaxPackageListBytes || count < 0 || count > 16384 || len(list) != 0 && list[len(list)-1] != '\n' {
		return nil, errors.New("invalid package list size or termination")
	}
	rows := make(set[packageRow], count)
	for line := range strings.Lines(string(list)) {
		name, rest, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		version, arch, _ := strings.Cut(rest, "\t")
		row := packageRow{name, version, arch}
		if len(rows) >= count || !row.valid() || !rows.add(row) {
			return nil, errors.New("invalid, duplicate or extra package row")
		}
	}
	if len(rows) != count {
		return nil, errors.New("missing package rows")
	}
	return rows, nil
}
