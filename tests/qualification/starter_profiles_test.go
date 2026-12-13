package qualification_test

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/domain"
	kjson "sigs.k8s.io/json"
)

type starterRelease struct {
	Product  string   `json:"product"`
	Advisory string   `json:"advisory"`
	Affected []string `json:"affected"`
	Patched  []string `json:"patched"`
	Release  string   `json:"release"`
	Sources  []string `json:"sources"`
}

type starterProfile struct {
	Category         string           `json:"category"`
	CandidateEffect  *domain.Effect   `json:"candidateEffect"`
	CatalogCases     []string         `json:"catalogCases"`
	Releases         []starterRelease `json:"releases"`
	QualificationGap string           `json:"qualificationGap"`
}

type historicalBuild struct {
	Evidence      string `json:"evidence"`
	Architecture  string `json:"architecture"`
	Kernel        string `json:"kernel"`
	K3s           string `json:"k3s"`
	CRI           string `json:"cri"`
	Tetragon      string `json:"tetragon"`
	TetragonImage string `json:"tetragonImage"`
	Observation   string `json:"observation"`
}

type starterMetadata struct {
	EvidenceMaturity   domain.EvidenceMaturity `json:"evidenceMaturity"`
	LocalValidation    domain.LocalValidation  `json:"localValidation"`
	Applicability      string                  `json:"applicability"`
	Compatibility      string                  `json:"compatibility"`
	QualifiedBuilds    []string                `json:"qualifiedBuilds"`
	QualificationGates map[string]string       `json:"qualificationGates"`
	Profiles           []starterProfile        `json:"profiles"`
	HistoricalBuild    historicalBuild         `json:"historicalBuild"`
}

func TestStarterProfilesKeepCandidateEffectsAndQualificationSeparate(t *testing.T) {
	raw, err := os.ReadFile("testdata/starter-profiles.json")
	if err != nil {
		t.Fatal(err)
	}
	var data starterMetadata
	if issues, err := kjson.UnmarshalStrict(raw, &data); err != nil || len(issues) != 0 {
		t.Fatalf("starter profile metadata: %v, %v", err, issues)
	}
	gates := map[string]string{"G0": "NOT_RUN", "G1": "NOT_RUN", "G2": "NOT_RUN", "G3": "NOT_RUN"}
	if data.EvidenceMaturity != domain.DesignOnly || data.LocalValidation != domain.Untested ||
		data.Applicability != "UNKNOWN" || data.Compatibility != "UNKNOWN" ||
		data.QualifiedBuilds == nil || len(data.QualifiedBuilds) != 0 ||
		!reflect.DeepEqual(data.QualificationGates, gates) {
		t.Fatal("starter metadata claims applicability, compatibility or qualification")
	}

	spec, err := os.ReadFile("../../docs/spec/SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	catalog := readStarterCatalog(t)
	want := []struct {
		category string
		effect   domain.Effect
		cases    []string
	}{
		{"scoped administration access", domain.DenyOperation, []string{"CASE-18"}},
		{"unnecessary child-process behavior (containment in CVE context)", domain.Contain, []string{"CASE-15", "CASE-16"}},
		{"a selected protected file object", domain.DenyOperation, []string{"CASE-04"}},
		{"detection-only signals", domain.Observe, nil},
		{"affected-component inventory plus lifecycle", "", []string{"CASE-14"}},
	}
	if len(data.Profiles) != len(want) {
		t.Fatalf("got %d profiles, want %d", len(data.Profiles), len(want))
	}
	for i, p := range data.Profiles {
		t.Run(want[i].category, func(t *testing.T) {
			effect := domain.Effect("")
			if p.CandidateEffect != nil {
				effect = *p.CandidateEffect
			}
			if p.Category != want[i].category || !strings.Contains(string(spec), p.Category) ||
				effect != want[i].effect || !slices.Equal(p.CatalogCases, want[i].cases) ||
				strings.TrimSpace(p.QualificationGap) == "" {
				t.Fatalf("wrong category, candidate effect, catalog links or open gap: %+v", p)
			}
			for _, id := range p.CatalogCases {
				c, ok := catalog[id]
				if !ok || c.LocalValidation != domain.Untested || c.ProtectionClaim != "NOT_ESTABLISHED" ||
					effect != "" && !slices.Contains(c.CandidateEffects, effect) {
					t.Fatalf("%s cannot support this candidate effect: %+v", id, c)
				}
				for _, cve := range c.CVEIDs {
					if !slices.ContainsFunc(p.Releases, func(r starterRelease) bool { return r.Advisory == cve }) {
						t.Errorf("%s has no release record for %s", id, cve)
					}
				}
			}
			checkStarterReleases(t, i, p.Releases)
		})
	}
	checkStarterHistoricalBuild(t, data.HistoricalBuild)
}

type starterCatalogCase struct {
	ID               string                 `json:"caseId"`
	CVEIDs           []string               `json:"cveIds"`
	CandidateEffects []domain.Effect        `json:"candidateEffects"`
	LocalValidation  domain.LocalValidation `json:"localValidation"`
	ProtectionClaim  string                 `json:"protectionClaim"`
}

func readStarterCatalog(t *testing.T) map[string]starterCatalogCase {
	t.Helper()
	raw, err := os.ReadFile("../../docs/spec/coverage.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Cases []starterCatalogCase `json:"cases"`
	}
	if err := kjson.UnmarshalCaseSensitivePreserveInts(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	result := make(map[string]starterCatalogCase, len(catalog.Cases))
	for _, c := range catalog.Cases {
		result[c.ID] = c
	}
	return result
}

func checkStarterReleases(t *testing.T, index int, releases []starterRelease) {
	t.Helper()
	phpBranches := []string{"8.2.x < 8.2.35", "8.3.x < 8.3.36", "8.4.x < 8.4.27", "8.5.x < 8.5.12"}
	phpPatched := []string{"8.2.35", "8.3.36", "8.4.27", "8.5.12"}
	want := [][]starterRelease{
		{{"Tetragon", "CVE-2026-65960", []string{"< v1.7.0"}, []string{"v1.7.0"}, "",
			[]string{"https://github.com/cilium/tetragon/security/advisories/GHSA-6qqg-3qf7-p3v5"}}},
		{
			{"PHP", "CVE-2026-109618", phpBranches, phpPatched, "",
				[]string{"https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w"}},
			{"PHP", "CVE-2026-109619", phpBranches, phpPatched, "",
				[]string{"https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp"}},
			{"PHP", "CVE-2026-129182", []string{">= 8.5.0, < 8.5.13"}, []string{"8.5.13"}, "",
				[]string{"https://github.com/php/php-src/security/advisories/GHSA-2fjv-p558-g82m"}},
		},
		{{"runc", "CVE-2019-5736", []string{"through v1.0.0-rc6"}, []string{"v1.0.0-rc7"}, "",
			[]string{"https://www.cve.org/CVERecord?id=CVE-2019-5736", "https://github.com/opencontainers/runc/releases/tag/v1.0.0-rc7"}}},
		{{"Tetragon", "", nil, nil, "v1.8.0", []string{"https://github.com/cilium/tetragon/releases/tag/v1.8.0"}}},
		{{"XZ Utils release tarballs", "CVE-2024-3094", []string{"5.6.0", "5.6.1"}, []string{"5.6.2"}, "",
			[]string{"https://tukaani.org/xz/", "https://github.com/tukaani-project/xz/releases/tag/v5.6.2"}}},
	}
	if !reflect.DeepEqual(releases, want[index]) {
		t.Fatalf("upstream release facts changed: %+v", releases)
	}
}

func checkStarterHistoricalBuild(t *testing.T, build historicalBuild) {
	t.Helper()
	want := historicalBuild{
		"docs/evidence/one-node-observation.md", "linux/amd64", "6.8.0-147-generic", "v1.37.3+k3s1", "v2.3.7-k3s1",
		"v1.8.0", "sha256:ecd2dc7dc31beccc54e40b7a3180f4a7c1f5feb27c901c26fb83af80bd38504f", "process_exec",
	}
	if build != want {
		t.Fatalf("wrong historical reference build: %+v", build)
	}
	raw, err := os.ReadFile("../../" + build.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{build.Architecture, build.Kernel, build.K3s, build.CRI, build.TetragonImage, build.Observation, "Qualification was `NOT_RUN`"} {
		if !strings.Contains(string(raw), value) {
			t.Errorf("historical observation evidence no longer contains %q", value)
		}
	}
}
