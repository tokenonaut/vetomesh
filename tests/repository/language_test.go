package repository

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"unicode"
)

func TestFirstPartyRepositoryLanguage(t *testing.T) {
	bad, err := languageViolations(os.DirFS("../.."))
	if err != nil {
		t.Fatal(err)
	}
	for _, issue := range bad {
		t.Error(issue)
	}
}

func languageViolations(tree fs.FS) ([]string, error) {
	var files []string
	err := fs.WalkDir(tree, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if localDirectory(entry.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type().IsRegular() {
			files = append(files, name)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk repository: %w", err)
	}

	vendored, err := vendorDigests(tree, files)
	if err != nil {
		return nil, err
	}
	var bad []string
	for _, name := range files {
		rustFile := isRustFile(name)
		scanText := firstPartyText(name)
		if digest, listed := vendored[name]; listed {
			data, err := fs.ReadFile(tree, name)
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) == digest {
				continue
			}
		}

		if hasCyrillic(name) {
			bad = append(bad, fmt.Sprintf("%s: first-party path contains Cyrillic characters", name))
		}
		if rustFile {
			bad = append(bad, fmt.Sprintf("%s: Rust build or source file is not part of the Go repository", name))
		}
		if !scanText || rustFile {
			continue
		}
		data, err := fs.ReadFile(tree, name)
		if err != nil {
			return nil, err
		}
		if line := firstCyrillicLine(data); line != 0 {
			bad = append(bad, fmt.Sprintf("%s:%d: first-party text contains Cyrillic characters", name, line))
		}
		if isBuildConfiguration(name) {
			if line := firstRustBuildLine(data); line != 0 {
				bad = append(bad, fmt.Sprintf("%s:%d: Rust build tooling is not part of the Go repository", name, line))
			}
		}
	}
	return bad, nil
}

func localDirectory(name string) bool {
	switch name {
	case ".git", ".cache", ".veto-toolchain", ".venv", "__pycache__", ".pytest_cache",
		".ruff_cache", "build", "dist", "htmlcov", "node_modules", "target":
		return true
	default:
		return false
	}
}

// Exact, unchanged upstream blobs are exempt. A new file in an upstream
// directory is not automatically vendored, and changing a vendored file
// invalidates its exemption. File paths in manifests cannot exempt project
// files outside the vendored skills locations.
func vendorDigests(tree fs.FS, files []string) (map[string]string, error) {
	out := make(map[string]string)
	for _, name := range files {
		segments := strings.Split(name, "/")
		if len(segments) != 4 || segments[0] != "third_party" || segments[1] != "skills" ||
			segments[3] != "manifest.json" {
			continue
		}
		data, err := fs.ReadFile(tree, name)
		if err != nil {
			return nil, err
		}
		var manifest struct {
			Files []struct {
				LocalPath string `json:"local_path"`
				SHA256    string `json:"sha256"`
			} `json:"files"`
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			return nil, fmt.Errorf("parse vendored skill manifest %s: %w", name, err)
		}
		for _, file := range manifest.Files {
			if !fs.ValidPath(file.LocalPath) {
				continue
			}
			digest, err := hex.DecodeString(file.SHA256)
			if err != nil || len(digest) != sha256.Size {
				continue
			}
			relative := strings.Split(file.LocalPath, "/")
			skillPayload := len(relative) >= 4 && relative[0] == ".agents" && relative[1] == "skills"
			vendorPayload := len(relative) >= 4 && relative[0] == "third_party" &&
				relative[1] == "skills" && relative[2] == segments[2] && file.LocalPath != name
			if skillPayload || vendorPayload {
				out[file.LocalPath] = hex.EncodeToString(digest)
			}
		}
	}
	return out, nil
}

func firstPartyText(name string) bool {
	switch strings.ToLower(path.Base(name)) {
	case ".editorconfig", ".gitattributes", ".gitignore", ".gitmodules",
		"license", "makefile", "dockerfile", "go.mod", "go.sum":
		return true
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".go", ".proto", ".py", ".sh", ".bash", ".ps1", ".c", ".h", ".s",
		".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
		".xml", ".csv", ".tsv", ".html", ".js", ".ts", ".css":
		return true
	default:
		return false
	}
}

func isRustFile(name string) bool {
	switch strings.ToLower(path.Base(name)) {
	case "cargo.toml", "cargo.lock", "rust-toolchain", "rust-toolchain.toml",
		"rustfmt.toml", ".rustfmt.toml", "clippy.toml", ".clippy.toml":
		return true
	}
	return strings.EqualFold(path.Ext(name), ".rs") || slices.Contains(strings.Split(name, "/"), ".cargo")
}

func hasCyrillic(value string) bool {
	return strings.ContainsFunc(value, func(r rune) bool { return unicode.Is(unicode.Cyrillic, r) })
}

func firstCyrillicLine(data []byte) int {
	line := 1
	for text := range bytes.SplitSeq(data, []byte("\n")) {
		if hasCyrillic(string(text)) {
			return line
		}
		line++
	}
	return 0
}

func isBuildConfiguration(name string) bool {
	return strings.EqualFold(path.Base(name), "makefile") ||
		strings.HasPrefix(name, ".github/workflows/") || strings.HasPrefix(name, ".github/actions/")
}

var rustBuild = regexp.MustCompile(`(?i)\b(?:cargo(?:[ \t]+\+\S+)?[ \t]+(?:build|check|test|clippy|fmt|run|doc|install|update|fetch|metadata|nextest|audit|deny|bench|publish)|rustc|rustup|rustfmt|rust-toolchain|rust-cache|actions-rs/[a-z-]+|cargo-binstall)\b`)

func firstRustBuildLine(data []byte) int {
	line := 1
	for text := range bytes.SplitSeq(data, []byte("\n")) {
		if code := bytes.TrimSpace(text); !bytes.HasPrefix(code, []byte("#")) && rustBuild.Match(code) {
			return line
		}
		line++
	}
	return 0
}

func TestLanguageGuardFixtures(t *testing.T) {
	localized := []byte("English\n\u0412\u0435\u0442\u043e\n")
	copySum := sha256.Sum256(localized)
	manifest := fmt.Sprintf(`{"files":[
		{"local_path":".agents/skills/upstream/EXAMPLE.md","sha256":"%[1]x"},
		{"local_path":".agents/skills/upstream/MODIFIED.md","sha256":"%[1]x"},
		{"local_path":"README.md","sha256":"%[1]x"}
	]}`, copySum)
	tree := fstest.MapFS{
		".git/notes.md":                             {Data: localized},
		".veto-toolchain/src/main.rs":               {Data: localized},
		".github/workflows/check.yml":               {Data: []byte("name: checks\nrun: cargo +stable test\n")},
		".github/workflows/comment.yml":             {Data: []byte("# cargo test is not used\nrun: go test ./...\n")},
		".claude/skills/upstream":                   {Mode: fs.ModeSymlink, Data: []byte("../../.agents/skills/upstream")},
		".agents/skills/upstream/EXAMPLE.md":        {Data: localized},
		".agents/skills/upstream/MODIFIED.md":       {Data: append(bytes.Clone(localized), 'x')},
		".agents/skills/new/note.md":                {Data: localized},
		"third_party/skills/upstream/manifest.json": {Data: []byte(manifest)},
		"build/cargo.toml":                          {Data: localized},
		"node_modules/example.rs":                   {Data: localized},
		"tests/tooling/verify_fixture.py":           {Data: []byte("assert True\n")},
		"docs/guide.txt":                            {Data: localized},
		"internal/obsolete.rs":                      {Data: []byte("fn main() {}\n")},
		"README.md":                                 {Data: localized},
		"Cargo.lock":                                {Data: []byte("# legacy\n")},
	}
	got, err := languageViolations(tree)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		".agents/skills/new/note.md:2: first-party text contains Cyrillic characters",
		".agents/skills/upstream/MODIFIED.md:2: first-party text contains Cyrillic characters",
		".github/workflows/check.yml:2: Rust build tooling is not part of the Go repository",
		"Cargo.lock: Rust build or source file is not part of the Go repository",
		"README.md:2: first-party text contains Cyrillic characters",
		"docs/guide.txt:2: first-party text contains Cyrillic characters",
		"internal/obsolete.rs: Rust build or source file is not part of the Go repository",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("violations = %v; want %v", got, want)
	}
}
