package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var errExportPath = errors.New("expected a local drive file")

func drivePath(path string) bool {
	return len(path) >= 3 && path[1] == ':' && path[2] == '\\' &&
		(path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z')
}

func exportFilePath(path string) (string, error) {
	if drivePath(filepath.FromSlash(path)) {
		return windowsExportPath(path, "")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return windowsExportPath(path, cwd)
}

// Resolve to an ordinary absolute DOS path before making any file query.
// A drive-relative path on another drive has a separate, implicit base.
func windowsExportPath(path, cwd string) (string, error) {
	path = filepath.FromSlash(path)
	cwd = filepath.FromSlash(cwd)
	if path == "" || strings.HasPrefix(path, `\\`) {
		return "", errExportPath
	}
	if !drivePath(path) {
		if !drivePath(cwd) {
			return "", errExportPath
		}
		switch {
		case len(path) >= 2 && path[1] == ':':
			if len(path) == 2 || !strings.EqualFold(path[:2], cwd[:2]) {
				return "", errExportPath
			}
			path = cwd + `\` + path[2:]
		case path[0] == '\\':
			// A single separator normally selects the current drive root.
			root, _, _ := strings.Cut(path[1:], `\`)
			switch strings.ToUpper(root) {
			case "DEVICE", "DOSDEVICES", "GLOBALROOT", "UNC", "SYSTEMROOT", "??", "GLOBAL??":
				return "", errExportPath
			}
			path = cwd[:2] + path
		default:
			path = cwd + `\` + path
		}
	}
	for part := range strings.SplitSeq(path[3:], `\`) {
		if part == "" || part == "." || part == ".." {
			continue
		}
		if strings.ContainsAny(part, `:"<>|?*`) || strings.IndexFunc(part, func(r rune) bool { return r < 32 }) >= 0 {
			return "", errExportPath
		}
		// DOS aliases also occur before extensions and after case folding.
		stem, _, _ := strings.Cut(part, ".")
		stem = strings.TrimRight(stem, " ")
		if stem != "" && (!filepath.IsLocal(stem) || strings.EqualFold(stem, "CLOCK$")) {
			return "", errExportPath
		}
	}
	return filepath.Clean(path), nil
}
