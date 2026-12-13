package main

import (
	"os"
	"testing"
)

func TestWindowsExportPathBeforeFileAccess(t *testing.T) {
	const home = `C:\lab\events`
	for _, p := range []string{
		"", `\\server.invalid\share\event.pb`, `//server.invalid/share/event.pb`,
		`\/server.invalid\share/event.pb`, `/\server.invalid/share\event.pb`,
		`\\.\pipe\sample`, `//./GLOBALROOT/Device/sample`, `\\?\C:\events\sample`,
		`\\?\UNC\server.invalid\share\sample`, `\??\C:\sample`,
		`/??/UNC/server.invalid/share/sample`, `\Device\HarddiskVolume1\sample`,
		`D:relative.pb`, `c:`, `1:\invalid`,
		`C:\events\file:stream`, `sub/another:stream`, `C:\foo\..\?\foo`,
		os.DevNull, `c:\events\nUl.txt`, `sub\AUX .json`, `conIN$.log`,
		`COM1`, `LPT².log`, `COM³`, `x/PRN/../input`, `Clock$`,
	} {
		t.Run(p, func(t *testing.T) {
			if got, err := windowsExportPath(p, home); err == nil {
				t.Fatalf("resolved unsafe form as %q", got)
			}
		})
	}
	for _, tc := range []struct{ path, cwd, want string }{
		{`../file.json`, home, `C:\lab\file.json`},
		{`c:file.pb`, home, `C:\lab\events\file.pb`},
		{`a\..\file.pb`, home, `C:\lab\events\file.pb`},
		{`/file.pb`, home, `C:\file.pb`},
		{`d:/samples/.record`, `\\server.invalid\share`, `d:\samples\.record`},
		{`record.pb`, `\\server.invalid\share`, ""},
		{`/record.pb`, `\\server.invalid\share`, ""},
		{`..\samples\record`, `//?/UNC/server.invalid/share/path`, ""},
		{`record.pb`, `C:ambiguous`, ""},
	} {
		got, err := windowsExportPath(tc.path, tc.cwd)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("path %q cwd %q -> %q, %v", tc.path, tc.cwd, got, err)
		}
	}
}
