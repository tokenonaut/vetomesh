package observation

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAgentPresenceRejectsUnprotectedEnrollment(t *testing.T) {
	for _, test := range []string{"private", "root with service group", "root with wrong group", "service-owned group readable", "group writable", "world readable", "writable parent", "symlink", "hardlink"} {
		t.Run(test, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "presence.json")
			if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch test {
			case "root with service group", "root with wrong group":
				if os.Geteuid() != 0 {
					t.Skip("requires setting the fixture file's root ownership and group")
				}
				gid := os.Getegid()
				if test == "root with wrong group" {
					gid ^= 1
				}
				if err := os.Chown(path, 0, gid); err != nil {
					t.Fatal(err)
				}
				err = os.Chmod(path, 0640)
			case "service-owned group readable":
				if os.Geteuid() == 0 {
					t.Skip("requires an unprivileged service identity")
				}
				err = os.Chmod(path, 0640)
			case "group writable":
				err = os.Chmod(path, 0660)
			case "world readable":
				err = os.Chmod(path, 0644)
			case "writable parent":
				err = os.Chmod(dir, 0777)
			case "symlink":
				link := filepath.Join(dir, "symlink")
				err = os.Symlink(path, link)
				path = link
			case "hardlink":
				err = os.Link(path, filepath.Join(dir, "hardlink"))
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err := ReadAgentPresenceInput(path)
			if test == "private" || test == "root with service group" {
				if err != nil || string(raw) != "{}" {
					t.Fatal("could not read a protected enrollment", err)
				}
			} else if err == nil || raw != nil {
				t.Fatal("read unsafe enrollment", err)
			}
		})
	}
}

func TestAgentPresenceEnrollmentRecheckRejectsWriterAndByteChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "presence.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	approved, err := ReadAgentPresenceInput(path)
	if err != nil || !AgentPresenceInputCurrent(path, approved) {
		t.Fatal("original config was unavailable", err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if AgentPresenceInputCurrent(path, approved) {
		t.Fatal("identical enrollment retained authority after becoming group writable")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if AgentPresenceInputCurrent(path, approved) {
		t.Fatal("byte-different enrollment retained authority")
	}
}
