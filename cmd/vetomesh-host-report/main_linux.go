// Command vetomesh-host-report emits an unsigned console snapshot for one
// explicitly assigned Linux host. It does not enroll or authenticate the host.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

const usage = "vetomesh-host-report -tenant ID -source ID -host-id ID -host-name ALIAS -snapshot-id ID -revision N"

func main() {
	args := os.Args[1:]
	if len(args) == 1 && (args[0] == "-help" || args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(os.Stderr, usage)
		return
	}
	if err := run(args, os.Stdout, observe); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type metadata struct {
	boot, arch, kernel string
	at                 time.Time
}

func observe() (metadata, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return metadata{}, err
	}
	boot, err := capabilities.LocalBootID()
	return metadata{
		boot: boot, arch: unix.ByteSliceToString(u.Machine[:]), kernel: unix.ByteSliceToString(u.Release[:]),
		at: time.Now().UTC(),
	}, err
}

func options(args []string) (map[string]string, error) {
	fields := map[string]string{"tenant": "", "source": "", "host-id": "", "host-name": "", "snapshot-id": "", "revision": ""}
	for len(args) > 0 {
		key, value, inline := strings.Cut(args[0], "=")
		args = args[1:]
		key, flag := strings.CutPrefix(key, "-")
		if !flag {
			return nil, errors.New(usage)
		}
		key = strings.TrimPrefix(key, "-")
		if !inline {
			if len(args) == 0 || strings.HasPrefix(args[0], "-") {
				return nil, errors.New(usage)
			}
			value, args = args[0], args[1:]
		}
		previous, known := fields[key]
		if !known || previous != "" || !validText(value) || key != "host-name" && strings.IndexFunc(value, unicode.IsSpace) >= 0 {
			return nil, errors.New(usage)
		}
		fields[key] = value
	}
	for _, v := range fields {
		if v == "" {
			return nil, errors.New(usage)
		}
	}
	return fields, nil
}

func validText(s string) bool {
	return s != "" && len(s) <= model.MaxIDBytes && strings.TrimSpace(s) == s &&
		utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// Linux generates a random version 4 UUID once per boot.
var bootUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func run(args []string, out io.Writer, read func() (metadata, error)) error {
	f, err := options(args)
	if err != nil {
		return err
	}
	revision, err := strconv.ParseUint(f["revision"], 10, 53)
	if err != nil || revision == 0 || len(f["tenant"]) > 256 || len(f["source"]) > 256 {
		return errors.New(usage)
	}
	m, err := read()
	if err != nil || !bootUUID.MatchString(m.boot) || !validText(m.arch) || !validText(m.kernel) || m.at.Unix() <= 0 {
		return errors.New("cannot observe Linux host metadata")
	}
	now := m.at.UTC()
	cut := model.Snapshot{
		APIVersion: "v1alpha1", TenantID: f["tenant"], SourceID: f["source"],
		SnapshotID: f["snapshot-id"], Revision: int64(revision), AsOf: now, ExpiresAt: now.Add(5 * time.Minute),
		Completeness: "COMPLETE", Systems: []model.System{}, Software: []model.Software{},
		Hosts: []model.Host{{
			ID: f["host-id"], Name: f["host-name"], Kind: "LINUX", BootID: m.boot,
			OS: "Linux", Arch: m.arch, Kernel: m.kernel, Status: "ONLINE", LastSeen: now.Format(time.RFC3339Nano),
			EntitiesState: "UNKNOWN", SoftwareState: "PARTIAL", UsagesState: "UNKNOWN",
			Gaps: []string{"Processes were not collected.", "Software coverage requires separate evidence.", "Software usage was not collected."},
		}},
	}
	raw, err := json.Marshal(cut)
	if err != nil {
		return errors.New("cannot encode host report")
	}
	body, err := ledger.Prepare(raw, nil, cut.TenantID, cut.SourceID, now)
	if err != nil {
		return errors.New("invalid host report")
	}
	if n, err := out.Write(body); err != nil || n != len(body) {
		return errors.New("cannot write host report")
	}
	return nil
}
