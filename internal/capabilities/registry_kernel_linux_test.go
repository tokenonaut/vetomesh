package capabilities

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func TestRunningKernelRegistryInputs(t *testing.T) {
	var note bytes.Buffer
	for _, n := range []uint32{4, 20, 3} {
		_ = binary.Write(&note, binary.NativeEndian, n)
	}
	note.WriteString("GNU\x00")
	note.Write(bytes.Repeat([]byte{0xab}, 20))
	if id, err := readKernelBuildID(bytes.NewReader(note.Bytes())); err != nil || id != strings.Repeat("ab", 20) {
		t.Fatalf("unique build ID: %q, %v", id, err)
	}
	if _, err := readKernelBuildID(bytes.NewReader(bytes.Repeat(note.Bytes(), 2))); err == nil {
		t.Fatal("ambiguous build ID")
	}
	if _, err := readKernelBuildID(bytes.NewReader(note.Bytes()[:15])); err == nil {
		t.Fatal("truncated note")
	}
	var config bytes.Buffer
	z := gzip.NewWriter(&config)
	payload := []byte("# Linux config\nCONFIG_BPF=y\n")
	_, _ = z.Write(payload)
	_ = z.Close()
	if d, err := readKernelConfig(&config); err != nil || d != fmt.Sprintf("sha256:%x", sha256.Sum256(payload)) {
		t.Fatalf("config digest: %s %v", d, err)
	}
	if _, err := readKernelConfig(strings.NewReader("CONFIG_BPF=y")); err == nil {
		t.Fatal("non-gzip config")
	}
	for _, tc := range []struct {
		membership string
		magic      int64
		want       string
	}{
		{"0::/\n", 0x63677270, "v2"}, {"3:cpu:/\n", 0x27e0eb, "v1"},
		{"0::/\n3:cpu:/\n", 0x63677270, ""}, {"0::/\n", 0x01021994, ""}, {"garbage\n", 0x63677270, ""},
	} {
		got, _ := readCgroupVersion(strings.NewReader(tc.membership), tc.magic)
		if got != tc.want {
			t.Errorf("%q = %q", tc.membership, got)
		}
	}
}

func TestLegacyControllerMounts(t *testing.T) {
	const v1 = "12 10 0:7 / /sys/fs/cgroup/cpu rw - cgroup cgroup rw,cpu\n"
	const v2 = "13 10 0:8 / /sys/fs/cgroup/unified rw - cgroup2 cgroup rw\n"
	for _, tc := range []struct{ mounts, want string }{{v1, "v1"}, {v1 + v2, ""}, {v2, ""}, {"malformed", ""}} {
		got, _ := legacyControllerMounts(strings.NewReader(tc.mounts))
		if got != tc.want {
			t.Errorf("%q => %q", tc.mounts, got)
		}
	}
}
