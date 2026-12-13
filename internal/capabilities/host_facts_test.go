package capabilities

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const fixtureBoot = "11111111-2222-4333-8444-555555555555"

// Little-endian legacy v1, a pointer to void, and the empty first string.
const fixtureBTF = "\x9f\xeb\x01\x00\x18\x00\x00\x00" +
	"\x00\x00\x00\x00\x0c\x00\x00\x00\x0c\x00\x00\x00\x01\x00\x00\x00" +
	"\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00" + "\x00"

func TestLocalHostFactsBTFSectionOffsets(t *testing.T) {
	// Big-endian v1 with an extended header. The string section comes
	// before a single 12-byte pointer type. Both offsets are header-relative.
	wire, err := hex.DecodeString("eb9f010000000020" + "000000040000000c" +
		"0000000000000004" + "0000000000000000" + "00000000" +
		"000000000200000000000000")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		alter func([]byte) []byte
		want  string
	}{
		{"strings before types", func(b []byte) []byte { return b }, "sha256:2d3a275922517540ace2533405b0dc217fdfc6ef41de418ff6d6c17d92441e80"},
		{"unused layout offset", func(b []byte) []byte { binary.BigEndian.PutUint32(b[24:], 0xffffffff); return b }, "sha256:584f28580942c77d37ab7eedecd61ca692ad65678029c0a39227a618b81ecaeb"},
		{"legacy strings before types", func(b []byte) []byte { b[7] = 24; return append(b[:24], b[32:]...) }, ""},
		{"empty type section", func(b []byte) []byte { b[15] = 0; return b[:36] }, ""},
		{"short type section", func(b []byte) []byte { b[15] = 8; return b[:44] }, ""},
		{"type length not word-aligned", func(b []byte) []byte { b[15] = 13; return append(b, 0) }, ""},
		{"type offset not word-aligned", func(b []byte) []byte { b[11], b[23] = 5, 5; return append(b, 0) }, ""},
		{"layout offset not word-aligned", func(b []byte) []byte {
			b[11], b[19], b[23], b[27], b[31] = 0, 12, 5, 17, 4
			return append(b, 0, 0, 0, 0, 0)
		}, ""},
		{"short layout", func(b []byte) []byte { b[27], b[31] = 16, 1; return append(b, 0) }, ""},
		{"layout length not word-aligned", func(b []byte) []byte { b[27], b[31] = 16, 5; return append(b, 0, 0, 0, 0, 0) }, ""},
		{"missing empty first string", func(b []byte) []byte { b[32] = 'X'; return b }, ""},
		{"missing final string terminator", func(b []byte) []byte { b[35] = 'X'; return b }, ""},
		{"overlap", func(b []byte) []byte { b[23] = 5; return b }, ""},
		{"truncated type section", func(b []byte) []byte { return b[:len(b)-1] }, ""},
		{"string section past end", func(b []byte) []byte { b[19] = 16; return b }, ""},
		{"layout section", func(b []byte) []byte { b[27] = 16; b[31] = 4; return append(b, 0, 0, 0, 0) }, "sha256:2e48b2f36d2867318d7d167b95f3573a56f198ca0086e21eec27b38e41d0d183"},
		{"layout overlap", func(b []byte) []byte { b[27] = 4; b[31] = 4; return b }, ""},
		{"layout past end", func(b []byte) []byte { b[27] = 16; b[31] = 4; return b }, ""},
		{"truncated layout header", func(b []byte) []byte { return b[:31] }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.alter(bytes.Clone(wire))
			h := captureHost(fixtureUname, func(name string) (io.ReadCloser, error) {
				if name == btfPath {
					return io.NopCloser(iotest.OneByteReader(bytes.NewReader(data))), nil
				}
				return fixtureHostFile(name)
			})
			if tc.want == "" {
				if h.BTFDigest.State != "UNKNOWN" || h.BTFDigest.Reason != "MALFORMED" || h.BTFDigest.Value != "" {
					t.Fatal("invalid BTF section bounds accepted")
				}
			} else if h.BTFDigest.State != "OBSERVED" || h.BTFDigest.Value != tc.want {
				t.Fatal("lost valid big-endian BTF digest")
			}
		})
	}
}

func hostFile(body string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }

func fixtureHostFile(name string) (io.ReadCloser, error) {
	switch name {
	case "/proc/sys/kernel/random/boot_id":
		return hostFile(fixtureBoot + "\n")
	case "/sys/kernel/btf/vmlinux":
		return hostFile(fixtureBTF)
	case "/sys/kernel/security/lsm":
		return hostFile("capability,landlock,bpf\n")
	default:
		return nil, fs.ErrNotExist
	}
}

func TestLocalHostFactsRejectUnboundBoot(t *testing.T) {
	t.Run("replacement during acquisition", func(t *testing.T) {
		id := fixtureBoot
		h := captureHost(fixtureUname, func(name string) (io.ReadCloser, error) {
			switch name {
			case bootIDPath:
				return hostFile(id)
			case lsmPath:
				id = "22222222-2222-4333-8444-555555555555"
			}
			return fixtureHostFile(name)
		})
		if h.Status != "REJECTED" || h.Reason != "BOOT_CHANGED" {
			t.Fatal("boot replacement during the last measurement went undetected")
		}
	})
	for _, tc := range []struct {
		name               string
		changeRead         int
		body               string
		openErr            error
		reason, bootReason string
	}{
		{"different final boot", 2, "22222222-2222-4333-8444-555555555555", nil, "BOOT_CHANGED", "BOOT_CHANGED"},
		{"first boot denied", 1, "", fs.ErrPermission, "BOOT_UNVERIFIED", "DENIED"},
		{"last boot unavailable", 2, "", fs.ErrNotExist, "BOOT_UNVERIFIED", "UNAVAILABLE"},
		{"malformed UUID", 1, "11111111-2222-4333-8444-55555555555x", nil, "BOOT_UNVERIFIED", "MALFORMED"},
		{"nil UUID", 2, "00000000-0000-0000-0000-000000000000", nil, "BOOT_UNVERIFIED", "MALFORMED"},
		{"oversized UUID", 2, fixtureBoot + "\n\n", nil, "BOOT_UNVERIFIED", "TOO_LARGE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bootReads := 0
			h := captureHost(fixtureUname, func(name string) (io.ReadCloser, error) {
				if name == bootIDPath {
					bootReads++
					if bootReads == tc.changeRead {
						if tc.openErr != nil {
							return nil, tc.openErr
						}
						return hostFile(tc.body)
					}
				}
				return fixtureHostFile(name)
			})
			if h.Status != "REJECTED" || h.Reason != tc.reason || h.BootID.Reason != tc.bootReason || h.BootID.Value != "" ||
				h.KernelRelease.State != "UNKNOWN" || h.Architecture.State != "UNKNOWN" || h.BTFDigest.State != "UNKNOWN" || h.ActiveLSMs.State != "UNKNOWN" ||
				h.KernelRelease.Value != "" || h.Architecture.Value != "" || h.BTFDigest.Value != "" || h.ActiveLSMs.Value != nil {
				t.Fatal("returned unbound measurement or unexpected reason")
			}
		})
	}
}

func TestLocalHostFactsPreservePartialResults(t *testing.T) {
	for _, tc := range []struct {
		name, path, body, reason string
		err                      error
	}{
		{"missing LSM interface", lsmPath, "", "UNAVAILABLE", fs.ErrNotExist},
		{"LSM read denied", lsmPath, "", "DENIED", fs.ErrPermission},
		{"empty LSM list", lsmPath, "", "MALFORMED", nil},
		{"empty LSM name", lsmPath, "bpf,,landlock", "MALFORMED", nil},
		{"duplicate LSM name", lsmPath, "bpf,bpf", "MALFORMED", nil},
		{"control in LSM name", lsmPath, "bpf\n,landlock", "MALFORMED", nil},
		{"oversized LSM input", lsmPath, strings.Repeat("x", 4097), "TOO_LARGE", nil},
		{"empty BTF", btfPath, "", "MALFORMED", nil},
		{"single-byte nonempty BTF string", btfPath, fixtureBTF[:36] + "X", "MALFORMED", nil},
		{"unknown BTF version", btfPath, fixtureBTF[:2] + "\x02" + fixtureBTF[3:], "UNSUPPORTED_FORMAT", nil},
		{"unknown BTF flags", btfPath, fixtureBTF[:3] + "\x01" + fixtureBTF[4:], "UNSUPPORTED_FORMAT", nil},
		{"unknown BTF header extension", btfPath, fixtureBTF[:4] + "\x28" + fixtureBTF[5:], "UNSUPPORTED_FORMAT", nil},
		{"wrong BTF magic", btfPath, strings.Repeat("x", 24), "MALFORMED", nil},
		{"truncated BTF string section", btfPath, fixtureBTF[:36], "MALFORMED", nil},
		{"unreadable BTF", btfPath, "", "READ_ERROR", errors.New("I/O error")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := captureHost(fixtureUname, func(name string) (io.ReadCloser, error) {
				if name != tc.path {
					return fixtureHostFile(name)
				}
				if tc.err != nil {
					return nil, tc.err
				}
				return hostFile(tc.body)
			})
			if h.Status != "PARTIAL" || h.BootID.Value != fixtureBoot || h.Architecture.State != "OBSERVED" {
				t.Fatal("lost partial observation")
			}
			if tc.path == btfPath {
				if h.BTFDigest.State != "UNKNOWN" || h.BTFDigest.Reason != tc.reason || h.BTFDigest.Value != "" || h.ActiveLSMs.State != "OBSERVED" {
					t.Fatal("incorrect BTF result")
				}
			} else if h.ActiveLSMs.State != "UNKNOWN" || h.ActiveLSMs.Reason != tc.reason || h.ActiveLSMs.Value != nil || h.BTFDigest.State != "OBSERVED" {
				t.Fatal("incorrect LSM result")
			}
		})
	}
}

func TestLocalHostFactsBoundBTFRead(t *testing.T) {
	for _, tc := range []struct {
		name            string
		layout, strings uint32
		state, reason   string
	}{
		{"largest string table", 0, 1 << 24, "OBSERVED", ""},
		{"oversize string table", 0, 1<<24 + 1, "UNKNOWN", "MALFORMED"},
		{"at file limit", (64 << 20) - 32 - 12 - 4, 4, "OBSERVED", ""},
		{"above file limit", (64 << 20) - 32 - 12 - 4, 104, "UNKNOWN", "TOO_LARGE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Extended header, a 12-byte pointer type, optional 4-byte
			// layout records, and NUL strings. Stream the larger sections.
			header := make([]byte, 32)
			copy(header, fixtureBTF[:24])
			header[4] = 32
			binary.LittleEndian.PutUint32(header[16:], 12+tc.layout)
			binary.LittleEndian.PutUint32(header[20:], tc.strings)
			binary.LittleEndian.PutUint32(header[24:], 12)
			binary.LittleEndian.PutUint32(header[28:], tc.layout)
			size := int64(32 + 12 + tc.layout + tc.strings)
			body := io.MultiReader(bytes.NewReader(header), strings.NewReader(fixtureBTF[24:36]), zeroStream{})
			limited := &io.LimitedReader{R: body, N: size}
			h := captureHost(fixtureUname, func(name string) (io.ReadCloser, error) {
				if name == btfPath {
					return io.NopCloser(limited), nil
				}
				return fixtureHostFile(name)
			})
			if h.BTFDigest.State != tc.state || h.BTFDigest.Reason != tc.reason {
				t.Fatalf("unexpected BTF fact: %+v", h.BTFDigest)
			}
			if tc.reason == "TOO_LARGE" && limited.N != 99 {
				t.Fatal("BTF read did not stop at one byte past the file limit")
			}
			if size == 64<<20 && h.BTFDigest.Value != "sha256:3ccc3dad350e8698227304b534c38a2d57a78c88669f23e33d5ebdc958049627" {
				t.Fatal("wrong digest at file limit")
			}
		})
	}
}

type zeroStream struct{}

func (zeroStream) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestLocalHostFactsCheckUnameFieldsIndividually(t *testing.T) {
	h := captureHost(func() (string, string, error) { return "x86_64", strings.Repeat("\x00", 65), nil }, fixtureHostFile)
	if h.Status != "PARTIAL" || h.Architecture.Value != "x86_64" || h.KernelRelease.Reason != "MALFORMED" || h.KernelRelease.Value != "" {
		t.Fatal("did not preserve independently valid machine field")
	}
}

func fixtureUname() (string, string, error) { return "aarch64", "6.14-example", nil }

func TestLocalHostFactsPreserveMeasuredValuesAndInterval(t *testing.T) {
	started := time.Now().UTC()
	h := captureHost(fixtureUname, fixtureHostFile)
	if h.Status != "COMPLETE" || h.BootID.Value != fixtureBoot || h.Architecture.Value != "aarch64" || h.KernelRelease.Value != "6.14-example" ||
		h.BTFDigest.Value != "sha256:63c43d5806d7b549d35f2be5dfeac5f002a9a64086908b1c129b552db9c02f67" ||
		!slices.Equal(h.ActiveLSMs.Value, []string{"capability", "landlock", "bpf"}) || h.StartedAt.Before(started) ||
		h.FinishedAt.Before(h.StartedAt) || h.FinishedAt.After(time.Now()) {
		t.Fatal("incorrect measured values or acquisition interval")
	}
}
