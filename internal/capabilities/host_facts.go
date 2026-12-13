package capabilities

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	bootIDPath  = "/proc/sys/kernel/random/boot_id"
	btfPath     = "/sys/kernel/btf/vmlinux"
	lsmPath     = "/sys/kernel/security/lsm"
	maxBTFBytes = 64 << 20
)

var (
	errMalformed  = errors.New("malformed kernel input")
	errFormat     = errors.New("unsupported kernel data format")
	errFilesystem = errors.New("unexpected kernel interface filesystem")
	errOversized  = errors.New("kernel input exceeds limit")
	bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	lsmPattern    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$`)
)

// HostFact describes one unsigned observation. An unknown fact has no value.
type HostFact[T any] struct {
	State  string `json:"state"`
	Value  T      `json:"value,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// HostFacts describes the process's own view of the kernel during one acquisition.
type HostFacts struct {
	Scope         string             `json:"scope"`
	Status        string             `json:"status"`
	Reason        string             `json:"reason,omitempty"`
	StartedAt     time.Time          `json:"startedAt"`
	FinishedAt    time.Time          `json:"finishedAt"`
	BootID        HostFact[string]   `json:"bootID"`
	Architecture  HostFact[string]   `json:"architecture"`
	KernelRelease HostFact[string]   `json:"kernelRelease"`
	BTFDigest     HostFact[string]   `json:"btfDigest"`
	ActiveLSMs    HostFact[[]string] `json:"activeLSMs"`
}

func unknown[T any](reason string) HostFact[T] { return HostFact[T]{State: "UNKNOWN", Reason: reason} }

func measured[T any](value T, err error) HostFact[T] {
	switch {
	case err == nil:
		return HostFact[T]{State: "OBSERVED", Value: value}
	case errors.Is(err, fs.ErrNotExist):
		return unknown[T]("UNAVAILABLE")
	case errors.Is(err, fs.ErrPermission):
		return unknown[T]("DENIED")
	case errors.Is(err, errOversized):
		return unknown[T]("TOO_LARGE")
	case errors.Is(err, errFilesystem):
		return unknown[T]("UNEXPECTED_FILESYSTEM")
	case errors.Is(err, errFormat):
		return unknown[T]("UNSUPPORTED_FORMAT")
	case errors.Is(err, errMalformed), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return unknown[T]("MALFORMED")
	default:
		return unknown[T]("READ_ERROR")
	}
}

type openHostFile func(string) (io.ReadCloser, error)

func readHostFact[T any](open openHostFile, path string, parse func(io.Reader) (T, error)) HostFact[T] {
	r, err := open(path)
	if err != nil {
		var zero T
		return measured(zero, err)
	}
	defer r.Close()
	return measured(parse(r))
}

func readLine(r io.Reader, limit int64) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(b)) > limit {
		return "", errOversized
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

func readBootID(r io.Reader) (string, error) {
	id, err := readLine(r, 37)
	if err == nil && (!bootIDPattern.MatchString(id) || id == "00000000-0000-0000-0000-000000000000") {
		err = errMalformed
	}
	return id, err
}

func readActiveLSMs(r io.Reader) ([]string, error) {
	line, err := readLine(r, 4096)
	if err != nil {
		return nil, err
	}
	names := strings.Split(line, ",")
	if len(names) > 64 {
		return nil, errOversized
	}
	for i, name := range names {
		if !lsmPattern.MatchString(name) || slices.Contains(names[:i], name) {
			return nil, errMalformed
		}
	}
	return names, nil
}

// The vmlinux string table must start and end with NUL. Keep only the two
// offsets while the hash reader streams the complete payload.
type btfStringBounds struct {
	first, last, position int64
	malformed             bool
}

func (b *btfStringBounds) Write(p []byte) (int, error) {
	for _, offset := range [...]int64{b.first, b.last} {
		index := offset - b.position
		if index >= 0 && index < int64(len(p)) && p[index] != 0 {
			b.malformed = true
		}
	}
	b.position += int64(len(p))
	return len(p), nil
}

// Hash the exact bytes while checking the v1 envelope. This does not resolve BTF types.
func readBTFDigest(r io.Reader) (string, error) {
	sum := sha256.New()
	stream := io.TeeReader(io.LimitReader(r, maxBTFBytes+1), sum)
	var h [24]byte
	if _, err := io.ReadFull(stream, h[:]); err != nil {
		return "", err
	}
	var order binary.ByteOrder
	switch [2]byte(h[:2]) {
	case [2]byte{0x9f, 0xeb}:
		order = binary.LittleEndian
	case [2]byte{0xeb, 0x9f}:
		order = binary.BigEndian
	default:
		return "", errMalformed
	}
	if h[2] != 1 || h[3] != 0 {
		return "", errFormat
	}
	field := func(b []byte) int64 { return int64(order.Uint32(b)) }
	header := field(h[4:])
	if header < 24 {
		return "", errMalformed
	}
	if header != 24 && header != 32 {
		return "", errFormat
	}
	type section struct{ off, length int64 }
	types := section{field(h[8:]), field(h[12:])}
	stringTable := section{field(h[16:]), field(h[20:])}
	if types.off%4 != 0 || types.length < 12 || types.length%4 != 0 ||
		stringTable.length == 0 || stringTable.length > 1<<24 {
		return "", errMalformed
	}
	sections := []section{types, stringTable}
	if header == 32 {
		var layout [8]byte
		if _, err := io.ReadFull(stream, layout[:]); err != nil {
			return "", err
		}
		s := section{field(layout[:]), field(layout[4:])}
		if s.length != 0 {
			if s.off%4 != 0 || s.length%4 != 0 {
				return "", errMalformed
			}
			sections = append(sections, s)
		}
	}
	bounds := btfStringBounds{first: stringTable.off, last: stringTable.off + stringTable.length - 1}
	n, err := io.Copy(&bounds, stream)
	if err != nil {
		return "", err
	}
	if header+n > maxBTFBytes {
		return "", errOversized
	}
	var covered int64
	for i, s := range sections {
		if s.off+s.length > n {
			return "", errMalformed
		}
		for _, other := range sections[:i] {
			if s.off < other.off+other.length && other.off < s.off+s.length {
				return "", errMalformed
			}
		}
		covered += s.length
	}
	if covered != n || bounds.malformed || (header == 24 && stringTable.off+stringTable.length != n) {
		return "", errMalformed
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil)), nil
}

func unameFact(s string, err error) HostFact[string] {
	if err == nil && (len(s) == 0 || len(s) > 64 || strings.TrimSpace(s) == "" ||
		strings.IndexFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) >= 0) {
		err = errMalformed
	}
	return measured(s, err)
}

func (h *HostFacts) reject(reason string) {
	h.Status, h.Reason = "REJECTED", reason
	h.BootID = unknown[string](reason)
	h.Architecture, h.KernelRelease, h.BTFDigest = h.BootID, h.BootID, h.BootID
	h.ActiveLSMs = unknown[[]string](reason)
}

func captureHost(uname func() (string, string, error), open openHostFile) HostFacts {
	h := HostFacts{Scope: "LOCAL_HOST_FACTS", StartedAt: time.Now().UTC()}
	before := readHostFact(open, bootIDPath, readBootID)
	arch, release, err := uname()
	h.Architecture, h.KernelRelease = unameFact(arch, err), unameFact(release, err)
	h.BTFDigest = readHostFact(open, btfPath, readBTFDigest)
	h.ActiveLSMs = readHostFact(open, lsmPath, readActiveLSMs)
	after := readHostFact(open, bootIDPath, readBootID)
	h.FinishedAt = time.Now().UTC()
	switch {
	case before.Reason != "":
		h.reject("BOOT_UNVERIFIED")
		h.BootID = before
	case after.Reason != "":
		h.reject("BOOT_UNVERIFIED")
		h.BootID = after
	case before.Value != after.Value:
		h.reject("BOOT_CHANGED")
	case h.FinishedAt.Before(h.StartedAt):
		h.reject("CLOCK_CHANGED")
	default:
		h.BootID = before
		h.Status = "COMPLETE"
		if h.Architecture.Reason != "" || h.KernelRelease.Reason != "" || h.BTFDigest.Reason != "" || h.ActiveLSMs.Reason != "" {
			h.Status = "PARTIAL"
		}
	}
	return h
}
