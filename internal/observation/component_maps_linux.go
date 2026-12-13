package observation

import (
	"bytes"
	"debug/elf"
	"io"
	"os"
	"path"
	goruntime "runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type componentMapping struct {
	start, end, offset uint64
}

func (p *componentProcess) mappedMember(m *componentMount) ([]componentMapping, error) {
	file, err := openComponentProc(p.proc, "maps", 0)
	if err != nil {
		return nil, errScope
	}
	defer file.Close()
	const maxMaps = 2 << 20
	raw := make([]byte, maxMaps+1)
	n, err := file.Read(raw)
	if err != nil || n == 0 || n > maxMaps {
		return nil, errScope
	}
	// Procfs holds the mapping read lock while emitting rows within one
	// syscall. Joining partial reads can hide a concurrent second mapping.
	var extra [1]byte
	if tail, err := file.Read(extra[:]); tail != 0 || err != io.EOF {
		return nil, errScope
	}
	return matchMappedMember(raw[:n], m.memberID, path.Base(m.memberPath))
}

func matchMappedMember(raw []byte, member mountObject, name string) ([]componentMapping, error) {
	if len(raw) == 0 || !bytes.HasSuffix(raw, []byte("\n")) {
		return nil, errScope
	}
	var result []componentMapping
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || len(fields[1]) != 4 {
			return nil, errScope
		}
		if fields[1][2] != 'x' {
			continue
		}
		device, ino, ok := mappingObject(fields[3], fields[4])
		if !ok {
			return nil, errScope
		}
		matchesObject := device == member.Device && ino == member.Inode
		// Treat another executable VMA for the declared package filename
		// as ambiguous. A filename can never create a positive match.
		deleted := strings.HasSuffix(line, " (deleted)")
		locator := strings.TrimSuffix(line, " (deleted)")
		matchesName := len(fields) >= 6 && path.Base(locator[strings.LastIndex(locator, "/")+1:]) == name
		if !matchesObject {
			if matchesName {
				return nil, errScope
			}
			continue
		}
		if !matchesName || deleted || fields[1] != "r-xp" || len(result) == 16 {
			return nil, errScope
		}
		start, end, paired := strings.Cut(fields[0], "-")
		lo, loErr := strconv.ParseUint(start, 16, 64)
		hi, hiErr := strconv.ParseUint(end, 16, 64)
		offset, offErr := strconv.ParseUint(fields[2], 16, 64)
		if !paired || loErr != nil || hiErr != nil || offErr != nil || hi <= lo ||
			(len(result) > 0 && result[len(result)-1].end > lo) {
			return nil, errScope
		}
		result = append(result, componentMapping{lo, hi, offset})
	}
	if len(result) == 0 {
		return nil, errScope
	}
	return result, nil
}

func mappingObject(device, inode string) (uint64, uint64, bool) {
	a, b, paired := strings.Cut(device, ":")
	major, majErr := strconv.ParseUint(a, 16, 32)
	minor, minErr := strconv.ParseUint(b, 16, 32)
	ino, inoErr := strconv.ParseUint(inode, 10, 64)
	return unix.Mkdev(uint32(major), uint32(minor)), ino, paired && majErr == nil && minErr == nil && inoErr == nil
}

func mappedELF(m *componentMount, mappings []componentMapping) bool {
	file, err := elf.NewFile(io.NewSectionReader(m.member, 0, m.memberSize))
	if err != nil {
		return false
	}
	defer file.Close()
	if file.Type != elf.ET_DYN || file.Class != elf.ELFCLASS64 || file.Data != elf.ELFDATA2LSB ||
		!((goruntime.GOARCH == "amd64" && file.Machine == elf.EM_X86_64) || (goruntime.GOARCH == "arm64" && file.Machine == elf.EM_AARCH64)) {
		return false
	}
	dynamic := false
	page := uint64(os.Getpagesize())
	type loadedSegment struct{ start, length uint64 }
	segments := make(map[uint64]loadedSegment)
	for _, p := range file.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			return false
		case elf.PT_DYNAMIC:
			dynamic = true
		case elf.PT_LOAD:
			if p.Flags&elf.PF_X == 0 {
				continue
			}
			if p.Flags&elf.PF_W != 0 || p.Filesz == 0 || p.Memsz != p.Filesz ||
				p.Off > uint64(m.memberSize) || p.Filesz > uint64(m.memberSize)-p.Off || p.Off%page != p.Vaddr%page {
				return false
			}
			offset := p.Off / page * page
			if _, duplicate := segments[offset]; duplicate {
				return false
			}
			segments[offset] = loadedSegment{p.Vaddr / page * page, (p.Off + p.Filesz - offset + page - 1) / page * page}
		}
	}
	if !dynamic || len(mappings) != len(segments) {
		return false
	}
	var bias uint64
	for i, vma := range mappings {
		segment, found := segments[vma.offset]
		if !found || vma.start%page != 0 || vma.start < segment.start || vma.end-vma.start != segment.length {
			return false
		}
		if i == 0 {
			bias = vma.start - segment.start
		} else if vma.start-segment.start != bias {
			return false
		}
		delete(segments, vma.offset)
	}
	return len(segments) == 0
}
