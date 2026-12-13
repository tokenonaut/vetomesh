package observation

import (
	"debug/elf"
	"encoding/binary"

	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

const directComponentRuntime = "2.3.6"

type directComponentImageEnrollment struct {
	Reference    string `json:"reference"`
	ManifestPath string `json:"manifestPath"`
	ManifestSize int64  `json:"manifestSize"`
	ConfigPath   string `json:"configPath"`
}

type directComponentImage struct {
	configDigest string
}

func (e directComponentImageEnrollment) load(manifestDigest, architecture string) (directComponentImage, bool) {
	raw, err := readPrivateEnrollment(e.ManifestPath, true)
	if err != nil {
		return directComponentImage{}, false
	}
	config, err := readPrivateEnrollment(e.ConfigPath, true)
	if err != nil {
		return directComponentImage{}, false
	}
	return verifyDirectComponentImage(e, manifestDigest, architecture, raw, config)
}

func verifyDirectComponentImage(e directComponentImageEnrollment, manifestDigest, architecture string, raw, config []byte) (directComponentImage, bool) {
	digest, ok := oci.VerifyPlatformImage(e.Reference, manifestDigest, architecture, e.ManifestSize, raw, config)
	return directComponentImage{configDigest: digest}, ok
}

func (p *componentProcess) directComponentExecutable() bool {
	var header [20]byte
	if _, err := p.exe.ReadAt(header[:], 0); err != nil || string(header[:4]) != "\x7fELF" ||
		header[elf.EI_CLASS] != byte(elf.ELFCLASS64) || header[elf.EI_DATA] != byte(elf.ELFDATA2LSB) {
		return false
	}
	kind := elf.Type(binary.LittleEndian.Uint16(header[16:18]))
	machine := elf.Machine(binary.LittleEndian.Uint16(header[18:20]))
	return machine == elf.EM_X86_64 && (kind == elf.ET_EXEC || kind == elf.ET_DYN)
}
