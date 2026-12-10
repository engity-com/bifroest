package linux

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGenericELFRejectsDynamicLoaderAndWrongPlatforms(t *testing.T) {
	// Minimal ELF fixtures, not a local product/compiler invocation.
	var ident [16]byte
	copy(ident[:], "\x7fELF")
	ident[elf.EI_CLASS], ident[elf.EI_DATA], ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	for _, dynamic := range []bool{false, true} {
		header := elf.Header64{Ident: ident, Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: 1, Ehsize: 64}
		if dynamic {
			header.Phoff, header.Phentsize, header.Phnum = 64, 56, 1
		}
		var raw bytes.Buffer
		if err := binary.Write(&raw, binary.LittleEndian, header); err != nil {
			t.Fatal(err)
		}
		if dynamic {
			if err := binary.Write(&raw, binary.LittleEndian, elf.Prog64{Type: uint32(elf.PT_INTERP)}); err != nil {
				t.Fatal(err)
			}
		}
		filename := filepath.Join(t.TempDir(), "fixture.elf")
		if err := os.WriteFile(filename, raw.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		if err := ValidateELF(filename, "amd64", "generic"); (err != nil) != dynamic {
			t.Fatal(dynamic, err)
		}
		for _, arch := range []string{"386", "arm64", "unknown"} {
			if err := ValidateELF(filename, arch, "generic"); err == nil {
				t.Fatal(arch)
			}
		}
		if err := ValidateELF(filename, "amd64", "extended"); err == nil {
			t.Fatal("Extended accepted without system PAM")
		}
	}
}

func TestNativeExtendedKeepsPAMButUsesTheBuildrootsActualABI(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("native Linux ELF fixture")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("C compiler is not available")
	}
	root := t.TempDir()
	source, binary := filepath.Join(root, "fixture.c"), filepath.Join(root, "fixture")
	// A tiny C fixture, never a Bifroest/frontend build. The C23 entry point
	// deliberately requires glibc 2.38, above our portable-release ABI ceiling.
	code := `extern long __isoc23_strtol(const char *, char **, int);
extern int pam_start(const char *, const char *, void *, void **);
int main(void) { void *p = 0; return __isoc23_strtol("1", 0, 10) == 1 ? pam_start("", "", 0, &p) : 0; }
`
	if err := os.WriteFile(source, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.CommandContext(t.Context(), cc, source, "-Wl,--no-as-needed", "-l:libpam.so.0", "-o", binary).CombinedOutput()
	if err != nil {
		t.Skipf("fixture needs glibc 2.38+ and the PAM runtime: %s", raw)
	}
	if err := ValidateNativeELF(binary, runtime.GOARCH, "extended"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateELF(binary, runtime.GOARCH, "extended"); err == nil {
		t.Fatal("portable package accepted a newer glibc ABI")
	}
	if err := ValidateNativeELF(binary, runtime.GOARCH, "generic"); err == nil {
		t.Fatal("native packaging weakened Generic's static-only policy")
	}
}

func TestNativeOnlyExtendedELFKeepsArchitectureAndPamChecks(t *testing.T) {
	for _, platform := range []struct {
		arch    string
		machine elf.Machine
		data    elf.Data
	}{
		{"riscv64", elf.EM_RISCV, elf.ELFDATA2LSB},
		{"ppc64le", elf.EM_PPC64, elf.ELFDATA2LSB},
		{"s390x", elf.EM_S390, elf.ELFDATA2MSB},
	} {
		t.Run(platform.arch, func(t *testing.T) {
			for _, entry := range []struct {
				name                        string
				libraries                   []string
				accepted, wrongCPU, wrongBE bool
			}{
				{"system PAM", []string{"libpam.so.0", "libc.so.6"}, true, false, false},
				{"missing PAM", []string{"libc.so.6"}, false, false, false},
				{"missing glibc", []string{"libpam.so.0"}, false, false, false},
				{"undeclared library", []string{"libpam.so.0", "libc.so.6", "libunreviewed.so"}, false, false, false},
				{"wrong machine", []string{"libpam.so.0", "libc.so.6"}, false, true, false},
				{"wrong byte order", []string{"libpam.so.0", "libc.so.6"}, false, false, true},
			} {
				t.Run(entry.name, func(t *testing.T) {
					machine, data := platform.machine, platform.data
					if entry.wrongCPU {
						machine = elf.EM_AARCH64
					}
					if entry.wrongBE {
						if data == elf.ELFDATA2LSB {
							data = elf.ELFDATA2MSB
						} else {
							data = elf.ELFDATA2LSB
						}
					}
					filename := nativeExtendedELFFixture(t, machine, data, entry.libraries)
					if err := ValidateNativeELF(filename, platform.arch, "extended"); (err == nil) != entry.accepted {
						t.Fatalf("native acceptance=%v: %v", entry.accepted, err)
					}
					if err := ValidateELF(filename, platform.arch, "extended"); err == nil {
						t.Fatal("portable matrix accepted a native-only Extended target")
					}
					if err := ValidateNativeELF(filename, platform.arch, "generic"); err == nil {
						t.Fatal("Generic accepted native-only dynamic dependencies")
					}
				})
			}
		})
	}
}

func nativeExtendedELFFixture(t *testing.T, machine elf.Machine, data elf.Data, libraries []string) string {
	t.Helper()
	// A structural ELF fixture: no product build or foreign execution.
	var order binary.ByteOrder = binary.LittleEndian
	if data == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	strtab := []byte{0}
	var dynamic []elf.Dyn64
	for _, library := range libraries {
		dynamic = append(dynamic, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: uint64(len(strtab))})
		strtab = append(strtab, []byte(library)...)
		strtab = append(strtab, 0)
	}
	dynamic = append(dynamic, elf.Dyn64{Tag: int64(elf.DT_NULL)})
	dynamicOffset := (64 + uint64(len(strtab)) + 7) &^ 7
	dynamicSize := uint64(len(dynamic)) * 16
	var ident [16]byte
	copy(ident[:], "\x7fELF")
	ident[elf.EI_CLASS], ident[elf.EI_DATA], ident[elf.EI_VERSION] =
		byte(elf.ELFCLASS64), byte(data), byte(elf.EV_CURRENT)
	header := elf.Header64{Ident: ident, Type: uint16(elf.ET_DYN),
		Machine: uint16(machine), Version: 1, Ehsize: 64,
		Shoff: dynamicOffset + dynamicSize, Shentsize: 64, Shnum: 3}
	sections := []elf.Section64{
		{},
		{Type: uint32(elf.SHT_STRTAB), Off: 64, Size: uint64(len(strtab)), Addralign: 1},
		{Type: uint32(elf.SHT_DYNAMIC), Off: dynamicOffset, Size: dynamicSize, Link: 1, Addralign: 8, Entsize: 16},
	}
	var raw bytes.Buffer
	for _, part := range []any{header, strtab, make([]byte, int(dynamicOffset)-64-len(strtab)), dynamic, sections} {
		if err := binary.Write(&raw, order, part); err != nil {
			t.Fatal(err)
		}
	}
	filename := filepath.Join(t.TempDir(), "fixture.elf")
	if err := os.WriteFile(filename, raw.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return filename
}
