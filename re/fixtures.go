// Adapted in part from Reverse Engineer Anything synthetic test fixture concepts
// (MIT License, Copyright (c) 2026 morluto): deterministic in-memory benign binary
// builders so tests never rely on opaque third-party executables.

package re

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/binary"
)

// BuildBenignPE64Fixture synthesizes a deterministic, valid, harmless 2048-byte
// x86_64 PE32+ DLL image in memory containing:
//   - .text section at RVA 0x1000 (benign add/ret instructions: lea eax,[rcx+rdx]; ret)
//   - .rdata section at RVA 0x2000 (Export Directory exporting "fixture_add",
//     Import Directory importing "KERNEL32.dll!GetTickCount", ASCII & UTF-16LE strings)
//   - .pdata section at RVA 0x3000 (x64 RUNTIME_FUNCTION unwind entry for sub_180001020)
//   - HighEntropyVA + DynamicBase + NXCompat + GuardCF flags
func BuildBenignPE64Fixture() []byte {
	buf := make([]byte, 0x1000) // headers (0x000..0x3ff) + 3 sections * 0x200 raw bytes = 0xa00, padded to 0x1000
	// DOS Header
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 0x80)

	// PE Signature + COFF Header at 0x80
	copy(buf[0x80:0x84], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[0x84:0x86], 0x8664)        // IMAGE_FILE_MACHINE_AMD64
	binary.LittleEndian.PutUint16(buf[0x86:0x88], 3)             // NumberOfSections = 3 (.text, .rdata, .pdata)
	binary.LittleEndian.PutUint16(buf[0x94:0x96], 0xf0)          // SizeOfOptionalHeader (PE32+)
	binary.LittleEndian.PutUint16(buf[0x96:0x98], 0x0022|0x2000) // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL

	// OptionalHeader64 at 0x98 (length 0xf0 -> ends at 0x188)
	opt := buf[0x98:]
	binary.LittleEndian.PutUint16(opt[0:2], 0x20b)                         // PE32+ magic
	binary.LittleEndian.PutUint32(opt[16:20], 0x1000)                      // AddressOfEntryPoint RVA
	binary.LittleEndian.PutUint32(opt[20:24], 0x1000)                      // BaseOfCode
	binary.LittleEndian.PutUint64(opt[24:32], 0x180000000)                 // ImageBase
	binary.LittleEndian.PutUint32(opt[32:36], 0x1000)                      // SectionAlignment
	binary.LittleEndian.PutUint32(opt[36:40], 0x200)                       // FileAlignment
	binary.LittleEndian.PutUint16(opt[40:42], 6)                           // MajorOperatingSystemVersion
	binary.LittleEndian.PutUint16(opt[48:50], 6)                           // MajorSubsystemVersion
	binary.LittleEndian.PutUint32(opt[56:60], 0x4000)                      // SizeOfImage
	binary.LittleEndian.PutUint32(opt[60:64], 0x400)                       // SizeOfHeaders
	binary.LittleEndian.PutUint16(opt[68:70], 3)                           // Subsystem = CONSOLE
	binary.LittleEndian.PutUint16(opt[70:72], 0x0020|0x0040|0x0100|0x4000) // HighEntropyVA | DynamicBase | NX | GuardCF
	binary.LittleEndian.PutUint32(opt[108:112], 16)                        // NumberOfRvaAndSizes

	// DataDirectory starts at opt[112:]
	// Dir[0] Export Table: RVA 0x2000, Size 0x60
	binary.LittleEndian.PutUint32(opt[112+0*8:], 0x2000)
	binary.LittleEndian.PutUint32(opt[112+0*8+4:], 0x60)
	// Dir[1] Import Table: RVA 0x2080, Size 40
	binary.LittleEndian.PutUint32(opt[112+1*8:], 0x2080)
	binary.LittleEndian.PutUint32(opt[112+1*8+4:], 40)
	// Dir[3] Exception (.pdata) Table: RVA 0x3000, Size 12
	binary.LittleEndian.PutUint32(opt[112+3*8:], 0x3000)
	binary.LittleEndian.PutUint32(opt[112+3*8+4:], 12)

	// Section Table at 0x188 (each 40 bytes)
	putSec := func(idx int, name string, vsize, rva, rawsz, rawoff, chars uint32) {
		s := buf[0x188+idx*40 : 0x188+(idx+1)*40]
		copy(s[:8], []byte(name))
		binary.LittleEndian.PutUint32(s[8:12], vsize)
		binary.LittleEndian.PutUint32(s[12:16], rva)
		binary.LittleEndian.PutUint32(s[16:20], rawsz)
		binary.LittleEndian.PutUint32(s[20:24], rawoff)
		binary.LittleEndian.PutUint32(s[36:40], chars)
	}
	// .text: VirtualSize 0x300 > RawSize 0x200 (exercises BSS tail 0x1200..0x1300!)
	putSec(0, ".text", 0x300, 0x1000, 0x200, 0x400, 0x60000020)  // CODE | EXECUTE | READ
	putSec(1, ".rdata", 0x200, 0x2000, 0x200, 0x600, 0x40000040) // INITIALIZED_DATA | READ
	putSec(2, ".pdata", 0x100, 0x3000, 0x200, 0x800, 0x40000040) // INITIALIZED_DATA | READ

	// .text raw bytes at file offset 0x400 (RVA 0x1000):
	// 0x1000: 8d 04 11 c3 ("lea eax, [rcx+rdx]; ret")
	copy(buf[0x400:], []byte{0x8d, 0x04, 0x11, 0xc3})
	// 0x1020: 48 83 ec 28 31 c0 48 83 c4 28 c3 (helper non-leaf function covered by .pdata)
	copy(buf[0x420:], []byte{0x48, 0x83, 0xec, 0x28, 0x31, 0xc0, 0x48, 0x83, 0xc4, 0x28, 0xc3})

	// .rdata raw bytes at file offset 0x600 (RVA 0x2000):
	rd := buf[0x600:0x800]
	// Export Directory at RVA 0x2000 (rd[0:40])
	binary.LittleEndian.PutUint32(rd[12:16], 0x2040)     // Name RVA ("fixture.dll")
	binary.LittleEndian.PutUint32(rd[16:20], 1)          // Base ordinal = 1
	binary.LittleEndian.PutUint32(rd[20:24], 1)          // NumberOfFunctions = 1
	binary.LittleEndian.PutUint32(rd[24:28], 1)          // NumberOfNames = 1
	binary.LittleEndian.PutUint32(rd[28:32], 0x2028)     // AddressOfFunctions RVA
	binary.LittleEndian.PutUint32(rd[32:36], 0x202c)     // AddressOfNames RVA
	binary.LittleEndian.PutUint32(rd[36:40], 0x2030)     // AddressOfNameOrdinals RVA
	binary.LittleEndian.PutUint32(rd[0x28:0x2c], 0x1000) // Func[0] -> RVA 0x1000
	binary.LittleEndian.PutUint32(rd[0x2c:0x30], 0x2050) // Name[0] -> RVA 0x2050 ("fixture_add")
	binary.LittleEndian.PutUint16(rd[0x30:0x32], 0)      // Ordinal index 0
	copy(rd[0x40:], "fixture.dll\x00")
	copy(rd[0x50:], "fixture_add\x00")

	// Import Directory at RVA 0x2080 (rd[0x80:0xa8]): 1 descriptor + 1 null terminator
	binary.LittleEndian.PutUint32(rd[0x80:0x84], 0x20b0) // OriginalFirstThunk (ILT RVA)
	binary.LittleEndian.PutUint32(rd[0x8c:0x90], 0x20d0) // Name RVA ("KERNEL32.dll")
	binary.LittleEndian.PutUint32(rd[0x90:0x94], 0x20c0) // FirstThunk (IAT RVA)
	// ILT & IAT 64-bit thunks -> Hint/Name at RVA 0x20e0
	binary.LittleEndian.PutUint64(rd[0xb0:0xb8], 0x20e0)
	binary.LittleEndian.PutUint64(rd[0xc0:0xc8], 0x20e0)
	copy(rd[0xd0:], "KERNEL32.dll\x00")
	// IMAGE_IMPORT_BY_NAME at 0xe0: uint16 Hint=0 + "GetTickCount\x00"
	copy(rd[0xe2:], "GetTickCount\x00")
	// Benign protocol marker string at RVA 0x2110 (file offset 0x710)
	copy(rd[0x110:], "ARTEX-RE-FIXTURE-PROTOCOL/1.0\x00")

	// .pdata raw bytes at file offset 0x800 (RVA 0x3000):
	// RUNTIME_FUNCTION { BeginAddress: 0x1020, EndAddress: 0x102b, UnwindInfoAddress: 0x2150 }
	pd := buf[0x800:]
	binary.LittleEndian.PutUint32(pd[0:4], 0x1020)
	binary.LittleEndian.PutUint32(pd[4:8], 0x102b)
	binary.LittleEndian.PutUint32(pd[8:12], 0x2150)

	return buf
}

// BuildBenignELF64RustFixture synthesizes a valid, harmless x86_64 ELF64 PIE
// shared/executable binary containing PT_LOAD, PT_GNU_STACK (NX), GNU Build-ID,
// and a compressed `.dep-v0` Rust cargo-auditable dependency section.
func BuildBenignELF64RustFixture() []byte {
	var depZlib bytes.Buffer
	zw := zlib.NewWriter(&depZlib)
	_, _ = zw.Write([]byte(`{"packages":[{"name":"artex-fixture","version":"0.1.0","source":"local","kind":"runtime","dependencies":[1],"root":true},{"name":"serde","version":"1.0.210","source":"crates.io","kind":"runtime","dependencies":[],"root":false}]}`))
	_ = zw.Close()
	depBytes := depZlib.Bytes()

	// GNU Build-ID note: namesz=4 ("GNU\x00"), descsz=8, type=3 (NT_GNU_BUILD_ID)
	note := make([]byte, 24)
	binary.LittleEndian.PutUint32(note[0:4], 4)
	binary.LittleEndian.PutUint32(note[4:8], 8)
	binary.LittleEndian.PutUint32(note[8:12], 3)
	copy(note[12:16], "GNU\x00")
	copy(note[16:24], []byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0x00, 0x01})

	shstrtab := []byte("\x00.text\x00.note.gnu.build-id\x00.dep-v0\x00.rodata\x00.shstrtab\x00")
	rodata := []byte("/rustc/a1b2c3d4e5f60718293a4b5c6d7e8f9012345678/library/core/src/panicking.rs\x00")

	buf := make([]byte, 0x1000)
	// ELF64 Header (64 bytes)
	copy(buf[:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = 2                                            // ELFCLASS64
	buf[5] = 1                                            // ELFDATA2LSB
	buf[6] = 1                                            // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], uint16(3))  // ET_DYN (PIE)
	binary.LittleEndian.PutUint16(buf[18:20], uint16(62)) // EM_X86_64
	binary.LittleEndian.PutUint32(buf[20:24], 1)          // EV_CURRENT
	binary.LittleEndian.PutUint64(buf[24:32], 0x1000)     // e_entry
	binary.LittleEndian.PutUint64(buf[32:40], 64)         // e_phoff
	binary.LittleEndian.PutUint64(buf[40:48], 0x800)      // e_shoff
	binary.LittleEndian.PutUint16(buf[52:54], 64)         // e_ehsize
	binary.LittleEndian.PutUint16(buf[54:56], 56)         // e_phentsize
	binary.LittleEndian.PutUint16(buf[56:58], 2)          // e_phnum (PT_LOAD + PT_GNU_STACK)
	binary.LittleEndian.PutUint16(buf[58:60], 64)         // e_shentsize
	binary.LittleEndian.PutUint16(buf[60:62], 6)          // e_shnum
	binary.LittleEndian.PutUint16(buf[62:64], 5)          // e_shstrndx

	// Program Header 0: PT_LOAD mapping 0x0..0x700 at VA 0x1000 (PF_R | PF_X)
	ph0 := buf[64 : 64+56]
	binary.LittleEndian.PutUint32(ph0[0:4], 1)        // PT_LOAD
	binary.LittleEndian.PutUint32(ph0[4:8], 5)        // PF_R | PF_X
	binary.LittleEndian.PutUint64(ph0[8:16], 0x200)   // p_offset
	binary.LittleEndian.PutUint64(ph0[16:24], 0x1000) // p_vaddr
	binary.LittleEndian.PutUint64(ph0[24:32], 0x1000) // p_paddr
	binary.LittleEndian.PutUint64(ph0[32:40], 0x400)  // p_filesz
	binary.LittleEndian.PutUint64(ph0[40:48], 0x400)  // p_memsz
	binary.LittleEndian.PutUint64(ph0[48:56], 0x1000) // p_align

	// Program Header 1: PT_GNU_STACK (0x6474e551) with PF_R | PF_W (non-executable stack -> NX enabled)
	ph1 := buf[64+56 : 64+112]
	binary.LittleEndian.PutUint32(ph1[0:4], 0x6474e551)
	binary.LittleEndian.PutUint32(ph1[4:8], 6) // PF_R | PF_W

	// Section payloads
	copy(buf[0x200:], []byte{0x31, 0xc0, 0xc3}) // xor eax, eax; ret
	copy(buf[0x240:], note)
	copy(buf[0x280:], rodata)
	copy(buf[0x400:], depBytes)
	copy(buf[0x600:], shstrtab)

	// Section Headers at 0x800 (6 * 64 bytes)
	putShdr := func(idx int, nameOff, shType uint32, flags, addr, off, sz uint64) {
		s := buf[0x800+idx*64 : 0x800+(idx+1)*64]
		binary.LittleEndian.PutUint32(s[0:4], nameOff)
		binary.LittleEndian.PutUint32(s[4:8], shType)
		binary.LittleEndian.PutUint64(s[8:16], flags)
		binary.LittleEndian.PutUint64(s[16:24], addr)
		binary.LittleEndian.PutUint64(s[24:32], off)
		binary.LittleEndian.PutUint64(s[32:40], sz)
	}
	// Offsets into shstrtab: "\x00"(0) ".text\x00"(1) ".note.gnu.build-id\x00"(7) ".dep-v0\x00"(26) ".rodata\x00"(34) ".shstrtab\x00"(42)
	putShdr(1, 1, 1, 6, 0x1000, 0x200, 3)                    // .text (SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR)
	putShdr(2, 7, 7, 2, 0x1040, 0x240, uint64(len(note)))    // .note.gnu.build-id (SHT_NOTE)
	putShdr(3, 26, 1, 0, 0, 0x400, uint64(len(depBytes)))    // .dep-v0
	putShdr(4, 34, 1, 2, 0x1080, 0x280, uint64(len(rodata))) // .rodata
	putShdr(5, 42, 3, 0, 0, 0x600, uint64(len(shstrtab)))    // .shstrtab (SHT_STRTAB)

	return buf
}

// BuildBenignAPKFixture synthesizes a harmless ZIP container structured as an Android APK.
func BuildBenignAPKFixture() []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w1, _ := zw.Create("AndroidManifest.xml")
	_, _ = w1.Write([]byte("manifest-placeholder"))
	w2, _ := zw.Create("classes.dex")
	_, _ = w2.Write([]byte("dex\n035\x00placeholder"))
	_ = zw.Close()
	return b.Bytes()
}

// BuildBenignUImageFixture synthesizes a harmless 128-byte U-Boot uImage firmware header + payload.
func BuildBenignUImageFixture() []byte {
	buf := make([]byte, 128)
	binary.BigEndian.PutUint32(buf[0:4], 0x27051956)   // ih_magic
	binary.BigEndian.PutUint32(buf[12:16], 64)         // ih_size
	binary.BigEndian.PutUint32(buf[16:20], 0x80008000) // ih_load
	binary.BigEndian.PutUint32(buf[20:24], 0x80008040) // ih_ep
	buf[28] = 5                                        // Linux
	buf[29] = 2                                        // ARM
	copy(buf[32:64], "ARTEX-Benign-Firmware-2.4")
	return buf
}
