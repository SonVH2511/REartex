// Adapted in part from Reverse Engineer Anything (MIT License, Copyright (c) 2026 morluto):
// src/domain/artifactFormatRecognition.ts, src/domain/targetFormats.ts,
// src/artifacts/ArtifactEmbeddedFormatProbes.ts.

package re

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"strings"
)

// FormatIdentity describes the statically recognized container/executable format.
type FormatIdentity struct {
	Format           string   `json:"format"`
	Category         string   `json:"category"` // executable | library | managed | package | firmware | data | raw
	Subtype          string   `json:"subtype,omitempty"`
	Arch             string   `json:"arch,omitempty"`
	Endianness       string   `json:"endianness,omitempty"`
	Bits             int      `json:"bits,omitempty"`
	EmbeddedRuntimes []string `json:"embedded_runtimes,omitempty"`
}

var (
	dotnetBundleSig = []byte{
		0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
		0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
		0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18,
		0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
	}
	winShortcutCLSID = []byte{
		0x4c, 0x00, 0x00, 0x00,
		0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
	}
)

// IdentifyBytes classifies data purely from magic headers, structural offsets,
// and bounded container directories without executing anything.
func IdentifyBytes(data []byte, filenameHint string) FormatIdentity {
	n := len(data)
	if n == 0 {
		return FormatIdentity{Format: "empty", Category: "raw"}
	}

	// 1. Native Executable & Object Containers (ELF, PE/MZ, Mach-O, WASM)
	if n >= 16 && bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		id := FormatIdentity{Format: "elf", Category: "executable"}
		switch data[4] {
		case 1:
			id.Bits = 32
		case 2:
			id.Bits = 64
		}
		switch data[5] {
		case 1:
			id.Endianness = "little"
		case 2:
			id.Endianness = "big"
		}
		if n >= 20 && id.Endianness != "" {
			var bo binary.ByteOrder = binary.LittleEndian
			if id.Endianness == "big" {
				bo = binary.BigEndian
			}
			eType := bo.Uint16(data[16:18])
			eMach := bo.Uint16(data[18:20])
			id.Arch = elfMachineName(eMach)
			switch eType {
			case 1:
				id.Subtype = "relocatable-object"
				id.Category = "library"
			case 2:
				id.Subtype = "executable"
			case 3:
				id.Subtype = "shared-or-pie"
			case 4:
				id.Subtype = "core-dump"
				id.Category = "data"
			}
		}
		id.EmbeddedRuntimes = detectEmbeddedRuntimes(data)
		return id
	}

	if n >= 2 && data[0] == 'M' && data[1] == 'Z' {
		if n >= 0x40 {
			peOff := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
			if peOff >= 0 && peOff+24 <= n && bytes.Equal(data[peOff:peOff+4], []byte{'P', 'E', 0, 0}) {
				id := FormatIdentity{Format: "pe", Category: "executable", Endianness: "little"}
				mach := binary.LittleEndian.Uint16(data[peOff+4 : peOff+6])
				chars := binary.LittleEndian.Uint16(data[peOff+22 : peOff+24])
				id.Arch = peMachineName(mach)
				if chars&0x2000 != 0 {
					id.Category = "library"
					id.Subtype = "dll"
				} else {
					id.Subtype = "exe"
				}
				optOff := peOff + 24
				if optOff+2 <= n {
					optMagic := binary.LittleEndian.Uint16(data[optOff : optOff+2])
					switch optMagic {
					case 0x10b:
						id.Bits = 32
						// Check COM descriptor (CLI .NET DataDirectory[14]) at optOff + 96 + 14*8 = optOff + 208
						if optOff+216 <= n && binary.LittleEndian.Uint32(data[optOff+208:optOff+212]) != 0 &&
							binary.LittleEndian.Uint32(data[optOff+212:optOff+216]) >= 0x48 {
							id.Category = "managed"
							id.Subtype = "dotnet-pe32"
							id.EmbeddedRuntimes = appendUnique(id.EmbeddedRuntimes, "dotnet-cli")
						}
					case 0x20b:
						id.Bits = 64
						// Check COM descriptor (DataDirectory[14]) at optOff + 112 + 14*8 = optOff + 224
						if optOff+232 <= n && binary.LittleEndian.Uint32(data[optOff+224:optOff+228]) != 0 &&
							binary.LittleEndian.Uint32(data[optOff+228:optOff+232]) >= 0x48 {
							id.Category = "managed"
							id.Subtype = "dotnet-pe32+"
							id.EmbeddedRuntimes = appendUnique(id.EmbeddedRuntimes, "dotnet-cli")
						}
					}
				}
				for _, rt := range detectEmbeddedRuntimes(data) {
					id.EmbeddedRuntimes = appendUnique(id.EmbeddedRuntimes, rt)
				}
				return id
			}
		}
		return FormatIdentity{Format: "dos-mz", Category: "executable", Arch: "x86-16", Endianness: "little", Bits: 16}
	}

	if n >= 8 {
		m32 := binary.BigEndian.Uint32(data[:4])
		switch m32 {
		case 0xfeedface, 0xcefaedfe:
			end := "big"
			if m32 == 0xcefaedfe {
				end = "little"
			}
			return FormatIdentity{
				Format: "mach-o", Category: "executable", Endianness: end, Bits: 32,
				EmbeddedRuntimes: detectEmbeddedRuntimes(data),
			}
		case 0xfeedfacf, 0xcffaedfe:
			end := "big"
			if m32 == 0xcffaedfe {
				end = "little"
			}
			return FormatIdentity{
				Format: "mach-o", Category: "executable", Endianness: end, Bits: 64,
				EmbeddedRuntimes: detectEmbeddedRuntimes(data),
			}
		case 0xcafebabe, 0xcafebabf:
			// Distinguish Java .class (version at bytes 4..8 typically >= 45 and nSlices huge) vs Mach-O Universal FAT.
			count := binary.BigEndian.Uint32(data[4:8])
			if m32 == 0xcafebabe && count >= 44 && (n < 28 || count > 32) {
				return FormatIdentity{Format: "java-class", Category: "managed", Endianness: "big"}
			}
			return FormatIdentity{Format: "mach-o-universal", Category: "executable", Endianness: "big"}
		}
	}

	if n >= 8 && bytes.Equal(data[:4], []byte{0x00, 'a', 's', 'm'}) {
		return FormatIdentity{Format: "wasm", Category: "executable", Endianness: "little", Bits: 32}
	}

	// 2. Packages & Archives (ZIP / APK / IPA / JAR / MSIX, TAR, GZIP)
	if n >= 4 && (bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}) || bytes.Equal(data[:4], []byte{'P', 'K', 0x05, 0x06})) {
		return classifyZipSubtype(data, filenameHint)
	}
	if n >= 3 && data[0] == 0x1f && data[1] == 0x8b && data[2] == 0x08 {
		return FormatIdentity{Format: "gzip", Category: "package"}
	}
	if n >= 265 && (bytes.Equal(data[257:262], []byte("ustar")) || bytes.Equal(data[257:265], []byte("ustar  \x00"))) {
		return FormatIdentity{Format: "tar", Category: "package"}
	}

	// 3. Firmware & Hardware Images (U-Boot uImage, FIT/DTB, Android Boot/OTA, UF2, DfuSe, UEFI FV, ESP, ISO9660, Intel HEX, SREC)
	if n >= 64 && binary.BigEndian.Uint32(data[:4]) == 0x27051956 {
		return FormatIdentity{Format: "uimage", Category: "firmware", Endianness: "big"}
	}
	if n >= 40 && binary.BigEndian.Uint32(data[:4]) == 0xd00dfeed {
		if bytes.Contains(data[:min(n, 4096)], []byte("images\x00")) {
			return FormatIdentity{Format: "fit", Category: "firmware", Endianness: "big", Subtype: "u-boot-fit"}
		}
		return FormatIdentity{Format: "devicetree", Category: "firmware", Endianness: "big", Subtype: "fdt-dtb"}
	}
	if n >= 8 && bytes.Equal(data[:8], []byte("ANDROID!")) {
		return FormatIdentity{Format: "android-boot-image", Category: "firmware", Endianness: "little"}
	}
	if n >= 4 && bytes.Equal(data[:4], []byte("CrAU")) {
		return FormatIdentity{Format: "android-ota-payload", Category: "firmware", Endianness: "big"}
	}
	if n >= 512 && bytes.Equal(data[:8], []byte{'U', 'F', '2', '\n', 0x57, 0x51, 0x5d, 0x9e}) &&
		binary.LittleEndian.Uint32(data[508:512]) == 0x0ab16f30 {
		return FormatIdentity{Format: "uf2", Category: "firmware", Endianness: "little"}
	}
	if n >= 11 && bytes.Equal(data[:5], []byte("DfuSe")) {
		return FormatIdentity{Format: "dfuse", Category: "firmware", Endianness: "little"}
	}
	if n >= 48 && bytes.Equal(data[40:44], []byte("_FVH")) {
		return FormatIdentity{Format: "uefi-fv", Category: "firmware", Endianness: "little"}
	}
	if n >= 0x8006 && bytes.Equal(data[0x8001:0x8006], []byte("CD001")) {
		return FormatIdentity{Format: "iso9660", Category: "firmware"}
	}
	if n >= 24 && data[0] == 0xe9 && data[1] >= 1 && data[1] <= 16 && data[2] <= 5 {
		return FormatIdentity{Format: "esp-image", Category: "firmware", Endianness: "little"}
	}
	if isIntelHex(data) {
		return FormatIdentity{Format: "intel-hex", Category: "firmware"}
	}
	if isMotorolaSRec(data) {
		return FormatIdentity{Format: "srec", Category: "firmware"}
	}

	// 4. Data, Runtime & Forensic Artifacts (SQLite, Plist, LNK, IL2CPP, GGUF, DEX)
	if n >= 16 && bytes.Equal(data[:16], []byte("SQLite format 3\x00")) {
		return FormatIdentity{Format: "sqlite", Category: "data"}
	}
	if n >= 8 && bytes.Equal(data[:8], []byte("bplist00")) {
		return FormatIdentity{Format: "plist", Category: "data", Subtype: "binary-plist"}
	}
	if n >= 20 && bytes.Equal(data[:20], winShortcutCLSID) {
		return FormatIdentity{Format: "windows-shortcut", Category: "data", Subtype: "lnk"}
	}
	if n >= 8 && binary.LittleEndian.Uint32(data[:4]) == 0xfab11baf {
		return FormatIdentity{Format: "unity-il2cpp-metadata", Category: "managed", Endianness: "little"}
	}
	if n >= 8 && bytes.Equal(data[:4], []byte("GGUF")) {
		return FormatIdentity{Format: "gguf", Category: "data", Endianness: "little"}
	}
	if n >= 8 && bytes.Equal(data[:4], []byte("dex\n")) {
		return FormatIdentity{Format: "dex", Category: "managed", Arch: "dalvik", Endianness: "little"}
	}

	return FormatIdentity{Format: "raw-binary", Category: "raw"}
}

func classifyZipSubtype(data []byte, filenameHint string) FormatIdentity {
	id := FormatIdentity{Format: "zip", Category: "package"}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return id
	}
	var hasManifest, hasDex, hasPayloadApp, hasMetaInf, hasAppxManifest bool
	limit := min(len(zr.File), 512)
	for i := 0; i < limit; i++ {
		name := zr.File[i].Name
		switch {
		case name == "AndroidManifest.xml":
			hasManifest = true
		case strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex"):
			hasDex = true
		case strings.HasPrefix(name, "Payload/") && strings.Contains(name, ".app/"):
			hasPayloadApp = true
		case strings.HasPrefix(name, "META-INF/MANIFEST.MF"):
			hasMetaInf = true
		case name == "AppxManifest.xml":
			hasAppxManifest = true
		}
	}
	switch {
	case hasManifest && hasDex:
		id.Format = "apk"
		id.Subtype = "android-package"
	case hasPayloadApp:
		id.Format = "ipa"
		id.Subtype = "ios-package"
	case hasAppxManifest:
		id.Format = "msix"
		id.Subtype = "windows-package"
	case hasMetaInf || strings.HasSuffix(strings.ToLower(filenameHint), ".jar"):
		id.Format = "jar"
		id.Subtype = "jvm-archive"
	}
	return id
}

func detectEmbeddedRuntimes(data []byte) []string {
	var out []string
	// Bounded scan window (first 32 MiB + last 4 MiB) so giant files remain instantaneous.
	scan := func(hay []byte) {
		if bytes.Contains(hay, []byte("\xff Go buildinf:")) || bytes.Contains(hay, []byte("runtime.main")) {
			out = appendUnique(out, "go")
		}
		if bytes.Contains(hay, []byte(".dep-v0")) || bytes.Contains(hay, []byte("/rustc/")) {
			out = appendUnique(out, "rust")
		}
		if bytes.Contains(hay, dotnetBundleSig) {
			out = appendUnique(out, "dotnet-single-file-bundle")
		}
		if bytes.Contains(hay, []byte("MEI\x0c\x0b\x0a\x0b\x0e")) {
			out = appendUnique(out, "pyinstaller")
		}
		if bytes.Contains(hay, []byte("NODE_SEA_BLOB")) || bytes.Contains(hay, []byte("NODE_SEA_FUSE_")) {
			out = appendUnique(out, "node-sea")
		}
		if bytes.Contains(hay, []byte("---- Bun! ----")) {
			out = appendUnique(out, "bun-standalone")
		}
		if bytes.Contains(hay, []byte("d3n0l4nd")) {
			out = appendUnique(out, "deno-standalone")
		}
		if bytes.Contains(hay, []byte("tauri://")) || bytes.Contains(hay, []byte("core:webview:default")) || bytes.Contains(hay, []byte("__TAURI_")) {
			out = appendUnique(out, "tauri")
		}
		if bytes.Contains(hay, []byte("V8.Runtime_")) || bytes.Contains(hay, []byte("v8::internal::")) || bytes.Contains(hay, []byte("rusty_v8")) {
			out = appendUnique(out, "v8-embedded")
		}
		if bytes.Contains(hay, []byte("ELECTRON_RUN_AS_NODE")) || bytes.Contains(hay, []byte("app.asar")) {
			out = appendUnique(out, "electron")
		}
		if bytes.Contains(hay, []byte("_kDartIsolateSnapshotInstructions")) {
			out = appendUnique(out, "flutter-dart")
		}
		if bytes.Contains(hay, []byte("wails://")) || bytes.Contains(hay, []byte("wails.io")) {
			out = appendUnique(out, "wails")
		}
		if bytes.Contains(hay, []byte("__nuitka_version__")) || bytes.Contains(hay, []byte("Nuitka_FunctionObject")) {
			out = appendUnique(out, "nuitka-python")
		}
		if bytes.Contains(hay, []byte("GDPC")) && bytes.Contains(hay, []byte("Godot Engine")) {
			out = appendUnique(out, "godot-pck")
		}
		if bytes.Contains(hay, []byte("AU3!EA06")) || bytes.Contains(hay, []byte("AU3!EA05")) {
			out = appendUnique(out, "autoit")
		}
		if bytes.Contains(hay, []byte("LuaJIT")) || bytes.Contains(hay, []byte("\x1bLJ\x02")) {
			out = appendUnique(out, "luajit")
		}
		if bytes.Contains(hay, []byte("JS_NewRuntime")) && bytes.Contains(hay, []byte("QuickJS")) {
			out = appendUnique(out, "quickjs-embedded")
		}
		if bytes.Contains(hay, []byte("UPX!")) {
			out = appendUnique(out, "upx-packed")
		}
		// Trailing self-extracting ZIP EOCD check in the tail window.
		if idx := bytes.LastIndex(hay, []byte{'P', 'K', 0x05, 0x06}); idx > 64 {
			out = appendUnique(out, "embedded-zip-overlay")
		}
	}
	const headCap = 32 << 20
	const tailCap = 4 << 20
	if len(data) <= headCap+tailCap {
		scan(data)
	} else {
		scan(data[:headCap])
		scan(data[len(data)-tailCap:])
	}
	return out
}

func isIntelHex(data []byte) bool {
	if len(data) < 11 || data[0] != ':' {
		return false
	}
	lineEnd := bytes.IndexByte(data[:min(len(data), 600)], '\n')
	if lineEnd < 10 {
		lineEnd = min(len(data), 600)
	}
	line := bytes.TrimRight(data[1:lineEnd], "\r")
	if len(line) < 10 || len(line)%2 != 0 {
		return false
	}
	for _, c := range line {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isMotorolaSRec(data []byte) bool {
	if len(data) < 10 || data[0] != 'S' || (data[1] < '0' || data[1] > '9') {
		return false
	}
	lineEnd := bytes.IndexByte(data[:min(len(data), 600)], '\n')
	if lineEnd < 8 {
		return false
	}
	line := bytes.TrimRight(data[2:lineEnd], "\r")
	if len(line) < 6 || len(line)%2 != 0 {
		return false
	}
	for _, c := range line {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func elfMachineName(m uint16) string {
	switch m {
	case 3:
		return "x86"
	case 8:
		return "mips"
	case 20:
		return "ppc"
	case 21:
		return "ppc64"
	case 40:
		return "arm"
	case 62:
		return "x86_64"
	case 183:
		return "arm64"
	case 243:
		return "riscv"
	default:
		return "unknown"
	}
}

func peMachineName(m uint16) string {
	switch m {
	case 0x014c:
		return "x86"
	case 0x8664:
		return "x86_64"
	case 0x01c0, 0x01c4:
		return "arm"
	case 0xaa64:
		return "arm64"
	default:
		return "unknown"
	}
}

func appendUnique(list []string, item string) []string {
	for _, v := range list {
		if v == item {
			return list
		}
	}
	return append(list, item)
}
