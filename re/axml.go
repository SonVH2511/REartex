package re

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
)

// APKComponent summarizes one declared Android component in AndroidManifest.xml.
type APKComponent struct {
	Type       string `json:"type"` // activity | activity-alias | service | receiver | provider
	Name       string `json:"name"`
	Exported   string `json:"exported,omitempty"`
	Permission string `json:"permission,omitempty"`
}

// AXMLPoisonedAttribute records an anti-RE poisoned StringPool attribute name recovered via RES_XML_RESOURCE_MAP.
type AXMLPoisonedAttribute struct {
	StringIndex   int    `json:"string_index"`
	ResourceID    string `json:"resource_id,omitempty"`
	RawSnippet    string `json:"raw_snippet"`
	RecoveredName string `json:"recovered_name"`
}

// APKMetadata captures resilient pure-Go static APK manifest & container tampering telemetry.
type APKMetadata struct {
	Package              string                  `json:"package,omitempty"`
	VersionName          string                  `json:"version_name,omitempty"`
	VersionCode          string                  `json:"version_code,omitempty"`
	MinSDK               string                  `json:"min_sdk,omitempty"`
	TargetSDK            string                  `json:"target_sdk,omitempty"`
	ApplicationClass     string                  `json:"application_class,omitempty"`
	ApplicationLabel     string                  `json:"application_label,omitempty"`
	AppComponentFactory  string                  `json:"app_component_factory,omitempty"`
	UsesCleartextTraffic string                  `json:"uses_cleartext_traffic,omitempty"`
	Permissions          []string                `json:"permissions,omitempty"`
	Components           []APKComponent          `json:"components,omitempty"`
	DexFiles             []string                `json:"dex_files,omitempty"`
	PoisonedAttributes   []AXMLPoisonedAttribute `json:"poisoned_attributes,omitempty"`
	TamperingIndicators  []string                `json:"tampering_indicators,omitempty"`
	DecodedManifestXML   string                  `json:"decoded_manifest_xml,omitempty"`
}

// DecodedAXML holds the decoded XML text and extracted manifest metadata from an Android Binary XML blob.
type DecodedAXML struct {
	XML  string
	Meta APKMetadata
}

// Standard Android framework attribute resource IDs (android.R.attr.*) used to recover
// attribute names when anti-RE packers poison AndroidManifest.xml's StringPool.
var androidAttrResIDs = map[uint32]string{
	0x01010000: "theme",
	0x01010001: "label",
	0x01010002: "icon",
	0x01010003: "name",
	0x01010004: "manageSpaceActivity",
	0x01010005: "allowClearUserData",
	0x01010006: "permission",
	0x01010007: "readPermission",
	0x01010008: "writePermission",
	0x01010009: "protectionLevel",
	0x0101000a: "permissionGroup",
	0x0101000b: "sharedUserId",
	0x0101000c: "hasCode",
	0x0101000d: "persistent",
	0x0101000e: "enabled",
	0x0101000f: "debuggable",
	0x01010010: "exported",
	0x01010011: "process",
	0x01010012: "taskAffinity",
	0x01010013: "multiprocess",
	0x01010014: "finishOnTaskLaunch",
	0x01010015: "clearTaskOnLaunch",
	0x01010016: "stateNotNeeded",
	0x01010017: "excludeFromRecents",
	0x01010018: "authorities",
	0x01010019: "syncable",
	0x0101001a: "initOrder",
	0x0101001b: "grantUriPermissions",
	0x0101001c: "priority",
	0x0101001d: "launchMode",
	0x0101001e: "screenOrientation",
	0x0101001f: "configChanges",
	0x01010020: "description",
	0x01010021: "targetPackage",
	0x01010024: "value",
	0x01010025: "resource",
	0x01010026: "mimeType",
	0x01010027: "scheme",
	0x01010028: "host",
	0x01010029: "port",
	0x0101002a: "path",
	0x0101002b: "pathPrefix",
	0x0101002c: "pathPattern",
	0x0101002d: "action",
	0x0101002e: "data",
	0x0101002f: "targetClass",
	0x0101020c: "minSdkVersion",
	0x0101021b: "versionCode",
	0x0101021c: "versionName",
	0x01010225: "resource",
	0x01010270: "targetSdkVersion",
	0x01010271: "maxSdkVersion",
	0x01010280: "allowBackup",
	0x01010281: "required",
	0x010102b7: "installLocation",
	0x0101035a: "largeHeap",
	0x010103a6: "hardwareAccelerated",
	0x010103af: "supportsRtl",
	0x010103ea: "documentLaunchMode",
	0x010103ee: "directBootAware",
	0x01010402: "targetActivity",
	0x010104ec: "usesCleartextTraffic",
	0x010104ea: "extractNativeLibs",
	0x01010506: "roundIcon",
	0x0101052c: "networkSecurityConfig",
	0x01010572: "compileSdkVersion",
	0x01010573: "compileSdkVersionCodename",
	0x0101057a: "appComponentFactory",
	0x01010593: "foregroundServiceType",
	0x01010603: "requestLegacyExternalStorage",
	0x0101060b: "dataExtractionRules",
	0x0101062d: "fullBackupContent",
}

var (
	reValidXMLIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-:]*$`)
	reTrailingIdent = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.\-:]*)\s*$`)
)

func isValidAXMLName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	return reValidXMLIdent.MatchString(s)
}

func recoverAXMLAttrName(idx int, raw string, resMap []uint32) (name string, isDecoy bool, poisoned *AXMLPoisonedAttribute) {
	if isValidAXMLName(raw) {
		return raw, false, nil
	}
	var resID uint32
	if idx >= 0 && idx < len(resMap) {
		resID = resMap[idx]
	}
	recovered := ""
	if resID != 0 {
		if known, ok := androidAttrResIDs[resID]; ok {
			recovered = known
		} else {
			recovered = fmt.Sprintf("attr_0x%08x", resID)
		}
	} else {
		// Poisoned StringPool entry with NO Android framework resource ID (idx >= len(resMap)):
		// Android PackageParser ignores these decoy attributes while naive XML serializers break on them.
		// Never let a decoy name collide with or overwrite real framework attributes (e.g., android:name).
		isDecoy = true
		recovered = fmt.Sprintf("poisoned_attr_%d", idx)
	}
	snippet := strings.ReplaceAll(strings.ReplaceAll(raw, "\n", `\n`), "\r", `\r`)
	if len(snippet) > 80 {
		snippet = snippet[:80] + "..."
	}
	resHex := ""
	if resID != 0 {
		resHex = fmt.Sprintf("0x%08x", resID)
	}
	return recovered, isDecoy, &AXMLPoisonedAttribute{
		StringIndex:   idx,
		ResourceID:    resHex,
		RawSnippet:    snippet,
		RecoveredName: recovered,
	}
}

func sanitizeAXMLElementName(raw string) string {
	if isValidAXMLName(raw) {
		return raw
	}
	if m := reTrailingIdent.FindStringSubmatch(raw); len(m) == 2 && isValidAXMLName(m[1]) {
		return m[1]
	}
	return "unknown_element"
}

func parseAXMLStringPool(chunk []byte, headerSize int) ([]string, error) {
	if len(chunk) < 28 || headerSize < 28 || headerSize > len(chunk) {
		return nil, errors.New("truncated AXML string pool header")
	}
	stringCount := int(binary.LittleEndian.Uint32(chunk[8:12]))
	flags := binary.LittleEndian.Uint32(chunk[16:20])
	stringsStart := int(binary.LittleEndian.Uint32(chunk[20:24]))
	isUTF8 := (flags & (1 << 8)) != 0

	if stringCount < 0 || stringCount > 100000 {
		return nil, fmt.Errorf("invalid AXML string count %d", stringCount)
	}
	if headerSize+stringCount*4 > len(chunk) {
		stringCount = (len(chunk) - headerSize) / 4
	}
	if stringsStart < 0 || stringsStart > len(chunk) {
		return nil, errors.New("invalid AXML stringsStart offset")
	}

	out := make([]string, stringCount)
	for i := 0; i < stringCount; i++ {
		off := int(binary.LittleEndian.Uint32(chunk[headerSize+i*4 : headerSize+i*4+4]))
		pos := stringsStart + off
		if pos < stringsStart || pos >= len(chunk) {
			continue
		}
		if isUTF8 {
			// Skip UTF-16 char length (1 or 2 bytes)
			if pos >= len(chunk) {
				continue
			}
			if chunk[pos]&0x80 != 0 {
				pos += 2
			} else {
				pos++
			}
			if pos >= len(chunk) {
				continue
			}
			// Read UTF-8 byte length (1 or 2 bytes)
			byteLen := int(chunk[pos])
			if byteLen&0x80 != 0 {
				if pos+1 >= len(chunk) {
					continue
				}
				byteLen = ((byteLen & 0x7f) << 8) | int(chunk[pos+1])
				pos += 2
			} else {
				pos++
			}
			if byteLen < 0 || pos+byteLen > len(chunk) {
				end := min(len(chunk), pos+max(byteLen, 0))
				if pos <= end {
					out[i] = string(chunk[pos:end])
				}
				continue
			}
			out[i] = string(chunk[pos : pos+byteLen])
		} else {
			if pos+2 > len(chunk) {
				continue
			}
			charLen := int(binary.LittleEndian.Uint16(chunk[pos : pos+2]))
			if charLen&0x8000 != 0 {
				if pos+4 > len(chunk) {
					continue
				}
				lo := int(binary.LittleEndian.Uint16(chunk[pos+2 : pos+4]))
				charLen = ((charLen & 0x7fff) << 16) | lo
				pos += 4
			} else {
				pos += 2
			}
			byteLen := charLen * 2
			if byteLen < 0 || pos+byteLen > len(chunk) {
				avail := (len(chunk) - pos) &^ 1
				if avail <= 0 {
					continue
				}
				byteLen = avail
			}
			u16 := make([]uint16, byteLen/2)
			for j := range u16 {
				u16[j] = binary.LittleEndian.Uint16(chunk[pos+j*2 : pos+j*2+2])
			}
			out[i] = string(utf16.Decode(u16))
		}
	}
	return out, nil
}

func formatAXMLValue(valType byte, valData uint32, rawStrIdx int32, pool []string) string {
	switch valType {
	case 0x03: // TYPE_STRING
		if int(valData) < len(pool) {
			return pool[valData]
		}
	case 0x01: // TYPE_REFERENCE
		return fmt.Sprintf("@0x%08x", valData)
	case 0x02: // TYPE_ATTRIBUTE
		return fmt.Sprintf("?0x%08x", valData)
	case 0x04: // TYPE_FLOAT
		return fmt.Sprintf("%g", math.Float32frombits(valData))
	case 0x10: // TYPE_INT_DEC
		return fmt.Sprintf("%d", int32(valData))
	case 0x11: // TYPE_INT_HEX
		return fmt.Sprintf("0x%x", valData)
	case 0x12: // TYPE_INT_BOOLEAN
		if valData != 0 {
			return "true"
		}
		return "false"
	default:
		if rawStrIdx >= 0 && int(rawStrIdx) < len(pool) {
			return pool[rawStrIdx]
		}
		if valType >= 0x1c && valType <= 0x1f {
			return fmt.Sprintf("#%08x", valData)
		}
		return fmt.Sprintf("0x%x", valData)
	}
	if rawStrIdx >= 0 && int(rawStrIdx) < len(pool) {
		return pool[rawStrIdx]
	}
	return ""
}

func xmlAttrEsc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// DecodeAndroidBinaryXML parses an Android Binary XML (AXML) file into well-formed XML and
// structured APKMetadata, transparently recovering from anti-RE poisoned StringPool attribute names.
func DecodeAndroidBinaryXML(raw []byte) (*DecodedAXML, error) {
	if len(raw) < 8 {
		return nil, errors.New("AXML data too short")
	}
	// If already plain text XML, return as-is.
	trimmed := bytes.TrimSpace(raw)
	if bytes.HasPrefix(trimmed, []byte("<?xml")) || bytes.HasPrefix(trimmed, []byte("<manifest")) {
		return &DecodedAXML{XML: string(raw)}, nil
	}
	chunkType := binary.LittleEndian.Uint16(raw[0:2])
	headerSize := int(binary.LittleEndian.Uint16(raw[2:4]))
	if chunkType != 0x0003 || headerSize < 8 || headerSize > len(raw) {
		return nil, fmt.Errorf("not an Android Binary XML file (type=0x%04x)", chunkType)
	}
	totalSize := int(binary.LittleEndian.Uint32(raw[4:8]))
	if totalSize > len(raw) || totalSize < headerSize {
		totalSize = len(raw)
	}

	var (
		pool       []string
		resMap     []uint32
		nsURI2Pfx  = map[string]string{"http://schemas.android.com/apk/res/android": "android"}
		nsDeclared = map[string]string{}
		poisonSeen = map[int]bool{}
		permSeen   = map[string]bool{}
		meta       APKMetadata
		depth      int
		tagStack   []string
		xmlBuf     strings.Builder
	)

	getStr := func(idx int32) string {
		if idx < 0 || int(idx) >= len(pool) {
			return ""
		}
		return pool[idx]
	}

	xmlBuf.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")

	pos := headerSize
	for pos+8 <= totalSize {
		cType := binary.LittleEndian.Uint16(raw[pos : pos+2])
		cHdr := int(binary.LittleEndian.Uint16(raw[pos+2 : pos+4]))
		cSize := int(binary.LittleEndian.Uint32(raw[pos+4 : pos+8]))
		if cSize < 8 || pos+cSize > totalSize {
			break
		}
		chunk := raw[pos : pos+cSize]

		switch cType {
		case 0x0001: // RES_STRING_POOL_TYPE
			if sp, err := parseAXMLStringPool(chunk, cHdr); err == nil {
				pool = sp
			}
		case 0x0180: // RES_XML_RESOURCE_MAP_TYPE
			if cHdr <= len(chunk) {
				count := (len(chunk) - cHdr) / 4
				resMap = make([]uint32, count)
				for i := 0; i < count; i++ {
					resMap[i] = binary.LittleEndian.Uint32(chunk[cHdr+i*4 : cHdr+i*4+4])
				}
			}
		case 0x0100: // RES_XML_START_NAMESPACE_TYPE
			if cHdr+8 <= len(chunk) {
				pfxIdx := int32(binary.LittleEndian.Uint32(chunk[cHdr : cHdr+4]))
				uriIdx := int32(binary.LittleEndian.Uint32(chunk[cHdr+4 : cHdr+8]))
				pfx := getStr(pfxIdx)
				uri := getStr(uriIdx)
				if uri != "" && isValidAXMLName(pfx) {
					nsURI2Pfx[uri] = pfx
					nsDeclared[pfx] = uri
				}
			}
		case 0x0102: // RES_XML_START_ELEMENT_TYPE
			if cHdr+20 > len(chunk) {
				break
			}
			elNameIdx := int32(binary.LittleEndian.Uint32(chunk[cHdr+4 : cHdr+8]))
			attrStart := int(binary.LittleEndian.Uint16(chunk[cHdr+8 : cHdr+10]))
			attrSize := int(binary.LittleEndian.Uint16(chunk[cHdr+10 : cHdr+12]))
			attrCount := int(binary.LittleEndian.Uint16(chunk[cHdr+12 : cHdr+14]))
			if attrSize < 20 {
				attrSize = 20
			}
			elName := sanitizeAXMLElementName(getStr(elNameIdx))
			indent := strings.Repeat("  ", depth)
			xmlBuf.WriteString(indent)
			xmlBuf.WriteByte('<')
			xmlBuf.WriteString(elName)
			if depth == 0 {
				// Emit namespace declarations cleanly on root element
				if len(nsDeclared) == 0 {
					nsDeclared["android"] = "http://schemas.android.com/apk/res/android"
				}
				pfxs := make([]string, 0, len(nsDeclared))
				for k := range nsDeclared {
					pfxs = append(pfxs, k)
				}
				sort.Strings(pfxs)
				for _, p := range pfxs {
					fmt.Fprintf(&xmlBuf, ` xmlns:%s="%s"`, p, xmlAttrEsc(nsDeclared[p]))
				}
			}

			attrMap := map[string]string{}
			aBase := cHdr + attrStart
			for i := 0; i < attrCount; i++ {
				off := aBase + i*attrSize
				if off+20 > len(chunk) {
					break
				}
				aNSIdx := int32(binary.LittleEndian.Uint32(chunk[off : off+4]))
				aNameIdx := int32(binary.LittleEndian.Uint32(chunk[off+4 : off+8]))
				aRawValIdx := int32(binary.LittleEndian.Uint32(chunk[off+8 : off+12]))
				valType := chunk[off+15]
				valData := binary.LittleEndian.Uint32(chunk[off+16 : off+20])

				rawName := getStr(aNameIdx)
				cleanName, isDecoy, pAttr := recoverAXMLAttrName(int(aNameIdx), rawName, resMap)
				if pAttr != nil && !poisonSeen[int(aNameIdx)] {
					poisonSeen[int(aNameIdx)] = true
					meta.PoisonedAttributes = append(meta.PoisonedAttributes, *pAttr)
				}
				if isDecoy {
					// Skip emitting decoy poisoned attributes into reconstructed XML so XML stays clean & readable
					// (all poisoned entries are already recorded in meta.PoisonedAttributes & header comment).
					continue
				}
				nsPrefix := ""
				if aNSIdx >= 0 {
					if uri := getStr(aNSIdx); uri != "" {
						if pfx, ok := nsURI2Pfx[uri]; ok {
							nsPrefix = pfx
						} else if strings.Contains(uri, "android") {
							nsPrefix = "android"
						}
					}
				}
				fullAttr := cleanName
				if nsPrefix != "" && !strings.Contains(cleanName, ":") {
					fullAttr = nsPrefix + ":" + cleanName
				}
				val := formatAXMLValue(valType, valData, aRawValIdx, pool)
				attrMap[cleanName] = val
				fmt.Fprintf(&xmlBuf, ` %s="%s"`, fullAttr, xmlAttrEsc(val))
			}
			xmlBuf.WriteString(">\n")

			// Extract structured APK metadata from decoded element attributes
			switch elName {
			case "manifest":
				meta.Package = attrMap["package"]
				meta.VersionCode = attrMap["versionCode"]
				meta.VersionName = attrMap["versionName"]
			case "uses-sdk":
				meta.MinSDK = attrMap["minSdkVersion"]
				meta.TargetSDK = attrMap["targetSdkVersion"]
			case "uses-permission", "uses-permission-sdk-23":
				if p := strings.TrimSpace(attrMap["name"]); p != "" && !permSeen[p] {
					permSeen[p] = true
					meta.Permissions = append(meta.Permissions, p)
				}
			case "application":
				meta.ApplicationClass = attrMap["name"]
				meta.ApplicationLabel = attrMap["label"]
				meta.AppComponentFactory = attrMap["appComponentFactory"]
				meta.UsesCleartextTraffic = attrMap["usesCleartextTraffic"]
			case "activity", "activity-alias", "service", "receiver", "provider":
				if cn := strings.TrimSpace(attrMap["name"]); cn != "" {
					meta.Components = append(meta.Components, APKComponent{
						Type:       elName,
						Name:       cn,
						Exported:   attrMap["exported"],
						Permission: attrMap["permission"],
					})
				}
			}

			tagStack = append(tagStack, elName)
			depth++

		case 0x0103: // RES_XML_END_ELEMENT_TYPE
			if depth > 0 {
				depth--
			}
			elName := ""
			if len(tagStack) > 0 {
				elName = tagStack[len(tagStack)-1]
				tagStack = tagStack[:len(tagStack)-1]
			} else if cHdr+8 <= len(chunk) {
				elNameIdx := int32(binary.LittleEndian.Uint32(chunk[cHdr+4 : cHdr+8]))
				elName = sanitizeAXMLElementName(getStr(elNameIdx))
			}
			if elName != "" {
				xmlBuf.WriteString(strings.Repeat("  ", depth))
				fmt.Fprintf(&xmlBuf, "</%s>\n", elName)
			}
		}

		pos += cSize
	}

	if len(meta.PoisonedAttributes) > 0 {
		meta.TamperingIndicators = append(meta.TamperingIndicators,
			fmt.Sprintf("poisoned-axml-attributes (%d attribute names corrupted in StringPool, recovered via RES_XML_RESOURCE_MAP)", len(meta.PoisonedAttributes)))
	}
	return &DecodedAXML{XML: xmlBuf.String(), Meta: meta}, nil
}

// InspectAPKBytes performs pure-Go static inspection of an Android APK archive:
// decodes binary AndroidManifest.xml (resilient to AXML poisoning) and detects container tampering.
func InspectAPKBytes(data []byte) *APKMetadata {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var (
		meta          APKMetadata
		hasV1Cert     bool
		poisonedPaths int
		manifestBytes []byte
		arscHeader    []byte
		highEntAssets []string
	)
	for _, f := range zr.File {
		name := f.Name
		low := strings.ToLower(name)
		if name == "AndroidManifest.xml" && manifestBytes == nil {
			if rc, oErr := f.Open(); oErr == nil {
				manifestBytes, _ = io.ReadAll(io.LimitReader(rc, 2<<20))
				_ = rc.Close()
			}
		}
		if name == "resources.arsc" && arscHeader == nil {
			if rc, oErr := f.Open(); oErr == nil {
				arscHeader, _ = io.ReadAll(io.LimitReader(rc, 64))
				_ = rc.Close()
			}
		}
		if strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex") && !strings.Contains(name, "/") {
			meta.DexFiles = append(meta.DexFiles, name)
		}
		if strings.HasPrefix(name, "META-INF/") && (strings.HasSuffix(low, ".rsa") || strings.HasSuffix(low, ".dsa") || strings.HasSuffix(low, ".ec")) {
			hasV1Cert = true
		}
		// Detect ResGuard / anti-RE ZIP path poisoning
		if strings.Contains(name, "//") || strings.Contains(name, "..") || strings.Contains(name, `"`) ||
			strings.HasPrefix(name, "/") || strings.HasPrefix(name, "AndroidManifest.xml/") ||
			strings.HasPrefix(name, "classes.dex/") || strings.HasPrefix(name, "resources.arsc/") {
			poisonedPaths++
		}
		// Detect encrypted payload candidates in assets/
		if strings.HasPrefix(name, "assets/") && f.UncompressedSize64 >= 16384 &&
			(strings.HasSuffix(low, ".dat") || strings.HasSuffix(low, ".bin") || strings.HasSuffix(low, ".dex") || strings.HasSuffix(low, ".enc")) {
			highEntAssets = append(highEntAssets, fmt.Sprintf("%s (%d B)", name, f.UncompressedSize64))
		}
	}

	if len(manifestBytes) > 0 {
		if dec, dErr := DecodeAndroidBinaryXML(manifestBytes); dErr == nil && dec != nil {
			dec.Meta.DexFiles = meta.DexFiles
			meta = dec.Meta
			if len(dec.XML) > 128*1024 {
				meta.DecodedManifestXML = dec.XML[:128*1024] + "\n<!-- truncated -->"
			} else {
				meta.DecodedManifestXML = dec.XML
			}
		}
	}
	if poisonedPaths > 0 {
		meta.TamperingIndicators = append(meta.TamperingIndicators,
			fmt.Sprintf("zip-path-spoofing (%d entries with ResGuard/traversal/illegal-char paths)", poisonedPaths))
	}
	if len(arscHeader) >= 16 && binary.LittleEndian.Uint16(arscHeader[0:2]) == 0x0002 && binary.LittleEndian.Uint16(arscHeader[12:14]) == 0x0000 {
		meta.TamperingIndicators = append(meta.TamperingIndicators, "padded-resources-arsc (dummy NULL chunk at offset 0x0c)")
	}
	if !hasV1Cert && len(manifestBytes) > 0 {
		meta.TamperingIndicators = append(meta.TamperingIndicators, "apk-v2-v3-signing-only (no META-INF v1 certificate)")
	}
	if len(highEntAssets) > 0 {
		meta.TamperingIndicators = append(meta.TamperingIndicators,
			"staged-asset-candidates: "+strings.Join(highEntAssets[:min(len(highEntAssets), 6)], ", "))
	}
	return &meta
}

// isTruncatedManifest reports whether JADX's decompiled AndroidManifest.xml failed or was truncated by AXML poisoning.
func isTruncatedManifest(data []byte) bool {
	s := strings.TrimSpace(string(data))
	if len(s) < 120 {
		return true
	}
	return !strings.Contains(s, "<manifest")
}
