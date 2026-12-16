package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func reTemplateHeading(tmpl string) string {
	switch tmpl {
	case re.TemplateFirmware:
		return "Firmware Structure & Component Overview"
	case re.TemplateProtocolSpec:
		return "Binary Format & Protocol Specification"
	case re.TemplateBinaryAudit:
		return "Binary Security Audit Report"
	case re.TemplatePatchDiff:
		return "Binary Patch Comparison Report"
	case re.TemplateMalwareReport:
		return "Defensive Binary & Malware Analysis Report"
	case re.TemplateAnalysisNotes:
		return "Reverse Engineering Analysis Notes"
	default:
		return "Reverse Engineering Program Documentation"
	}
}

func renderREMarkdown(in Input) string {
	prof := in.REProfile.Normalized()
	heading := reTemplateHeading(prof.ReportTemplate)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s — %s\n\n", heading, nz(in.Title, "Unnamed RE project"))
	fmt.Fprintf(&b, "- **Analysis objective**: `%s`\n", prof.Objective)
	fmt.Fprintf(&b, "- **Deliverable template**: `%s`\n", prof.ReportTemplate)
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	if in.SourceStatus != nil && !in.SourceStatus.Complete {
		b.WriteString("> **Incomplete source data warning:** ")
		if len(in.SourceStatus.Warnings) > 0 {
			b.WriteString(strings.Join(in.SourceStatus.Warnings, " "))
		} else {
			b.WriteString("One or more source tables were truncated or unreadable; do not treat this report as complete.")
		}
		b.WriteString("\n\n")
	}

	// 1. Artifact Inventory & Provenance
	b.WriteString("## 1. Artifact Provenance & Static Identity\n\n")
	if len(in.Artifacts) == 0 {
		b.WriteString("_No artifacts attached to this project._\n\n")
	} else {
		b.WriteString("| ID | Filename | Format | Arch / Bits | Size (bytes) | SHA-256 | Role |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, a := range in.Artifacts {
			archBits := nz(a.Arch, "unknown")
			if a.Bits > 0 {
				archBits = fmt.Sprintf("%s (%d-bit)", archBits, a.Bits)
			}
			fmt.Fprintf(&b, "| `%d` | %s | `%s` | %s | %d | `%s` | %s |\n",
				a.ID, nz(a.Filename, "(unnamed)"), a.Format, archBits, a.Size, a.SHA256, nz(a.Role, "primary"))
		}
		b.WriteString("\n")

		for _, a := range in.Artifacts {
			if a.Metadata.Hardening != nil {
				h := a.Metadata.Hardening
				fmt.Fprintf(&b, "- **`%s` Hardening & Metadata**: PIE/ASLR=`%s`, NX/DEP=`%s`, RELRO=`%s`, Canary=`%s`, Stripped=`%v`, CodeSigned=`%s`",
					nz(a.Filename, a.SHA256[:12]), h.PIEOrASLR, h.NXOrDEP, nz(h.RELRO, "n/a"), h.StackCanary, h.Stripped, h.CodeSigned)
				if a.Hashes.ImpHash != "" {
					fmt.Fprintf(&b, ", ImpHash=`%s`", a.Hashes.ImpHash)
				}
				if a.Hashes.BuildID != "" {
					fmt.Fprintf(&b, ", BuildID=`%s`", a.Hashes.BuildID)
				}
				b.WriteString("\n")
			}
			if a.Metadata.GoBuild != nil {
				fmt.Fprintf(&b, "  - Go runtime: `%s`, main module `%s` (%d dependencies)\n",
					a.Metadata.GoBuild.GoVersion, a.Metadata.GoBuild.MainPath, len(a.Metadata.GoBuild.Dependencies))
			}
			if a.Metadata.RustBuild != nil {
				fmt.Fprintf(&b, "  - Rust metadata: %d crates in `.dep-v0`, %d `rustc` commit hashes\n",
					len(a.Metadata.RustBuild.Crates), len(a.Metadata.RustBuild.RustcHashes))
			}
			if a.Metadata.DotNet != nil {
				fmt.Fprintf(&b, "  - .NET ECMA-335 CLI: runtime `%s`, metadata `%s` (%d assembly refs)\n",
					a.Metadata.DotNet.RuntimeVersion, a.Metadata.DotNet.MetadataVersion, len(a.Metadata.DotNet.AssemblyRefs))
			}
			if a.Metadata.Firmware != nil {
				fmt.Fprintf(&b, "  - Firmware header (`%s`): data_size=%d bytes\n", a.Metadata.Firmware.Kind, a.Metadata.Firmware.DataSize)
			}
		}
		b.WriteString("\n")
	}

	// 2. Observations, Analytical Inferences & Provenance (strictly bucketed — never promotes inferred/legacy facts)
	b.WriteString("## 2. Observations, Analytical Inferences & Provenance\n\n")
	type classifiedFact struct {
		node *db.Node
		meta re.FactClassification
	}
	var verifiedFacts, externalFacts, inferredFacts, legacyFacts []classifiedFact
	seenFactID := map[int64]bool{}
	allFacts := make([]*db.Node, 0, len(in.Facts)+len(in.VerifiedFacts))
	allFacts = append(allFacts, in.Facts...)
	allFacts = append(allFacts, in.VerifiedFacts...)
	for _, fn := range allFacts {
		if fn == nil || fn.State == "origin" || fn.State == "dismissed" {
			continue
		}
		if fn.ID > 0 {
			if seenFactID[fn.ID] {
				continue
			}
			seenFactID[fn.ID] = true
		}
		fc := re.ClassifyFactPayload(fn.Payload)
		if fc.Summary == "" {
			continue
		}
		entry := classifiedFact{node: fn, meta: fc}
		switch fc.Tier {
		case re.FactTierVerified:
			verifiedFacts = append(verifiedFacts, entry)
		case re.FactTierExternalReported:
			externalFacts = append(externalFacts, entry)
		case re.FactTierInference:
			inferredFacts = append(inferredFacts, entry)
		default:
			legacyFacts = append(legacyFacts, entry)
		}
	}

	writeFactBullet := func(entry classifiedFact) {
		fc := entry.meta
		conf := nz(fc.Confidence, "unknown")
		src := nz(fc.Source, "unknown")
		prov := nz(fc.Provenance, "unknown")
		var traceParts []string
		traceParts = append(traceParts, fmt.Sprintf("provenance: %s", prov))
		if fc.ExecutionOrigin != "" {
			traceParts = append(traceParts, fmt.Sprintf("origin: %s", fc.ExecutionOrigin))
		}
		if fc.FactType != "" && fc.FactType != "observation" {
			traceParts = append(traceParts, fmt.Sprintf("type: %s", fc.FactType))
		}
		if fc.ProvenanceActivityID > 0 {
			traceParts = append(traceParts, fmt.Sprintf("activity #%d", fc.ProvenanceActivityID))
		}
		if fc.ProvenanceTrafficID != "" {
			traceParts = append(traceParts, fmt.Sprintf("traffic `%s`", fc.ProvenanceTrafficID))
		}
		if entry.node.ID > 0 {
			traceParts = append(traceParts, fmt.Sprintf("fact #%d", entry.node.ID))
		}
		fmt.Fprintf(&b, "- **[%s / %s · %s]** %s\n", conf, src, strings.Join(traceParts, " · "), fc.Summary)
		if fc.Evidence != "" {
			evLine := strings.ReplaceAll(strings.TrimSpace(fc.Evidence), "\n", " | ")
			if len(evLine) > 280 {
				evLine = evLine[:280] + "..."
			}
			fmt.Fprintf(&b, "  - Evidence: `%s`\n", strings.ReplaceAll(evLine, "`", "'"))
		}
		if fc.ProvenanceNote != "" {
			fmt.Fprintf(&b, "  - Provenance note: _%s_\n", fc.ProvenanceNote)
		}
	}

	b.WriteString("### 2.1 Verified Observations\n\n")
	if len(verifiedFacts) == 0 {
		b.WriteString("_No provenance-verified observations recorded yet._\n\n")
	} else {
		for _, entry := range verifiedFacts {
			writeFactBullet(entry)
		}
		b.WriteString("\n")
	}

	if len(externalFacts) > 0 {
		b.WriteString("### 2.1b External-Worker Reported Observations (Self-Reported)\n\n")
		for _, entry := range externalFacts {
			writeFactBullet(entry)
		}
		b.WriteString("\n")
	}

	if len(inferredFacts) > 0 {
		b.WriteString("### 2.2 Analytical Inferences & Unverified Notes\n\n")
		for _, entry := range inferredFacts {
			writeFactBullet(entry)
		}
		b.WriteString("\n")
	}

	if len(legacyFacts) > 0 {
		b.WriteString("### 2.3 Legacy / Unprovenanced Records (Missing Provenance)\n\n")
		for _, entry := range legacyFacts {
			writeFactBullet(entry)
		}
		b.WriteString("\n")
	}

	// 3. Analyst & Agent Annotations (split verified conclusions with traceable refs from working notes)
	if len(in.Annotations) > 0 {
		b.WriteString("## 3. Symbol & Coordinate Annotations\n\n")
		var verifiedAnns, workingAnns []re.Annotation
		for _, ann := range in.Annotations {
			st := strings.ToLower(strings.TrimSpace(ann.Status))
			if st == re.StateVerified {
				if _, err := re.ParseTraceableEvidenceRefs(ann.EvidenceRef); err == nil {
					verifiedAnns = append(verifiedAnns, ann)
					continue
				}
			}
			workingAnns = append(workingAnns, ann)
		}
		writeAnnTable := func(rows []re.Annotation, flagLegacyVerified bool) {
			b.WriteString("| Status | Artifact | Coordinate | Rename / Label | Evidence Ref | Analytical Note |\n")
			b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
			for _, ann := range rows {
				coord := formatCoords(ann.VA, ann.RVA, ann.FileOffset)
				lbl := strings.TrimSpace(strings.Join(filterNonEmpty(ann.RenamedTo, ann.Label), " / "))
				note := strings.ReplaceAll(strings.TrimSpace(ann.Comment), "\n", " ")
				st := nz(strings.ToLower(strings.TrimSpace(ann.Status)), re.StateObservation)
				evRef := strings.TrimSpace(ann.EvidenceRef)
				if flagLegacyVerified && st == re.StateVerified {
					st = "unprovenanced_verified (legacy)"
					if evRef == "" {
						evRef = "missing (unknown)"
					} else {
						evRef = evRef + " (non-traceable)"
					}
				} else if evRef == "" {
					evRef = "-"
				}
				fmt.Fprintf(&b, "| `%s` | `#%d` | %s | %s | `%s` | %s |\n",
					st, ann.ArtifactID, nz(coord, "-"), nz(lbl, "-"), evRef, note)
			}
			b.WriteString("\n")
		}
		if len(verifiedAnns) > 0 {
			b.WriteString("### 3.1 Verified Conclusions (Traceable Evidence)\n\n")
			writeAnnTable(verifiedAnns, false)
		}
		if len(workingAnns) > 0 {
			b.WriteString("### 3.2 Observations & Hypotheses (Unverified Working Notes)\n\n")
			writeAnnTable(workingAnns, true)
		}
	}

	// 4. Technical / Security Findings
	b.WriteString("## 4. Technical & Security Findings\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No standalone security or defect findings recorded for this project._\n\n")
	} else {
		type item struct {
			nodeID int64
			view   findingView
		}
		items := make([]item, 0, len(in.Findings))
		for _, n := range in.Findings {
			v := parseFinding(n)
			v.Q = qualityFromRows(n.ID, in.Quality)
			items = append(items, item{nodeID: n.ID, view: v})
		}
		sort.SliceStable(items, func(i, j int) bool { return sevRank[items[i].view.Severity] < sevRank[items[j].view.Severity] })
		for i, it := range items {
			f := it.view
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Technical Finding")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if bindings := in.ArtifactBindings[it.nodeID]; len(bindings) > 0 {
				b.WriteString("**Bound Artifact Evidence:**\n\n")
				for _, bd := range bindings {
					coord := formatCoords(bd.VA, bd.RVA, bd.FileOffset)
					fmt.Fprintf(&b, "- `%s` (`%s`, role `%s`, symbol `%s`, %s)\n",
						nz(bd.Filename, "artifact"), safePrefix(bd.ArtifactSHA, 16), bd.Role, nz(bd.SymbolName, "-"), nz(coord, "unanchored"))
					if strings.TrimSpace(bd.Excerpt) != "" {
						fmt.Fprintf(&b, "\n```text\n%s\n```\n\n", strings.TrimSpace(bd.Excerpt))
					}
				}
			}
			if f.PoC != "" {
				fmt.Fprintf(&b, "**Supporting Evidence:**\n\n```text\n%s\n```\n\n", f.PoC)
			}
			b.WriteString(qualityNarrative(f.Q))
			b.WriteString(detailedReport(f.Q.Report, "**Detailed Analysis:**"))
		}
	}

	// 5. Conditional Malware Dossier / IOC Section (when appropriate for the RE objective, per Proposal §10!)
	if in.Dossier != nil && len(in.Dossier.C2Commands) > 0 {
		b.WriteString("## 5. C2 Command Inventory\n\n")
		b.WriteString("| Command | Direction | Behavior | Conditions / Dependencies |\n")
		b.WriteString("| --- | --- | --- | --- |\n")
		for _, c := range in.Dossier.C2Commands {
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s |\n",
				c.CommandName, c.Direction,
				strings.ReplaceAll(c.Behavior, "|", "\\|"),
				strings.ReplaceAll(nz(c.Conditions, "-"), "|", "\\|"))
		}
		b.WriteString("\n")
	}

	if (prof.IncludeIOCs || prof.ReportTemplate == re.TemplateMalwareReport || (in.Dossier != nil && len(in.Dossier.IOCs) > 0)) && (len(in.Artifacts) > 0 || (in.Dossier != nil && len(in.Dossier.IOCs) > 0)) {
		b.WriteString("## Defensive Indicators of Compromise (IOC)\n\n")
		for _, a := range in.Artifacts {
			fmt.Fprintf(&b, "- **%s** (`%s`): SHA-256 `%s`, SHA-1 `%s`, MD5 `%s`", nz(a.Filename, "artifact"), nz(a.Role, "primary"), a.Hashes.SHA256, a.Hashes.SHA1, a.Hashes.MD5)
			if a.Hashes.ImpHash != "" {
				fmt.Fprintf(&b, ", ImpHash `%s`", a.Hashes.ImpHash)
			}
			b.WriteString("\n")
		}
		if in.Dossier != nil {
			for _, ioc := range in.Dossier.IOCs {
				val := strings.TrimSpace(ioc.Defanged)
				if val == "" {
					val = re.DefangIOC(ioc.Kind, ioc.Value)
				}
				var parts []string
				if ioc.Stage != "" {
					parts = append(parts, ioc.Stage)
				}
				if ioc.Role != "" {
					parts = append(parts, ioc.Role)
				}
				if ioc.Condition != "" {
					parts = append(parts, ioc.Condition)
				}
				if len(parts) > 0 {
					fmt.Fprintf(&b, "- **%s**: `%s` (%s)\n", strings.ToUpper(ioc.Kind), val, strings.Join(parts, "; "))
				} else {
					fmt.Fprintf(&b, "- **%s**: `%s`\n", strings.ToUpper(ioc.Kind), val)
				}
			}
		}
		b.WriteString("\n")
	}

	return b.String()
}

func formatCoords(va, rva, fo *uint64) string {
	var parts []string
	if va != nil {
		parts = append(parts, fmt.Sprintf("VA `0x%x`", *va))
	}
	if rva != nil {
		parts = append(parts, fmt.Sprintf("RVA `0x%x`", *rva))
	}
	if fo != nil {
		parts = append(parts, fmt.Sprintf("Offset `0x%x`", *fo))
	}
	return strings.Join(parts, ", ")
}

func filterNonEmpty(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

func safePrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
