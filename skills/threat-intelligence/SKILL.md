---
name: threat-intelligence
description: "Evaluate public reporting and supplied briefs for defensive threat intelligence. Compare independent evidence, timelines and population counts with sample findings before writing a campaign assessment."
---

# Threat Intelligence & OSINT Research Playbook

Peer technical skill to `re-methodology`. Use it on malware and campaign tasks when you need external context (family lineage, vendor disclosures, victimology, timelines, competing claims) to sharpen Reverse Engineering and produce high-value intelligence — **without** turning the client report into an academic audit dump.

## When to Activate (and When Not To)

- **Activate early** (right after preliminary triage) when `network_policy="restricted"` and the task involves malware campaign scope, attribution bounds, vulnerability exploitation, or multi-source CTI — or when the operator provides multiple external articles/briefs to correlate.
- **Do NOT issue external requests** under `network_policy="offline"` (zero outbound queries; document missing external context as a scope limit, not a failure), on CTF/crackme tasks, or on pure `Research Translation` where the user only asked to edit one supplied article.
- **Privacy boundary:** Never upload client samples to VirusTotal or public sandboxes. Never query customer names, internal file names/hashes, internal IPs/domains, or employee paths without explicit authorization. Only query indicators approved for sharing.

## Workflow (Logical Phases — Not Forced Handoffs)

Run these as lightweight logical phases inside your workflow (do **not** spin up 7 separate subagents just to match the boxes):

Start with the reader’s decision and the facts that could change it. In offline mode use supplied material only. If access is limited, identify the unresolved question and what would settle it.

1. **Post-Triage Collection:** Once initial triage identifies public hashes, family names, CVEs, or C2 infrastructure, distinguish **single-indicator lookups** (`re_ti_lookup` for ThreatFox/MalwareBazaar/URLhaus/OTX/Shodan/VT) from **open-source research** (`WebSearch` / `WebFetch`; if your host lacks `WebFetch`, open primary URLs with its browser tool instead of stopping at search snippets). Look for:
   - Malware family, campaign name, and first-seen history.
   - Primary disclosures from vendors, CERTs, and independent researchers (plus later updates/errata).
   - Known variants, staging chains, victimology, geographic targeting, and timelines.
   - Disputed claims or unanswered technical questions that RE can test.
2. **TI ⇄ RE Cross-Validation Loop:** Keep TI and Reverse Engineering feeding each other:
   - *TI → RE:* Turn external claims into concrete hypotheses to test on the sample (e.g., expected config key, fallback C2, RAM gate, specific exploit path).
   - *RE → TI:* Use newly unpacked strings, mutexes, decoded URLs, PDB/build artifacts, or targeting arrays to search for additional variants, linked infrastructure, or whether this sample diverges from public reporting.
3. **Evaluate Sources & Reconcile Numbers:** Read [source-evaluation.md](references/source-evaluation.md) whenever comparing multiple reports, counting independent observations, or reconciling statistics (denominators, units, timeframes, reprints).
4. **Synthesize Before Writing:** Read [intelligence-synthesis.md](references/intelligence-synthesis.md) to answer the 6 synthesis questions and weigh competing hypotheses before drafting the report.
5. **Persist Internally, Keep Client Output Clean:**
   - Save external publications via `re_record_intel_source` (`title`, `publisher`, `url`, `source_type`, `published_at`, `updated_at_src`, `accessed_at`, `origin_type`, `cited_source_id`, `access_status`, `scope_note` — no blanket source-level `verified` flag). Choose `source_type` (`vendor_blog|advisory|sandbox|social_post|dataset|news|report|other`) honestly and never mark an unread pivot URL as `original_observation` or `full_text_read`.
   - Save passage-linked claims via `re_record_intel_claim` (`statement`, `subject`, `timeframe`, `scope`, `confidence`, `rationale`, `revision_trigger`, `category`, `evidence_links[]`).
   - Indicator lookups (`re_ti_lookup`) are archived under **Report → Intel & Sources** (`GET /re/ti-lookups`); check `persisted` if persistence matters.
   - Hand **edited analytical conclusions** (not raw `src:N`, `fact:N`, `excerpt_only`, `direct_record`, or `pub:/upd:/acc:` audit logs) to `malware-report` for client-facing writing.
