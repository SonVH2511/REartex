# Intelligence Synthesis & TI ⇄ RE Cross-Validation

Gathering 15 articles is only collection. Synthesis turns raw sources and reverse-engineering facts into clear judgments a reader can act on.

## Cross-Validate TI Against Reverse Engineering

For every major claim touching the analyzed sample, compare what public reporting says with what the binary actually proves:
- **Confirmed:** Public report says the loader disables monitoring; binary contains the exact API patching routine (state both clearly, keeping sample behavior separate from runtime incident claims).
- **Refined / Divergent:** Public report describes one payload URL; the sample contains a fallback branch, a different RAM threshold, or a bug/typo in a command argument. Highlight the exact divergence — that is high-value intelligence.
- **Unconfirmed / Outside Sample:** Public report attributes Stage-3 to a specific payload, but Stage-3 was not retrieved in this engagement. State cleanly that Stage-3 is unretrieved and avoid asserting its final behavior on the sample itself.

## Weigh Competing Hypotheses

When evidence allows more than one explanation (e.g., opportunistic post-exploitation by unrelated actors vs. one automated worm chain), keep both hypotheses briefly in your working analysis, list the **discriminating evidence** that separates them, and actively search for **disconfirming evidence** before picking a leading hypothesis. Preserve genuine contradictions with each source's scope and date rather than silently dropping the dissenting view.

## Stopping Rule & Revision Triggers

Stop external searching once:
- Every key research question is backed by primary independent source(s) (or confirmed as a genuine public-information gap), and
- Additional queries return only reprints of already-recorded disclosures.

Record a concrete `revision_trigger` on `re_record_intel_claim` whenever a conclusion could change (e.g., *"Obtaining the unretrieved Stage-3 payload or host telemetry confirming execution"*).

## Six Questions to Answer Before Writing

Before opening `malware-report` to write a `Campaign Intelligence` deliverable, confirm you can answer each in 1–3 crisp sentences (grounded in recorded evidence):
1. **Position in the campaign:** Which stage/component is this sample (scanner, loader, worm, RAT, plugin), and how does it fit the wider chain?
2. **Known externally:** What has already been reported publicly about this campaign, timeline, and victimology?
3. **Verified directly:** What did direct analysis confirm on the sample itself (capabilities, gates, config, artifacts)?
4. **New value added:** What concrete technical detail, configuration, targeting list, or variant behavior did we uncover beyond brief summaries?
5. **Divergences / gaps:** Where does this sample differ from earlier reporting, and what remains unknown (e.g., unretrieved Stage-N, no live telemetry)?
6. **Meaning for the client:** What actual risk does this pose, who is exposed, and what concrete action should the reader take?

## Boundary When Passing to `malware-report`

Keep `src:N`, `fact:N`, `claim:N`, `excerpt_only`, `direct_record`, and `revision_trigger` inside REartex DB. Pass **separated, concise insights** to `malware-report`: direct sample behavior in the behavioral analysis section, and public campaign context in its own brief subsection — never dumping a raw bibliography or repeating audit disclaimers inside client prose.
