# Source Evaluation & Metric Reconciliation

## Treat the Initial Brief as Claims to Verify

Never copy dates, victim counts, campaign names, or sample links from a task brief or news article without checking the underlying source. Actively look for newer advisories, vendor updates, and errata.

## Trace Back to Primary Disclosures

Classify every recorded source in `re_record_intel_source` accurately:
- `original_observation`: First-party telemetry, IR casework, or direct sample analysis.
- `cited_secondary`: News article, blog roundup, or advisory summarizing another source (link `cited_source_id` or `cited_source_ref` to the upstream source).
- `mixed`: Contains both original observations and cited material (mark `origin_kind` per passage link on `re_record_intel_claim`).
- `unknown`: Upstream origin cannot be confirmed.

**Independence rule:** Two or five articles quoting the same vendor disclosure equal **one** independent observation, not multiple corroborations.

Also record how much you actually read in `access_status` (`full_text_read`, `excerpt_only`, `secondary_only`, `unreachable`). Never claim full-article confirmation when only an excerpt or snippet was readable — and keep these internal labels inside REartex DB, not inside client prose.

## Separate Three Distinct Judgments

Never apply a single blanket "verified" stamp to an entire publication:
1. **Source reliability:** Track record and methodology of the publisher (reputable vendors still issue preliminary estimates that later get corrected).
2. **Information credibility:** Strength of evidence supporting **one specific passage or claim** (supports / contradicts / limits).
3. **Analytic confidence:** Your assessment of the synthesized claim (`high`, `moderate`, `low`, `insufficient`), justified by `rationale`.

## Audit Denominators, Units, and Timeframes

Before calling two reports "consistent" or "conflicting", verify they measure the same population in the same unit over the same window (synthetic examples on `example.test`):
- **Denominator shift:** Source A reports `20/200` affected hosts in May; Source B reports `10/100` in April (`https://survey.example.test/may`). Both are `10%` — the rate did **not** double.
- **Different units:** Source C reports `100,000` scan events, Source D reports `3,000` exposed hosts, and Source E reports `500` impacted organizations. They are **not** contradictory; each measures a different object.
- **Scope creep:** Campaign-wide vulnerability scanning is distinct from confirmed exploitation by one specific malware family. Never transfer campaign-wide numbers onto a single binary sample.

## Errata and Language Pivots

- When a publisher corrects an earlier figure or attribution, keep the corrected record, note `updated_at_src`, and discard the superseded claim from client conclusions.
- When targeting or infrastructure points to a non-English region, run targeted queries in the relevant regional language or CERT feeds to avoid missing primary local disclosures.
