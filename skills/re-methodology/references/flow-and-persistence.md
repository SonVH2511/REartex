# Execution Flow & External-Brain Persistence Contract

## 1. Execution Flow Graph (`re_set_flow_graph` / `set-flow --strict`)

Do not over-collapse an Execution Flow into 4–6 vague boxes: give each distinct verified mechanism its own framed stage (entry/parser, opaque decoy skip, anti-debug gate, eliminated honeypot branch, SMC/unpacker wrapper, key/table derivation, dispatcher, core checker, final verdict) so an analyst or successor reads the true runtime story at a glance.

### Canonical `FlowGraph` Schema
- **Top-level**: `title`, `summary_bar`, `layout` (`two_row_zigzag` | `main_chain_branch` | `three_lanes`), `stages[]`, `edges[]`.
- **Stage fields**:
  - `id`, `step` (`1..N` for main-path order; `0` for side/decoy branches), `phase`, `title`
  - `kind`: canonical enum `entry|stage|decision|hook|transform|data|real|decoy|sink`
  - `artifact_id`, `va` (hex string `"0x..."` or uint64), `symbol_name`, `action`, `technique`
  - `details`: array of 2–3 concise technical bullet strings (**not** `summary`)
  - `status` (`confirmed|inferred`), `evidence_refs`
- **Edge fields**: `from`, `to`, `label`, `kind` (`flow|branch_real|decoy|hook|data_mutate|unpack|ipc`), `status` (`confirmed|inferred`), `evidence_refs`.
- Always check the returned `warnings` array after saving and fix any alias, unknown-field, or provenance warnings.

## 2. Machine-Readable Facts & Evidence Refs

- **`fact_type="math_model"`**: include `structured` JSON (`--structured-file`) + `model_ref`.
- **`fact_type="milestone"`**: use for verified refutations (record prediction, observation, and `scope` JSON).
- **`fact_type="dead_end"`**: reserve for bounded negative sweeps with explicit `scope` JSON (`--scope-file`) naming exact tested limits and reopen conditions.
- Prefer canonical `evidence_ref` strings returned by the API and `/re/handoff`: `finding:<finding_id>`, `fact:<id>`, `annotation:<id>`, `activity:<id>`.
