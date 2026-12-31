---
name: re-artex-api
description: "Complete REartex user manual for external AI brains, subagents, CLI scripts, and MCP clients: exact endpoints, JSON schemas, enums, evidence_ref provenance rules, Execution Flow contract, and MCP setup."
---

# REartex External Brain, CLI & MCP User Manual

Read this manual instead of browsing Go source files when driving a REartex task from an external AI agent.

## 1. Fastest Ways to Drive REartex

### Option A — REartex MCP Server (`reartex-mcp`, Recommended)
Connect `reartex-mcp` (compiled from `cmd/reartex-mcp`) over stdio in your MCP client config so all 30 REartex tools appear with typed JSON Schemas and zero URL/field guessing:

```json
{
  "mcpServers": {
    "reartex": {
      "command": "/path/to/reartex-mcp",
      "env": {
        "ARTEX_URL": "http://127.0.0.1:8787",
        "ARTEX_USER": "ARTEX",
        "ARTEX_PASS": "<your-password>"
      }
    }
  }
}
```
*(Or set `ARTEX_TOKEN` instead of `ARTEX_USER`/`ARTEX_PASS`.)*
The MCP server also exposes live resources: `reartex://docs/api` and `reartex://skills/<name>`.

### Option B — Stdlib 1-Line CLI (`scripts/reartex_cli.py`)
Set `ARTEX_URL` (default `http://127.0.0.1:8787`) and `ARTEX_TOKEN` (or `ARTEX_USER` + `ARTEX_PASS`):
- `python scripts/reartex_cli.py docs` (`--json` or `--openapi`)
- `python scripts/reartex_cli.py tasks`
- `python scripts/reartex_cli.py handoff --task <id> --markdown`
- `python scripts/reartex_cli.py list-activities --task <id> --limit 50`
- `python scripts/reartex_cli.py get-activity --task <id> --activity <aid>`
- `python scripts/reartex_cli.py skill --name re-methodology`
- `python scripts/reartex_cli.py run-solve --task <id> --intent <iid> --script verify.py`
- `python scripts/reartex_cli.py job-start --task <id> --intent <iid> --checkpoint-key sweep1 --script sweep.py`
- `python scripts/reartex_cli.py log-fact --task <id> --intent <iid> --type math_model --activity <aid> --structured-file model.json --model-ref v1 --summary "..."`
- `python scripts/reartex_cli.py log-fact --task <id> --intent <iid> --type dead_end --activity <aid> --scope-file scope.json --summary "..."`
- `python scripts/reartex_cli.py annotate --task <id> --artifact <aid> --va 0x140002FA0 --comment "..." --evidence-ref fact:10`
- `python scripts/reartex_cli.py import-analysis --task <id> --artifact <aid> --file syms.json`
- `python scripts/reartex_cli.py set-flow --task <id> --file flow.json` *(defaults to `?strict=1`)*
- `python scripts/reartex_cli.py log-finding --task <id> --intent <iid> --vulnclass reverse_engineering --severity info --bind-artifact <aid> --va 0x140001580 --name "..." --summary "..."`
- `python scripts/reartex_cli.py update-intent --task <id> --intent <iid> --state done --summary "..."`

### Option C — Raw HTTP API
1. Authenticate: `POST /api/auth/login` with `{"username":"...","password":"..."}` -> use `Authorization: Bearer <token>`.
2. Live docs endpoints: `GET /api/brain/docs` (Markdown), `GET /api/brain/docs?format=json`, `GET /api/openapi.json`.

---

## 2. Standard 8-Step RE Task Lifecycle
1. **Orient in 1 call**: `GET /api/tasks/{id}/brain/handoff` (`?format=markdown` or JSON). Always check `open_goals`, `open_intents`, `math_models`, `milestones`, `dead_ends`, `findings` (which includes both node `id` and `finding_id`/`evidence_ref`; note `POST /api/tasks/{id}/brain/findings` is write-only and returns `405` on `GET`, so always read findings via `/brain/handoff`), `artifacts`, `solver_jobs`, and `solver_env`. To inspect the full verbatim output (`detail`, `metadata`, `execution_origin`) of any prior `provenance_activity_id`, call `reartex_get_activity` (or `GET /api/tasks/{id}/brain/activity/{aid}`) — read-only, creates no new activity.
2. **Load domain skills**: Fetch `re-methodology` (and `re-solvers-and-crypto`, `re-vm-and-bytecode`, `re-packers-and-obfuscation`, `threat-intelligence`, `malware-report`, `malware-report-flow` when relevant) via `GET /api/skills/<name>/files/SKILL.md`. To list or read bundled reference files (e.g. `references/z3-example.md`, `references/source-evaluation.md`, `references/writing.md`, `references/research-translation.md`), use `GET /api/skills/<name>/files`, `GET /api/skills/<name>/files/references/<file>`, or MCP `reartex_get_skill(name="malware-report", file="references/writing.md")`.
3. **Track work with Intents**: Open via `POST /api/tasks/{id}/brain/intents` (`state="running"`); close or park via `PATCH /api/tasks/{id}/brain/intents/{iid}` (`state="done"` or `"blocked"` + `blocked_reason`).
   - Use one intent per question. Record its facts and findings under that intent as they become available. When a result raises a different question, open a follow-up with `parent_ids` pointing to the evidence that prompted it.
   - Use the fact response’s `id` or the finding response’s `finding_node_id` from the same task. For example, reconciling two observations can use `"parent_ids": [269, 270]`. Never substitute a `finding_id` or an intent ID. Creation order alone does not establish a dependency.
   - Use `"parent_ids": []` for initial or independent work. Omitting the field also branches from Start and may return a reminder if evidence exists. HTTP 201 means the intent already exists, even with a warning.
4. **Keep external-only tasks paused when editing goals**: On `POST/PATCH /api/tasks/{id}/goals`, include `"keep_paused": true` (or `?keep_paused=1`) so REartex's internal engine does not revive and race with you.
5. **Run verification & static providers on the REartex backend**:
   - `POST /api/tasks/{id}/re/artifacts/{aid}/analyze` supports optional `async: true` and `wait_seconds` (`1..300`, default `120`s): fast runs return `201 Created`, while heavy whole-binary `ida`/`ghidra` runs exceeding `wait_seconds` auto-promote to HTTP **`202 Accepted`** with a detached background `job_id` (deduplicated per `(task_id, artifact_id, provider)` so retries join the running job instead of spawning duplicate workers). Poll `GET /api/tasks/{id}/re/analyze/jobs/{jid}` or cancel via `POST .../cancel`. Note: `go-native` is REartex's built-in upload inspector (not an `/analyze` provider; valid providers include `ida`, `ghidra`, `kuna`, `die`, `rizin`, `radare2`, `jadx`, `ilspycmd`, `llvm-objdump`, `upx`). Pass `target_addresses` as a **comma-separated hex string** (e.g. `"0x140001000,0x140001200"`), not a JSON array. Targeted `kuna` accepts up to **64** unique `target_addresses` per batch (truncating with an explicit `warnings`/`truncated_targets` summary if exceeded). On large (`>= 4 MiB`) uncached or packed/rebuilt child binaries where only specific functions need inspection, pass `target_addresses` to `ida` — REartex automatically opens them in fast `-a` targeted mode (`targeted_fast_no_auto`) to decompile requested functions and their direct thunks in seconds without auto-analyzing megabytes of packed/VM sections. To inspect full `disasm`/`pseudocode` afterward, query individual symbols via `GET /api/tasks/{id}/re/artifacts/{aid}/symbols/{sid}` or `.../symbols/0?va=0x...` (`GET .../symbols` returns lightweight metadata without `pseudocode`).
   - `POST /api/tasks/{id}/re/solve` can return a completed result or HTTP `202` with a `job_id` when automatic promotion is enabled. A completed activity records where the computation ran. Verify the assumptions and expected values independently.
   - `POST /api/tasks/{id}/re/solve/jobs` starts a background job. The script owns checkpoint state and recovery (see `re-solvers-and-crypto` §4B). Both endpoints share an exclusive writer lock per `(task_id, checkpoint_key)` and report conflicts with HTTP `409`. Poll `GET /api/tasks/{id}/re/solve/jobs/{jid}` — note exact response fields are `stdout_tail` (not `stdout`/`output`) and `result_activity_id` (not `finish_activity_id`). Split heavy multi-stage Unicorn positive + negative verification runs into parallel jobs with explicit `timeout_seconds >= 1200`.
6. **Persist unpacked child artifacts, complete call-graph imports & structured knowledge when the evidence or conclusion changes**:
   - **Complete unpacked child binaries (OEP + IAT rebuild + de-wrapping)**: After statically unpacking or decrypting a packed executable, do **not** stop at barely-readable decrypted code bytes with a wiped `.idata` — reconstruct a **complete, handoff-ready** unpacked binary (`re-packers-and-obfuscation` §2C.1): restore OEP, recover `IAT_slot -> DLL!FuncName` statically (e.g., via Unicorn import-resolver hooks), rebuild valid `IMAGE_IMPORT_DESCRIPTOR` / ILT / IAT / `IMAGE_IMPORT_BY_NAME` + `DataDirectory[IMPORT]/[IAT]`, and cleanly patch verified packer-redirected indirect `call`/`jmp` API wrappers back to real IAT slots (auditable patch record, zero fabrication). Register it as a child artifact (into `ARTEX_EXTRACT_DIR` inside `/re/solve`, or `POST /api/re/artifacts/upload?task_id={id}&role=extracted&parent_artifact_id={aid}&provenance=static_unpack`), then run an integrated analyzer (`ida`/`ghidra`/`rizin`/`jadx`/`llvm-objdump`) on that rebuilt child artifact so Byte viewer, Strings, Functions & annotations, Call Map (`API / Import`), handoffs, and client PoCs all show real resolved API names. If any imports genuinely cannot be resolved statically, explicitly record the artifact as `partial_unpack` with the exact unresolved IAT VA range.
   - **Complete symbol + xref imports**: When calling `POST /api/tasks/{id}/re/artifacts/{aid}/import` (isolated to the current task by default; `va`/`rva`/`file_offset`/`from_va`/`to_va` accept **either** `"0x..."` hex strings or `uint64` integers), always include caller→callee `xrefs[]`, function `size`, and `disasm`/`pseudocode` when available, and resolve any returned `warnings` — importing function names with 0 `xrefs` leaves Call Map as disconnected cards.
   - Annotate key addresses (`POST /api/tasks/{id}/re/annotations`).
   - Record facts (`POST /api/tasks/{id}/brain/facts`, append-only) at each major milestone (after unpacking, after solving/verifying each stage, or every ~20 local `scratch/` turns) rather than holding all progress only in local scripts until the very end; keeping your active `Intent` in `state="running"` also surfaces the `External Agent Active` badge in the UI while the internal auto-engine stays paused:
     - For a backend observation, cite the matching completed `activity_id` from `/re/solve`, `/re/solve/jobs` (`result_activity_id`), or `/analyze` (`provenance_activity_id` is accepted as an alias; omitting both downgrades the fact to `inference_or_unverified`). Check its status and limits before attributing a result.
     - Always pass `structured` JSON + `model_ref` on `fact_type="math_model"`.
     - Use `milestone` for a verified refutation, including the prediction and observation. Use `dead_end` with `scope` JSON (`--scope-file`) for bounded negative results. When only time ran out, state what is still unknown.
7. **Publish a rich, strict Execution Flow (`PUT /api/tasks/{id}/re/flow?strict=1`)**:
   - Do **not** collapse distinct mechanisms into 4–6 vague cards; give each verified stage its own card with `step`, `phase`, `title`, canonical `kind`, `action`, `technique`, 2–3 `details[]` bullets, `artifact_id`, `va`, `symbol_name`, and `evidence_refs`, plus top-level `summary_bar`.
   - Always inspect the returned `warnings` array and resolve any warnings.
8. **Record findings & prove goals honestly**:
   - `POST /api/tasks/{id}/brain/findings` (`vulnclass: "reverse_engineering"`) returns `finding_id`, `finding_node_id`, and `evidence_ref` (`finding:<finding_id>`). **Important for RE goal proofs:** `POST /brain/goals/{gid}/prove` requires any RE finding node (`finding_node_id`) to have at least one valid `artifact_bindings` entry (`[{"artifact_id": <aid>, "va": "0x...", "role": "proof"}]`, or CLI `--bind-artifact <aid> --va 0x...` / `--bindings-file`).
   - Call `POST /api/tasks/{id}/brain/goals/{gid}/prove` **only** with verified `backend_executed` evidence matching the goal standard; otherwise keep the goal `open` with exact boundary facts and reopen conditions.

---

## 3. Canonical Reference Tables

### Evidence Ref Formats (`evidence_refs`)
| Ref Format | Where ID Comes From |
|---|---|
| `fact:<node_id>` | `POST /brain/facts` (`id` / `evidence_ref`) |
| `finding:<finding_id>` | `POST /brain/findings` (`finding_id` / `evidence_ref`) or `handoff.findings[].evidence_ref` |
| `annotation:<id>` | `POST /re/annotations` (`id`) |
| `activity:<id>` | `POST /re/solve`, `/re/solve/jobs`, `/analyze` (`activity_id`) |
| `poc:<id>` / `analysis:<id>` | PoC capture / analysis import records |
| `src:<id>` / `claim:<id>` | External intel sources (`POST /re/sources`) & scoped analytical claims (`POST /re/claims`) |

### Canonical Execution Flow Schema (`PUT /api/tasks/{id}/re/flow?strict=1`)
- **Stage `kind`**: `entry` | `stage` | `decision` | `hook` | `transform` | `data` | `real` | `decoy` | `sink`
- **Edge `kind`**: `flow` | `branch_real` | `decoy` | `hook` | `data_mutate` | `unpack` | `ipc`
- **Status**: `confirmed` (requires verified `evidence_refs` under `?strict=1`) | `inferred` (dashed arrow)
- **Layout**: `two_row_zigzag` | `main_chain_branch` | `three_lanes`

```json
{
  "title": "Execution Flow — sample.exe",
  "summary_bar": "Entry Parser -> Verify Gate (real branch)",
  "layout": "two_row_zigzag",
  "stages": [
    {
      "id": "entry_parse",
      "step": 1,
      "phase": "Phase 1: Entry",
      "title": "Entry & Input Parser",
      "kind": "entry",
      "va": "0x140001000",
      "symbol_name": "main",
      "action": "Parse 64-hex input",
      "technique": "Option<[u8; 32]>",
      "details": [
        "Reads stdin and rejects length != 64",
        "Passes decoded 32-byte buffer to verify_gate"
      ],
      "status": "confirmed",
      "evidence_refs": ["fact:10"]
    },
    {
      "id": "verify_gate",
      "step": 2,
      "phase": "Phase 2: Check",
      "title": "Clean Path Verify Gate",
      "kind": "decision",
      "va": "0x140001200",
      "symbol_name": "verify_gate",
      "action": "Check input predicate",
      "technique": "Static constraint check",
      "details": [
        "Evaluates clean-execution checker predicate",
        "Returns AL=1 only when all rounds match"
      ],
      "status": "confirmed",
      "evidence_refs": ["fact:10"]
    }
  ],
  "edges": [
    {
      "from": "entry_parse",
      "to": "verify_gate",
      "label": "valid 64-hex -> [u8; 32]",
      "kind": "branch_real",
      "status": "confirmed",
      "evidence_refs": ["fact:10"]
    }
  ]
}
```

---

## 4. Malware Defensive, Intelligence Citations & Client Report Endpoints

When working on `malware_defensive` or multi-source campaign analysis tasks:
1. **Load reporting references on demand** (`malware-report` is written in Vietnamese to match default client prose). Read only the files needed for the assignment, and recover any truncated sections. Before delivery, inspect each retained image against its paragraph (including reused ones) and review rendered Word pages if exporting DOCX.
   - `GET /api/skills/malware-report/files/SKILL.md` (core playbook: `Sample Analysis`, `Research Translation`, `Campaign Intelligence`; client vs internal traceability separation)
   - `GET /api/skills/malware-report/files/references/writing.md` (Vietnamese client voice, natural English security terms, visual rhythm)
   - `GET /api/skills/malware-report/files/references/research-translation.md` (editing/translating public research articles without a sample)
   - `GET /api/skills/malware-report/files/references/coverage.md` (9-group behavioral audit, C2 command table, claim boundaries)
   - `GET /api/skills/malware-report/files/references/artifact-evidence.md` (tool/view selection, pseudocode/naming provenance, static unpack)
   - `GET /api/skills/malware-report/files/references/evidence-and-delivery.md` (PoC capture/review, snippet & world-map visuals, IOC filtering, Word delivery)
   - `GET /api/skills/threat-intelligence/files/SKILL.md` (peer OSINT/TI skill: early post-triage collection, TI <-> RE cross-validation, plus `references/source-evaluation.md` and `references/intelligence-synthesis.md`)
2. **Record structured dossier & citations (no blanket source-level `verified` flag)**:
   - `GET/POST /api/tasks/{id}/re/sources` (`DELETE .../sources/{sid}`): store external sources (`title`, `publisher`, `url`, `source_type`, `published_at`, `updated_at_src`, `accessed_at`, `origin_type`, `cited_source_id`, `access_status`, `scope_note`) -> returns `src:<id>`. `source_type` accepts `vendor_blog|advisory|sandbox|social_post|dataset|news|report|other` (inferred from URL/publisher if omitted). Deleting a source referenced by claims returns HTTP `409` (`code: "intel_source_in_use"`, `referencing_claim_ids`) unless `?force=1` is passed.
   - `GET/POST /api/tasks/{id}/re/claims` (`DELETE .../claims/{cid}`): store scoped claims (`statement`, `subject`, `timeframe`, `scope`, `confidence`, `rationale`, `revision_trigger`, `category`, passage-level `evidence_links[]` with `locator`, `origin_kind`, `relation: supports|contradicts|limits`) -> returns `claim:<id>` + `independent_observation_count`.
   - History uses `ti_lookups`. For `POST /api/tasks/{id}/re/ti-lookup` reuse the optional `request_id` only for the same task and identical body on retry. A changed body returns HTTP 409. A successful lookup is recorded only when `persisted=true` and `id` is positive. Keep unsaved results and check `persist_error`.
   - `GET /api/tasks/{id}/re/intel/summary` and `GET /api/tasks/{id}/re/ti-lookups` (`DELETE .../ti-lookups/{lid}`): lightweight TI counts for UI/status checks and persisted TI lookup history.
   - `GET/POST /api/tasks/{id}/re/artifacts/{aid}/idb/mutate` (`GET .../idb/ops`, `POST .../idb/ops/{opid}/revert`; MCP: `reartex_idb_apply_ops`): apply reversible IDA Pro `.i64` edits via REartex's managed persistent headless `idalib` session (~20–50ms warm, with automatic `idat64` fallback), auto-logged in Sessions (`backend_executed`). Supports `ops[]`: `rename_symbol` (refreshes up to 50 callers), `rename_lvar`, `retype_symbol` (refreshes up to 25 callers), `retype_lvar`, `define_type` (C struct/enum declaration or `#til ntapi`), `set_num_format` (`char|hex|dec|bin|oct|default|enum:<EnumOrConstantName>` — IDA `M` hotkey, e.g. `enum:STATUS_ACCESS_VIOLATION`, `enum:PAGE_EXECUTE_READWRITE`), `set_comment` (`target_name: "L<n>"` for Hex-Rays pseudocode lines), `patch_bytes`, `undefine`, `make_code`, `make_func`, `make_data`, `make_offset`, `make_string`. Check `synced_to_idb`, `backend_mode`, and `warnings[]`.
   - `POST /api/tasks/{id}/re/artifacts/{aid}/idb/session/exec` (`GET/DELETE /api/tasks/{id}/re/idb/sessions`; MCP: `reartex_idb_session_exec`, `reartex_idb_sessions`): execute bounded IDAPython directly inside REartex's warm headless `idalib` session on the task's isolated `.i64` overlay (`mutate: false` for fast read-only queries, `mutate: true` to persist an atomic `.i64` snapshot, log an `idapython` ledger op + Sessions activity, and refresh `refresh_vas` / modified functions into PostgreSQL).
   - `GET/POST /api/tasks/{id}/re/iocs`, `GET/POST /api/tasks/{id}/re/c2-commands`, `POST /api/tasks/{id}/re/pocs/capture` (for `malware_defensive` or when the operator explicitly requests visual PoC/client reports — skip PoC PNG rendering on pure `native_binary`/`software_re`/`ctf` tasks unless requested; supports `symbol` mode with `language: pseudocode|asm|cfg|cfg_overview`, `va_range` mode for unindexed raw `asm|hexdump|cfg|cfg_overview`, or `snippet` mode for extracted `json`/`http`/`powershell`/`shell`/`text`/`asm`/`hexdump`/`llvm`, plus `highlight_lines`, `callouts`, `auto_width`; use `cfg`/`cfg_overview` to prove branching or obfuscation/CFF complexity and linear `asm` only when CPU/ABI-level instructions matter), `POST /api/tasks/{id}/re/pocs/world-map` (offline Natural Earth 110m ISO-2 geographic map; labels max 36 chars and auto-append ` (<count>)`), `PATCH /api/tasks/{id}/re/pocs/{pid}`.
   - MCP clients can use `reartex_render_snippet` or `reartex_render_world_map` with `task_id` and the figure fields below. The tool selects the mode.
   - For HTTP send `mode="snippet"`, verbatim `snippet` and `language` for an excerpt. For maps send `primary` (ISO-2 array) and `primary_label`, optionally `secondary` and `secondary_label`. Use a table if groups overlap or codes are missing.
   - Both illustrations require `title` and an existing task `evidence_ref` (fact, finding, annotation, activity, src or claim). Snippets must match a contiguous passage in the cited record after CRLF normalization. For src or claim supply the excerpt from its evidence link. Both tools create unapproved media. Review the meaning and geographical scope before approval.
3. **Draft scaffold vs edited client report & optional citations**:
   - Before editing, read `GET /api/tasks/{id}/re/client-report`. Send the original `bundle_hash` as `expected_bundle_hash` on PUT or draft with `save=true`. Without a version, ordinary saves only create. On HTTP 409 preserve edits and compare with the latest version before resubmitting.
   - Pass the preview's `approved_assets` as `expected_asset_hashes` on first save. A text overwrite does not approve changed media. Review changed assets separately before `reapprove_assets=true`.
   - Preview and delete images with `?version=` set to the reviewed `image_version`. For approval send `expected_image_version` on PATCH. Only legacy images allow deletion without a version. Reload and review on HTTP 409.
   - `POST /api/tasks/{id}/re/client-report/draft`: builds a raw traceable scaffold (`artex_draft`) plus `summary_diagnostics` — edit it into a clean client report before publishing.
   - `POST /api/tasks/{id}/re/client-report/citations/render`: optional `style: "client" | "audit"`. Default client reports omit `[1][2]` clutter and internal tables; use `style: "client"` for a clean `Tài liệu tham khảo` / `References` table (source + URL only, stripping internal `fact:`/`finding:`/`claim:` tokens) or `style: "audit"` (default when omitted) for the 5-column internal traceability table.
   - `POST /api/tasks/{id}/re/client-report/citations/validate`: post-edit integrity audit (detects raw tokens, dangling refs, unresolved `[N]` footnotes, broken claim/source chains).
   - `PUT /api/tasks/{id}/re/client-report`: save edited Markdown — **always author directly in native Vietnamese (`language: "vi"`, never mechanically translated from English) unless the user explicitly asks for English**, even when task descriptions/prompts are in English. Export via `GET .../export/docx` and `GET .../export/bundle.zip` (optional `?citation_style=client|audit`, defaults to `client` when unrendered raw tokens are present; final exports enforce citation integrity with HTTP 422 on broken citations — `strict_citations=0` cannot bypass final checks; pass `?mode=draft` for WIP exports with warning headers).
4. **Agent-Generated Report Flow Artwork (separate from Binary Topology Execution Flow)**:
   - Keep `PUT /api/tasks/{id}/re/flow` strictly for Binary Topology's structured Execution Flow JSON.
   - For the client-facing Report Flow diagram (`assets/report_flow.png`), follow `skills/malware-report-flow/SKILL.md` (`references/amsp_iso_flow_reference.png`, `references/lxbase_flow_reference.png`, and `assets/style-tokens.json`), **generate bespoke 1920×1080 SVG or PNG artwork yourself** (do NOT rely on the rigid JSON box auto-renderer), visually inspect the rendered PNG, and upload via `POST /api/tasks/{id}/re/report-flow/image` (JSON `svg` or `image_base64`, or `multipart/form-data` `file`; MCP `reartex_upload_report_flow_image`; agent `re_upload_report_flow_image`).
   - `GET /api/tasks/{id}/re/report-flow` (`GET .../render.svg`, `GET .../render.png`) serves the custom artwork verbatim across Web UI, Markdown preview, ZIP, and DOCX exports (`is_custom_diagram: true`). Structured JSON `PUT .../re/report-flow` and `POST .../re/report-flow/seed` remain available only as an optional fallback.
