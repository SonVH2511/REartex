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
      "command": "reartex-mcp",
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
- `python scripts/reartex_cli.py log-finding --task <id> --intent <iid> --vulnclass reverse_engineering --severity info --name "..." --summary "..."`
- `python scripts/reartex_cli.py update-intent --task <id> --intent <iid> --state done --summary "..."`

### Option C — Raw HTTP API
1. Authenticate: `POST /api/auth/login` with `{"username":"...","password":"..."}` -> use `Authorization: Bearer <token>`.
2. Live docs endpoints: `GET /api/brain/docs` (Markdown), `GET /api/brain/docs?format=json`, `GET /api/openapi.json`.

---

## 2. Standard 8-Step RE Task Lifecycle
1. **Orient in 1 call**: `GET /api/tasks/{id}/brain/handoff` (`?format=markdown` or JSON). Always check `open_goals`, `open_intents`, `math_models`, `dead_ends`, `findings` (which includes both node `id` and `finding_id`/`evidence_ref`), `artifacts`, `solver_jobs`, and `solver_env`. To inspect the full verbatim output (`detail`, `metadata`, `execution_origin`) of any prior `provenance_activity_id`, call `reartex_get_activity` (or `GET /api/tasks/{id}/brain/activity/{aid}`) — read-only, creates no new activity.
2. **Load domain skills**: Fetch `re-methodology` (and `re-solvers-and-crypto`, `re-vm-and-bytecode`, `re-packers-and-obfuscation` when relevant) via `GET /api/skills/<name>/files/SKILL.md`.
3. **Track work with Intents**: Open via `POST /api/tasks/{id}/brain/intents` (`state="running"`); close or park via `PATCH /api/tasks/{id}/brain/intents/{iid}` (`state="done"` or `"blocked"` + `blocked_reason`).
4. **Keep external-only tasks paused when editing goals**: On `POST/PATCH /api/tasks/{id}/goals`, include `"keep_paused": true` (or `?keep_paused=1`) so REartex's internal engine does not revive and race with you.
5. **Run verification on the REartex backend**:
   - Synchronous: `POST /api/tasks/{id}/re/solve` -> returns `activity_id` with `backend_executed` provenance.
   - Long-running (>60s): `POST /api/tasks/{id}/re/solve/jobs` (600–3600s, checkpointed via `ARTEX_CHECKPOINT_DIR` / `ARTEX_CHECKPOINT_FILE`; exclusive lock per `(task_id, checkpoint_key)` shared with sync `/re/solve`, which returns HTTP `409` on collision).
6. **Persist unpacked child artifacts, complete call-graph imports & structured knowledge incrementally (after every major milestone / ~10–15 turns)**:
   - **Unpacked child binaries**: After statically unpacking or decrypting a packed executable, reconstruct a loadable unpacked binary (PE/ELF/DEX) when feasible and register it as a child artifact (either by writing it into `ARTEX_EXTRACT_DIR` inside `/re/solve`, or via `POST /api/re/artifacts/upload?task_id={id}&role=extracted&parent_artifact_id={aid}&provenance=static_unpack`), then run an integrated analyzer (`ida`/`ghidra`/`rizin`/`jadx`/`llvm-objdump`) on that unpacked child artifact so Byte viewer, Strings, Functions & annotations, and Call Map operate on the real unpacked image instead of packed bytes.
   - **Complete symbol + xref imports**: When calling `POST /api/tasks/{id}/re/artifacts/{aid}/import` (isolated to the current task by default; `va`/`rva`/`file_offset`/`from_va`/`to_va` accept **either** `"0x..."` hex strings or `uint64` integers), always include caller→callee `xrefs[]`, function `size`, and `disasm`/`pseudocode` when available, and resolve any returned `warnings` — importing function names with 0 `xrefs` leaves Call Map as disconnected cards.
   - Annotate key addresses (`POST /api/tasks/{id}/re/annotations`).
   - Record facts (`POST /api/tasks/{id}/brain/facts`, append-only) at each major milestone (after unpacking, after solving/verifying each stage) rather than holding all progress only in local scripts until the very end:
     - Always pass `activity_id` from `/re/solve` or `/analyze` for `backend_executed` tier.
     - Always pass `structured` JSON + `model_ref` on `fact_type="math_model"`.
     - Always pass `scope` JSON with exact tested bounds/variants on `fact_type="dead_end"`.
7. **Publish a rich, strict Execution Flow (`PUT /api/tasks/{id}/re/flow?strict=1`)**:
   - Do **not** collapse distinct mechanisms into 4–6 vague cards; give each verified stage its own card with `step`, `phase`, `title`, canonical `kind`, `action`, `technique`, 2–3 `details[]` bullets, `artifact_id`, `va`, `symbol_name`, and `evidence_refs`, plus top-level `summary_bar`.
   - Always inspect the returned `warnings` array and resolve any warnings.
8. **Record findings & prove goals honestly**:
   - `POST /api/tasks/{id}/brain/findings` (`vulnclass: "reverse_engineering"`) returns `finding_id`, `finding_node_id`, and `evidence_ref` (`finding:<finding_id>`).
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
