#!/usr/bin/env python3
"""Compact stdlib-only CLI helper for external REartex brain/subagent workers.

Reduces handoff & incremental logging to one-line commands without writing
ad-hoc HTTP/urllib boilerplate. Never stores hardcoded credentials; configure:
  ARTEX_URL   (default: http://127.0.0.1:8787)
  ARTEX_TOKEN (optional bearer token; overrides username/password login)
  ARTEX_USER  (required if ARTEX_TOKEN is unset)
  ARTEX_PASS  (required if ARTEX_TOKEN is unset)
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request


def get_base_url(override: str | None) -> str:
    return (override or os.environ.get("ARTEX_URL") or "http://127.0.0.1:8787").rstrip("/")


def get_token(base_url: str, override: str | None) -> str:
    tok = (override or os.environ.get("ARTEX_TOKEN") or "").strip()
    if tok:
        return tok
    user = os.environ.get("ARTEX_USER", "").strip()
    pw = os.environ.get("ARTEX_PASS", "")
    if not user or not pw:
        sys.exit("error: set ARTEX_TOKEN or both ARTEX_USER and ARTEX_PASS environment variables")
    body = json.dumps({"username": user, "password": pw}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/auth/login",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    tok = str(data.get("token") or "").strip()
    if not tok:
        sys.exit("error: login succeeded without returning token")
    return tok


def api_call(base_url: str, token: str, method: str, path: str, payload: dict | None = None, timeout: int = 30) -> tuple[int, str]:
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        sys.exit(f"HTTP {e.code} {method} {path}: {err_body}")


def load_json_arg(raw: str | None, file_path: str | None, label: str):
    if file_path:
        txt = pathlib.Path(file_path).read_text(encoding="utf-8")
        return json.loads(txt)
    if raw:
        return json.loads(raw)
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="REartex external-brain 1-line CLI helper")
    ap.add_argument("--url", help="REartex base URL (default: ARTEX_URL or http://127.0.0.1:8787)")
    ap.add_argument("--token", help="Bearer token (default: ARTEX_TOKEN or login via ARTEX_USER/ARTEX_PASS)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_docs = sub.add_parser("docs", help="Fetch the REartex External Brain & RE API manual (Markdown, JSON, or OpenAPI 3.1)")
    p_docs.add_argument("--json", action="store_true", help="Return structured JSON endpoint catalog")
    p_docs.add_argument("--openapi", action="store_true", help="Return OpenAPI 3.1.0 JSON specification")

    p_tasks = sub.add_parser("tasks", help="List REartex tasks")

    p_ho = sub.add_parser("handoff", help="Fetch 1-call SVG-free task handoff snapshot")
    p_ho.add_argument("--task", type=int, required=True)
    p_ho.add_argument("--markdown", action="store_true", help="Print Markdown brief instead of JSON")

    p_env = sub.add_parser("solver-env", help="Show probed Python backend packages")
    p_env.add_argument("--task", type=int, required=True)
    p_env.add_argument("--refresh", action="store_true")

    p_sk = sub.add_parser("skill", help="Fetch a shipped REartex skill SKILL.md (or list skills if omitted)")
    p_sk.add_argument("--name", help="Skill directory name (e.g. re-solvers-and-crypto)")
    p_sk.add_argument("--file", default="SKILL.md", help="Relative file inside skill (default: SKILL.md)")
    p_sk.add_argument("--raw-json", action="store_true", help="Print raw JSON envelope instead of decoded file content")

    p_la = sub.add_parser("list-activities", help="List task activities (read-only)")
    p_la.add_argument("--task", type=int, required=True)
    p_la.add_argument("--intent", type=int, default=0)
    p_la.add_argument("--after", type=int, default=0)
    p_la.add_argument("--limit", type=int, default=50)

    p_ga = sub.add_parser("get-activity", help="Read one activity's full original output and metadata (read-only)")
    p_ga.add_argument("--task", type=int, required=True)
    p_ga.add_argument("--activity", type=int, required=True)

    p_act = sub.add_parser("log-activity", help="Emit an external-reported activity record")
    p_act.add_argument("--task", type=int, required=True)
    p_act.add_argument("--intent", type=int, default=0)
    p_act.add_argument("--kind", default="tool_result")
    p_act.add_argument("--tool", default="")
    p_act.add_argument("--worker", default="external-brain")
    p_act.add_argument("--summary", required=True)
    p_act.add_argument("--detail", default="")
    p_act.add_argument("--detail-file", default="")

    p_fact = sub.add_parser("log-fact", help="Record a fact, math_model, or scoped dead_end")
    p_fact.add_argument("--task", type=int, required=True)
    p_fact.add_argument("--intent", type=int, default=0)
    p_fact.add_argument("--type", dest="fact_type", default="observation",
                        choices=["observation", "math_model", "dead_end", "hypothesis", "milestone"])
    p_fact.add_argument("--source", default="tool_output",
                        choices=["tool_output", "operator_input", "inference", "target_response"])
    p_fact.add_argument("--confidence", default="observed", choices=["observed", "derived", "inferred"])
    p_fact.add_argument("--activity", type=int, default=0)
    p_fact.add_argument("--worker", default="external-brain")
    p_fact.add_argument("--summary", required=True)
    p_fact.add_argument("--detail", default="")
    p_fact.add_argument("--evidence", default="")
    p_fact.add_argument("--model-ref", default="")
    p_fact.add_argument("--scope-json", default="")
    p_fact.add_argument("--scope-file", default="")
    p_fact.add_argument("--structured-json", default="")
    p_fact.add_argument("--structured-file", default="")

    p_find = sub.add_parser("log-finding", help="Record a verified intermediate or final finding")
    p_find.add_argument("--task", type=int, required=True)
    p_find.add_argument("--intent", type=int, default=0)
    p_find.add_argument("--vulnclass", default="reverse_engineering", help="Finding category/vulnclass (required by API; default 'reverse_engineering')")
    p_find.add_argument("--severity", default="info", choices=["info", "low", "medium", "high", "critical"])
    p_find.add_argument("--name", required=True)
    p_find.add_argument("--summary", required=True)
    p_find.add_argument("--evidence", default="")
    p_find.add_argument("--worker", default="external-brain")
    p_find.add_argument("--bind-artifact", type=int, default=0, help="Artifact ID to bind to this finding (required for RE goal proofs)")
    p_find.add_argument("--va", default="", help="Virtual address for --bind-artifact (hex string e.g. 0x140001580 or uint64)")
    p_find.add_argument("--rva", default="", help="Optional RVA for --bind-artifact")
    p_find.add_argument("--file-offset", default="", help="Optional file offset for --bind-artifact")
    p_find.add_argument("--symbol-name", default="", help="Optional symbol name for --bind-artifact")
    p_find.add_argument("--bind-role", default="proof", choices=["proof", "supporting", "unpatched_baseline", "patched_target"])
    p_find.add_argument("--bind-note", default="", help="Optional note for --bind-artifact")
    p_find.add_argument("--bindings-json", default="", help="JSON array of artifact_bindings objects (for multi-binding findings)")
    p_find.add_argument("--bindings-file", default="", help="Path to JSON file containing artifact_bindings array")

    p_solve = sub.add_parser("run-solve", help="Execute Python script on REartex backend with auto-promote to async job after --wait seconds")
    p_solve.add_argument("--task", type=int, required=True)
    p_solve.add_argument("--intent", type=int, default=0)
    p_solve.add_argument("--artifact", type=int, default=0)
    p_solve.add_argument("--wait", type=int, default=30, help="Sync wait window (seconds) before auto-promoting to background job (default 30, max 180)")
    p_solve.add_argument("--timeout", type=int, default=600, help="Total job execution timeout in seconds (default 600, max 3600)")
    p_solve.add_argument("--no-promote", action="store_true", help="Disable auto-promote and fail if script exceeds timeout")
    p_solve.add_argument("--runtime", default="python", help="Solver runtime: python | sage | wsl_python")
    p_solve.add_argument("--checkpoint-key", default="")
    p_solve.add_argument("--worker", default="external-brain")
    p_solve.add_argument("--script", required=True, help="Path to local Python script to submit")

    p_js = sub.add_parser("job-start", help="Start async long-running solver job (default 600s, max 3600s, non-blocking)")
    p_js.add_argument("--task", type=int, required=True)
    p_js.add_argument("--intent", type=int, default=0)
    p_js.add_argument("--artifact", type=int, default=0)
    p_js.add_argument("--timeout", type=int, default=600)
    p_js.add_argument("--runtime", default="python", help="Solver runtime: python | sage | wsl_python")
    p_js.add_argument("--checkpoint-key", default="")
    p_js.add_argument("--resume-from", default="", help="Previous job_id to resume from")
    p_js.add_argument("--label", default="")
    p_js.add_argument("--worker", default="external-brain")
    p_js.add_argument("--script", default="", help="Path to local Python script (optional if --resume-from is set)")

    p_jst = sub.add_parser("job-status", help="Inspect one async solver job (or list all jobs if --job is omitted)")
    p_jst.add_argument("--task", type=int, required=True)
    p_jst.add_argument("--job", default="")
    p_jst.add_argument("--limit", type=int, default=20)

    p_jc = sub.add_parser("job-cancel", help="Cancel a running async solver job while preserving checkpoint files")
    p_jc.add_argument("--task", type=int, required=True)
    p_jc.add_argument("--job", required=True)

    p_jr = sub.add_parser("job-resume", help="Resume an interrupted/cancelled/timed_out solver job from its checkpoint")
    p_jr.add_argument("--task", type=int, required=True)
    p_jr.add_argument("--job", required=True)
    p_jr.add_argument("--timeout", type=int, default=0)
    p_jr.add_argument("--label", default="")
    p_jr.add_argument("--worker", default="")
    p_jr.add_argument("--script", default="", help="Optional updated Python script override")

    p_gf = sub.add_parser("get-flow", help="Fetch saved Execution Flow JSON + provenance summary")
    p_gf.add_argument("--task", type=int, required=True)
    p_gf.add_argument("--include-svg", action="store_true", help="Include rendered SVG string in JSON output")

    flow_schema_help = (
        "Canonical FlowGraph JSON schema:\n"
        "{\n"
        '  "title": "Execution Flow — sample.exe",\n'
        '  "summary_bar": "Entry Parser -> Verify Gate (real branch)",\n'
        '  "layout": "two_row_zigzag",\n'
        '  "stages": [{\n'
        '    "id": "entry_parse", "step": 1, "phase": "Phase 1: Entry", "title": "Entry & Input Parser",\n'
        '    "kind": "entry|stage|decision|hook|transform|data|real|decoy|sink",\n'
        '    "va": "0x140001000", "symbol_name": "main",\n'
        '    "action": "Parse 64-hex input", "technique": "Option<[u8; 32]>",\n'
        '    "details": ["Reads stdin and rejects length != 64"],\n'
        '    "status": "confirmed|inferred",\n'
        '    "evidence_refs": ["fact:10"]\n'
        '  }, {\n'
        '    "id": "verify_gate", "step": 2, "phase": "Phase 2: Check", "title": "Clean Path Verify Gate",\n'
        '    "kind": "decision", "va": "0x140001200", "symbol_name": "verify_gate",\n'
        '    "action": "Check input predicate", "details": ["Returns AL=1 iff all rounds match"],\n'
        '    "status": "confirmed", "evidence_refs": ["fact:10"]\n'
        "  }],\n"
        '  "edges": [{\n'
        '    "from": "entry_parse", "to": "verify_gate", "label": "valid 64-hex -> [u8; 32]",\n'
        '    "kind": "flow|branch_real|decoy|hook|data_mutate|unpack|ipc",\n'
        '    "status": "confirmed|inferred",\n'
        '    "evidence_refs": ["fact:10"]\n'
        "  }]\n"
        "}\n"
        "Note: every edge from/to must reference a declared stage id; check response warnings."
    )
    p_sf = sub.add_parser(
        "set-flow",
        help="Publish Execution Flow JSON to PUT /api/tasks/{id}/re/flow (default: strict=1)",
        epilog=flow_schema_help,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p_sf.add_argument("--task", type=int, required=True)
    p_sf.add_argument("--file", required=True, help="Path to FlowGraph JSON file")
    p_sf.add_argument("--no-strict", action="store_true", help="Disable ?strict=1 provenance enforcement (draft flow)")
    p_sf.add_argument("--include-svg", action="store_true", help="Print full SVG in output instead of truncating it")

    p_an = sub.add_parser("annotate", help="Create a task-scoped RE annotation (VA accepts hex string or uint64)")
    p_an.add_argument("--task", type=int, required=True)
    p_an.add_argument("--artifact", type=int, required=True)
    p_an.add_argument("--va", default="", help="Virtual address (hex string e.g. 0x140001000 or uint64)")
    p_an.add_argument("--rva", default="")
    p_an.add_argument("--file-offset", default="")
    p_an.add_argument("--renamed-to", default="")
    p_an.add_argument("--label", default="")
    p_an.add_argument("--comment", default="")
    p_an.add_argument("--status", default="observation", choices=["observation", "hypothesis", "verified"])
    p_an.add_argument("--evidence-ref", default="", help="Optional traceable ref e.g. fact:12, activity:99")

    p_imp = sub.add_parser("import-analysis", help="Import task-scoped symbols/xrefs JSON into an artifact")
    p_imp.add_argument("--task", type=int, required=True)
    p_imp.add_argument("--artifact", type=int, required=True)
    p_imp.add_argument("--provider", default="external-static")
    p_imp.add_argument("--file", required=True, help="Path to analysis JSON file (va/from_va/to_va accept hex string or uint64)")
    p_imp.add_argument("--shared", action="store_true", help="Write to shared baseline instead of task-scoped overrides")

    p_ui = sub.add_parser("update-intent", help="Update intent state (open|running|done|blocked|exhausted)")
    p_ui.add_argument("--task", type=int, required=True)
    p_ui.add_argument("--intent", type=int, required=True)
    p_ui.add_argument("--state", required=True, choices=["open", "running", "done", "blocked", "exhausted"])
    p_ui.add_argument("--summary", default="")
    p_ui.add_argument("--blocked-reason", default="")
    p_ui.add_argument("--worker", default="external-brain")

    args = ap.parse_args()
    base = get_base_url(args.url)
    tok = get_token(base, args.token)

    if args.cmd == "docs":
        if args.openapi:
            _, body = api_call(base, tok, "GET", "/api/openapi.json")
        elif args.json:
            _, body = api_call(base, tok, "GET", "/api/brain/docs?format=json")
        else:
            _, body = api_call(base, tok, "GET", "/api/brain/docs")
        sys.stdout.buffer.write(body.encode("utf-8"))
        if not body.endswith("\n"):
            sys.stdout.buffer.write(b"\n")
    elif args.cmd == "tasks":
        _, body = api_call(base, tok, "GET", "/api/tasks")
        print(body)
    elif args.cmd == "handoff":
        q = "?format=markdown" if args.markdown else ""
        _, body = api_call(base, tok, "GET", f"/api/tasks/{args.task}/brain/handoff{q}")
        print(body)
    elif args.cmd == "solver-env":
        q = "?refresh=1" if args.refresh else ""
        _, body = api_call(base, tok, "GET", f"/api/tasks/{args.task}/re/solver-env{q}")
        print(body)
    elif args.cmd == "skill":
        if not args.name:
            _, body = api_call(base, tok, "GET", "/api/skills")
            print(body)
        else:
            nm = urllib.parse.quote(args.name, safe="")
            fp = urllib.parse.quote(args.file, safe="/")
            _, body = api_call(base, tok, "GET", f"/api/skills/{nm}/files/{fp}")
            if not args.raw_json:
                try:
                    parsed = json.loads(body)
                    if isinstance(parsed, dict) and isinstance(parsed.get("content"), str):
                        body = parsed["content"]
                except ValueError:
                    pass
            sys.stdout.buffer.write(body.encode("utf-8"))
            if not body.endswith("\n"):
                sys.stdout.buffer.write(b"\n")
    elif args.cmd == "list-activities":
        qs = [f"limit={args.limit}"]
        if args.intent > 0:
            qs.append(f"intent_id={args.intent}")
        if args.after > 0:
            qs.append(f"after={args.after}")
        _, body = api_call(base, tok, "GET", f"/api/tasks/{args.task}/brain/activity?{'&'.join(qs)}")
        print(body)
    elif args.cmd == "get-activity":
        _, body = api_call(base, tok, "GET", f"/api/tasks/{args.task}/brain/activity/{args.activity}")
        print(body)
    elif args.cmd == "log-activity":
        detail = pathlib.Path(args.detail_file).read_text(encoding="utf-8") if args.detail_file else args.detail
        payload = {
            "intent_id": args.intent,
            "kind": args.kind,
            "tool": args.tool,
            "worker": args.worker,
            "summary": args.summary,
            "detail": detail,
        }
        _, body = api_call(base, tok, "POST", f"/api/tasks/{args.task}/brain/activity", payload)
        print(body)
    elif args.cmd == "log-fact":
        payload = {
            "intent_id": args.intent,
            "fact_type": args.fact_type,
            "source": args.source,
            "confidence": args.confidence,
            "activity_id": args.activity,
            "worker": args.worker,
            "summary": args.summary,
            "detail": args.detail,
            "evidence": args.evidence,
            "model_ref": args.model_ref,
        }
        scope = load_json_arg(args.scope_json or None, args.scope_file or None, "scope")
        if scope is not None:
            payload["scope"] = scope
        structured = load_json_arg(args.structured_json or None, args.structured_file or None, "structured")
        if structured is not None:
            payload["structured"] = structured
        _, body = api_call(base, tok, "POST", f"/api/tasks/{args.task}/brain/facts", payload)
        print(body)
    elif args.cmd == "log-finding":
        payload = {
            "intent_id": args.intent,
            "vulnclass": args.vulnclass,
            "severity": args.severity,
            "name": args.name,
            "summary": args.summary,
            "evidence": args.evidence,
            "worker": args.worker,
        }
        bindings = load_json_arg(args.bindings_json or None, args.bindings_file or None, "artifact_bindings")
        if bindings is None:
            bindings = []
        elif not isinstance(bindings, list):
            sys.exit("error: --bindings-json / --bindings-file must decode to a JSON array")
        if args.bind_artifact < 0:
            sys.exit("error: --bind-artifact must be a positive artifact ID")
        has_bind_coords = any(
            (args.va, args.rva, args.file_offset, args.symbol_name, args.bind_note)
        )
        if has_bind_coords and args.bind_artifact <= 0:
            sys.exit(
                "error: coordinate flags (--va, --rva, --file-offset, --symbol-name, --bind-note) require --bind-artifact > 0"
            )
        if args.bind_artifact > 0:
            b: dict = {"artifact_id": args.bind_artifact, "role": args.bind_role}
            if args.va:
                b["va"] = args.va
            if args.rva:
                b["rva"] = args.rva
            if args.file_offset:
                b["file_offset"] = args.file_offset
            if args.symbol_name:
                b["symbol_name"] = args.symbol_name
            if args.bind_note:
                b["note"] = args.bind_note
            if not any(k in b for k in ("va", "rva", "file_offset", "symbol_name")):
                sys.exit("error: --bind-artifact requires at least one coordinate (--va, --rva, --file-offset, or --symbol-name)")
            bindings.append(b)
        if bindings:
            payload["artifact_bindings"] = bindings
        _, body = api_call(base, tok, "POST", f"/api/tasks/{args.task}/brain/findings", payload)
        print(body)
    elif args.cmd == "run-solve":
        src = pathlib.Path(args.script).read_text(encoding="utf-8")
        payload = {
            "intent_id": args.intent,
            "artifact_id": args.artifact,
            "wait_seconds": args.wait,
            "timeout_seconds": args.timeout,
            "auto_promote": not args.no_promote,
            "runtime": args.runtime,
            "checkpoint_key": args.checkpoint_key,
            "worker": args.worker,
            "script": src,
        }
        http_wait = min(args.wait, args.timeout) if not args.no_promote else min(args.timeout, 180)
        _, body = api_call(
            base, tok, "POST", f"/api/tasks/{args.task}/re/solve", payload, timeout=max(45, http_wait + 25)
        )
        print(body)
    elif args.cmd == "job-start":
        src = pathlib.Path(args.script).read_text(encoding="utf-8") if args.script else ""
        if not src and not args.resume_from:
            sys.exit("error: provide --script or --resume-from")
        payload = {
            "intent_id": args.intent,
            "artifact_id": args.artifact,
            "timeout_seconds": args.timeout,
            "runtime": args.runtime,
            "checkpoint_key": args.checkpoint_key,
            "resume_from_job_id": args.resume_from,
            "label": args.label,
            "worker": args.worker,
            "script": src,
        }
        _, body = api_call(base, tok, "POST", f"/api/tasks/{args.task}/re/solve/jobs", payload)
        print(body)
    elif args.cmd == "job-status":
        if args.job:
            jid = urllib.parse.quote(args.job, safe="")
            _, body = api_call(base, tok, "GET", f"/api/tasks/{args.task}/re/solve/jobs/{jid}")
        else:
            _, body = api_call(base, tok, "GET", f"/api/tasks/{args.task}/re/solve/jobs?limit={args.limit}")
        print(body)
    elif args.cmd == "job-cancel":
        jid = urllib.parse.quote(args.job, safe="")
        _, body = api_call(base, tok, "POST", f"/api/tasks/{args.task}/re/solve/jobs/{jid}/cancel", {})
        print(body)
    elif args.cmd == "job-resume":
        jid = urllib.parse.quote(args.job, safe="")
        src = pathlib.Path(args.script).read_text(encoding="utf-8") if args.script else ""
        payload = {
            "timeout_seconds": args.timeout,
            "label": args.label,
            "worker": args.worker,
            "script": src,
        }
        _, body = api_call(base, tok, "POST", f"/api/tasks/{args.task}/re/solve/jobs/{jid}/resume", payload)
        print(body)
    elif args.cmd == "get-flow":
        q = "" if args.include_svg else "?include_svg=0"
        _, body = api_call(base, tok, "GET", f"/api/tasks/{args.task}/re/flow{q}")
        print(body)
    elif args.cmd == "set-flow":
        payload = json.loads(pathlib.Path(args.file).read_text(encoding="utf-8"))
        q = "" if args.no_strict else "?strict=1"
        _, body = api_call(base, tok, "PUT", f"/api/tasks/{args.task}/re/flow{q}", payload)
        if not args.include_svg:
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict) and isinstance(parsed.get("svg"), str):
                    parsed["svg"] = f"<svg omitted: {len(parsed['svg'])} bytes>"
                    body = json.dumps(parsed, ensure_ascii=False, indent=2)
            except ValueError:
                pass
        print(body)
    elif args.cmd == "annotate":
        payload = {
            "artifact_id": args.artifact,
            "va": args.va,
            "rva": args.rva,
            "file_offset": args.file_offset,
            "renamed_to": args.renamed_to,
            "label": args.label,
            "comment": args.comment,
            "status": args.status,
            "evidence_ref": args.evidence_ref,
        }
        _, body = api_call(base, tok, "POST", f"/api/tasks/{args.task}/re/annotations", payload)
        print(body)
    elif args.cmd == "import-analysis":
        payload = json.loads(pathlib.Path(args.file).read_text(encoding="utf-8"))
        qs = [f"provider={urllib.parse.quote(args.provider, safe='')}"]
        if args.shared:
            qs.append("shared=1")
        _, body = api_call(
            base,
            tok,
            "POST",
            f"/api/tasks/{args.task}/re/artifacts/{args.artifact}/import?{'&'.join(qs)}",
            payload,
            timeout=60,
        )
        print(body)
    elif args.cmd == "update-intent":
        payload = {
            "state": args.state,
            "summary": args.summary,
            "blocked_reason": args.blocked_reason,
            "worker": args.worker,
        }
        _, body = api_call(base, tok, "PATCH", f"/api/tasks/{args.task}/brain/intents/{args.intent}", payload)
        print(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
