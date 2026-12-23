#!/usr/bin/env python3
"""
ARTEX Persistent Headless IDA 9.x (`idalib`) Session Worker

Hosted and strictly proxied by REartex (`re/ida_session.go`) against a private
per-session copy of a task's `.i64` overlay. Keeps IDA + Hex-Rays warm in memory
so mutations, `M`-key enum lookups, symbol hydrations, and bounded IDAPython
inspections complete in ~15-50 ms instead of cold-starting `idat64` every time.

Framing safety:
Before importing `idapro`, original fd 1 (stdout) is duplicated to `_proto_out`
and fd 1 is redirected to fd 2 (stderr), so any C++ printf/plugin output from
`idalib.dll` can never corrupt the NDJSON RPC stream.
"""

import contextlib
import io
import json
import os
import sys
import time
import traceback

# Isolate the JSON-RPC protocol stream BEFORE loading idalib / IDA plugins.
_proto_fd = os.dup(1)
os.dup2(2, 1)
_proto_out = os.fdopen(_proto_fd, "w", encoding="utf-8", buffering=1)
sys.stdout = sys.stderr

MAX_STREAM_BYTES = 65536


def _send(obj):
    _proto_out.write(json.dumps(obj, ensure_ascii=False) + "\n")
    _proto_out.flush()


def _truncate(s, limit=MAX_STREAM_BYTES):
    if not s:
        return ""
    if len(s) <= limit:
        return s
    return s[:limit] + ("\n... [truncated %d chars]" % (len(s) - limit))


def _parse_va_list(raw_list, image_base, ida_segment):
    out = []
    if isinstance(raw_list, str):
        parts = raw_list.replace(";", ",").split(",")
    elif isinstance(raw_list, (list, tuple)):
        parts = raw_list
    else:
        return out
    for item in parts:
        val = None
        if isinstance(item, int):
            val = item
        elif isinstance(item, str):
            s = item.strip()
            if s:
                try:
                    val = int(s, 0)
                except ValueError:
                    val = None
        if val is None or val <= 0:
            continue
        if image_base > 0 and val < image_base and ida_segment.getseg(val) is None:
            if ida_segment.getseg(image_base + val) is not None:
                val = image_base + val
        out.append(val)
    return out


def _safe_demangle(name, ida_name):
    if not name or not (name.startswith("_Z") or name.startswith("?") or name.startswith("__Z")):
        return ""
    try:
        dm = ida_name.demangle_name(name, ida_name.MNG_SHORT_FORM)
        if dm and dm != name:
            return dm
    except Exception:
        pass
    return ""


def _classify_xref_kind(xr_type, is_code):
    if xr_type in (16, 17):
        return "call"
    if xr_type in (18, 19):
        return "jump"
    if xr_type == 2:
        return "data_write"
    return "data_read"


def _handle_hydrate(req, image_base, hexrays_mod, ida_funcs, ida_name, ida_segment, ida_bytes, ida_lines, idautils, idc, ida_kernwin, ida_mutate):
    t0 = time.perf_counter()
    targets = _parse_va_list(req.get("targets", ""), image_base, ida_segment)
    seen_funcs = set()
    functions = []
    xrefs = []
    seen_pairs = set()

    for tva in targets:
        fn = ida_funcs.get_func(tva)
        if fn:
            start_ea = int(fn.start_ea)
            end_ea = int(fn.end_ea) if fn.end_ea > start_ea else start_ea + 1
            if start_ea in seen_funcs:
                continue
            seen_funcs.add(start_ea)
            name = ida_name.get_ea_name(start_ea) or ("sub_%x" % start_ea)
            seg = ida_segment.getseg(start_ea)
            sec_name = ida_segment.get_segm_name(seg) if seg else ""
            rva = start_ea - image_base if start_ea >= image_base else None
            sig = idc.get_type(start_ea) or ""
            is_lib = bool(fn.flags & ida_funcs.FUNC_LIB)
            is_thunk = bool(fn.flags & ida_funcs.FUNC_THUNK)
            pseudocode = ""
            if hexrays_mod is not None and (end_ea - start_ea) <= 0x10000:
                try:
                    cf = hexrays_mod.decompile(start_ea)
                    if cf:
                        pseudocode = "\n".join(ida_lines.tag_remove(line.line) for line in cf.get_pseudocode())
                except Exception as exc:
                    pseudocode = "// Hex-Rays decompile note: %s" % exc
            disasm = ida_mutate.collect_disasm(fn, start_ea, max_lines=500)
            functions.append({
                "name": name,
                "demangled_name": _safe_demangle(name, ida_name),
                "va": start_ea,
                "rva": int(rva) if rva is not None else None,
                "size": int(end_ea - start_ea),
                "section": sec_name,
                "signature": sig,
                "pseudocode": pseudocode,
                "disasm": disasm,
                "attrs": {"is_lib": is_lib, "is_thunk": is_thunk},
            })
            # Outgoing & incoming xrefs for hydrated target
            for head in idautils.FuncItems(start_ea):
                for xr in idautils.XrefsFrom(head, 0):
                    to_ea = int(xr.to)
                    if to_ea == idc.BADADDR or (start_ea <= to_ea < end_ea and xr.type in (18, 19, 21)):
                        continue
                    pair = (int(head), to_ea)
                    if pair in seen_pairs or len(xrefs) >= 2000:
                        continue
                    seen_pairs.add(pair)
                    to_fn = ida_funcs.get_func(to_ea)
                    to_sym = ida_name.get_ea_name(to_fn.start_ea if to_fn else to_ea) or ""
                    xrefs.append({
                        "from_symbol": name,
                        "from_va": int(head),
                        "to_symbol": to_sym,
                        "to_va": to_ea,
                        "kind": _classify_xref_kind(xr.type, bool(xr.iscode)),
                        "resolution": "observed",
                    })
            for xr in idautils.XrefsTo(start_ea, 0):
                frm = int(xr.frm)
                if frm == idc.BADADDR or frm == start_ea:
                    continue
                pair = (frm, start_ea)
                if pair in seen_pairs or len(xrefs) >= 2000:
                    continue
                seen_pairs.add(pair)
                src_fn = ida_funcs.get_func(frm)
                from_sym = ida_name.get_ea_name(src_fn.start_ea) if src_fn else ""
                xrefs.append({
                    "from_symbol": from_sym,
                    "from_va": frm,
                    "to_symbol": name,
                    "to_va": start_ea,
                    "kind": _classify_xref_kind(xr.type, bool(xr.iscode)),
                    "resolution": "observed",
                })
        else:
            # Non-function address fallback
            name = ida_name.get_ea_name(tva) or ("loc_%x" % tva)
            seg = ida_segment.getseg(tva)
            sec_name = ida_segment.get_segm_name(seg) if seg else ""
            rva = tva - image_base if tva >= image_base else None
            functions.append({
                "name": name,
                "demangled_name": _safe_demangle(name, ida_name),
                "va": int(tva),
                "rva": int(rva) if rva is not None else None,
                "size": int(ida_bytes.get_item_size(tva) or 1),
                "section": sec_name,
                "signature": idc.get_type(tva) or "",
                "pseudocode": "",
                "disasm": "  %x:\t%s" % (tva, idc.generate_disasm_line(tva, 0) or ""),
                "attrs": {"is_lib": False, "is_thunk": False},
            })

    kver = ""
    try:
        kver = str(ida_kernwin.get_kernel_version() or "")
    except Exception:
        pass

    return {
        "ok": True,
        "elapsed_ms": int((time.perf_counter() - t0) * 1000),
        "bundle": {
            "provider": "ida",
            "provider_version": kver,
            "summary": {
                "mode": "idalib_hydrate",
                "i64_cached": True,
                "image_base": int(image_base),
                "hexrays_available": hexrays_mod is not None,
                "decompiled_upfront": sum(1 for f in functions if f.get("pseudocode")),
                "xrefs_exported": len(xrefs),
                "elapsed_sec": round(time.perf_counter() - t0, 3),
            },
            "functions": functions,
            "xrefs": xrefs,
        },
    }


def _handle_exec_script(req, image_base, hexrays_mod, ida_modules, ida_mutate):
    t0 = time.perf_counter()
    script = str(req.get("script", "") or "")
    mutate = bool(req.get("mutate", False))
    save_i64_path = str(req.get("save_i64_path", "") or "")
    ida_funcs = ida_modules["ida_funcs"]
    ida_segment = ida_modules["ida_segment"]
    ida_auto = ida_modules["ida_auto"]
    ida_loader = ida_modules["ida_loader"]

    refresh_set = set()
    for va in _parse_va_list(req.get("refresh_vas", []), image_base, ida_segment):
        fn = ida_funcs.get_func(va)
        if fn:
            refresh_set.add(int(fn.start_ea))

    def refresh_va(ea):
        fn = ida_funcs.get_func(int(ea))
        if fn:
            refresh_set.add(int(fn.start_ea))

    def apply_enum(func_ea, target, enum_spec):
        fn = ida_funcs.get_func(int(func_ea))
        if not fn:
            return False, "No function at 0x%x" % int(func_ea)
        ok, err = ida_mutate.apply_num_format(hexrays_mod, fn.start_ea, int(func_ea), str(target), "enum:" + str(enum_spec))
        if ok:
            refresh_set.add(int(fn.start_ea))
        return ok, err

    # Snapshot function names/signatures before script when mutate=True so modified funcs auto-refresh!
    before_meta = {}
    if mutate:
        ida_name = ida_modules["ida_name"]
        idc = ida_modules["idc"]
        for fea in ida_modules["idautils"].Functions():
            before_meta[int(fea)] = (ida_name.get_ea_name(fea) or "", idc.get_type(fea) or "")

    ns = {"__name__": "__artex_idapython__"}
    ns.update(ida_modules)
    ns["hexrays"] = hexrays_mod
    ns["ida_hexrays"] = hexrays_mod
    ns["image_base"] = image_base
    ns["refresh_va"] = refresh_va
    ns["apply_enum"] = apply_enum
    ns["resolve_enum"] = ida_mutate.resolve_enum_for_format
    ns["ensure_standard_tils"] = ida_mutate.ensure_standard_tils

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    ok = True
    err_msg = ""
    try:
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            exec(compile(script, "<artex_idapython>", "exec"), ns, ns)
    except Exception:
        ok = False
        err_msg = traceback.format_exc()

    saved = False
    save_err = ""
    refreshed_symbols = []
    if mutate and ok:
        try:
            ida_auto.auto_wait()
        except Exception:
            pass
        # Detect newly created or renamed/retyped functions automatically.
        ida_name = ida_modules["ida_name"]
        idc = ida_modules["idc"]
        for fea in ida_modules["idautils"].Functions():
            ifea = int(fea)
            cur = (ida_name.get_ea_name(fea) or "", idc.get_type(fea) or "")
            if ifea not in before_meta or before_meta[ifea] != cur:
                refresh_set.add(ifea)
        if save_i64_path:
            try:
                save_dir = os.path.dirname(save_i64_path)
                if save_dir and not os.path.exists(save_dir):
                    os.makedirs(save_dir, exist_ok=True)
                try:
                    ida_loader.flush_buffers()
                except Exception:
                    pass
                save_flags = getattr(ida_loader, "DBFL_TEMP", 0) | getattr(ida_loader, "DBFL_COMP", 0)
                saved = bool(ida_loader.save_database(save_i64_path, save_flags))
                if not saved:
                    save_err = "ida_loader.save_database returned False"
            except Exception as exc:
                save_err = str(exc)
        # Cap auto-refreshed symbols to 60 to keep response bounded.
        for fea in sorted(refresh_set)[:60]:
            snap = ida_mutate.export_func_snapshot(fea, image_base, hexrays_mod)
            if snap is not None:
                refreshed_symbols.append(snap)

    return {
        "ok": ok,
        "error": _truncate(err_msg, 16384),
        "stdout": _truncate(out_buf.getvalue()),
        "stderr": _truncate(err_buf.getvalue()),
        "saved": saved,
        "save_error": save_err,
        "symbols": refreshed_symbols,
        "refreshed_count": len(refreshed_symbols),
        "elapsed_ms": int((time.perf_counter() - t0) * 1000),
    }


def main():
    if len(sys.argv) < 2:
        _send({"ready": False, "error": "Usage: ida_session_worker.py <session_i64_path>"})
        sys.exit(1)

    i64_path = sys.argv[1]
    t0 = time.perf_counter()
    try:
        import idapro
        idapro.enable_console_messages(False)
        rc = idapro.open_database(i64_path, False)
        if rc != 0:
            _send({"ready": False, "error": "idapro.open_database failed with rc=%s" % rc})
            sys.exit(1)

        import ida_auto
        import ida_bytes
        import ida_funcs
        import ida_kernwin
        import ida_lines
        import ida_loader
        import ida_nalt
        import ida_name
        import ida_offset
        import ida_pro
        import ida_segment
        import ida_typeinf
        import ida_ua
        import idaapi
        import idautils
        import idc

        # Import sibling ida_mutate.py so apply_ops_batch/enum logic has a single source of truth.
        script_dir = os.path.dirname(os.path.abspath(__file__))
        if script_dir not in sys.path:
            sys.path.insert(0, script_dir)
        import ida_mutate

        ida_auto.auto_wait()
        hexrays_mod = ida_mutate.init_hexrays()
        image_base = int(ida_nalt.get_imagebase() or 0)
        ida_version = ""
        try:
            ida_version = str(ida_kernwin.get_kernel_version() or "")
        except Exception:
            pass
        func_count = sum(1 for _ in idautils.Functions())

        ida_modules = {
            "ida_auto": ida_auto,
            "ida_bytes": ida_bytes,
            "ida_funcs": ida_funcs,
            "ida_kernwin": ida_kernwin,
            "ida_lines": ida_lines,
            "ida_loader": ida_loader,
            "ida_nalt": ida_nalt,
            "ida_name": ida_name,
            "ida_offset": ida_offset,
            "ida_pro": ida_pro,
            "ida_segment": ida_segment,
            "ida_typeinf": ida_typeinf,
            "ida_ua": ida_ua,
            "idaapi": idaapi,
            "idautils": idautils,
            "idc": idc,
        }

        _send({
            "ready": True,
            "ida_version": ida_version,
            "hexrays": hexrays_mod is not None,
            "image_base": image_base,
            "func_count": func_count,
            "startup_ms": int((time.perf_counter() - t0) * 1000),
        })
    except Exception as exc:
        _send({"ready": False, "error": "%s\n%s" % (exc, traceback.format_exc())})
        sys.exit(1)

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except Exception as exc:
                _send({"ok": False, "error": "invalid request json: %s" % exc})
                continue

            cmd = str(req.get("cmd", "")).strip().lower()
            if cmd == "ping":
                _send({
                    "ok": True,
                    "ida_version": ida_version,
                    "hexrays": hexrays_mod is not None,
                    "image_base": image_base,
                    "func_count": sum(1 for _ in idautils.Functions()),
                })
            elif cmd == "close":
                _send({"ok": True})
                break
            elif cmd == "apply_ops":
                t_op = time.perf_counter()
                try:
                    ops = req.get("ops") or []
                    save_path = str(req.get("save_i64_path", "") or "")
                    res = ida_mutate.apply_ops_batch(ops, hexrays_mod, image_base, save_path, keep_open=True)
                    res["ok"] = True
                    res["elapsed_ms"] = int((time.perf_counter() - t_op) * 1000)
                    _send(res)
                except Exception as exc:
                    _send({"ok": False, "saved": False, "save_error": str(exc), "error": traceback.format_exc()})
            elif cmd == "hydrate":
                try:
                    res = _handle_hydrate(
                        req, image_base, hexrays_mod,
                        ida_funcs, ida_name, ida_segment, ida_bytes, ida_lines,
                        idautils, idc, ida_kernwin, ida_mutate,
                    )
                    _send(res)
                except Exception as exc:
                    _send({"ok": False, "error": "%s\n%s" % (exc, traceback.format_exc())})
            elif cmd == "exec_script":
                try:
                    res = _handle_exec_script(req, image_base, hexrays_mod, ida_modules, ida_mutate)
                    _send(res)
                except Exception as exc:
                    _send({"ok": False, "error": "%s\n%s" % (exc, traceback.format_exc())})
            else:
                _send({"ok": False, "error": "unknown cmd: %s" % cmd})
    finally:
        try:
            idapro.close_database(False)
        except Exception:
            pass


if __name__ == "__main__":
    main()
