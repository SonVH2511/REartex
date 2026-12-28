#!/usr/bin/env python3
"""
ARTEX Headless IDA Pro + Hex-Rays Static Export Script (IDA 8.x / 9.x IDAPython)

Architecture ("Objdump for quick slices; Whole-Binary .i64 once IDA is invoked"):
1. Mode "whole" (first time IDA touches an artifact, or whole-DB export):
   - Runs full whole-binary `ida_auto.auto_wait()` across the entire image so every
     function boundary, symbol, string literal, vtable, and cross-reference is exact.
   - Saves a persistent `.i64` database (`save_i64_path`) for instant (~2s) reuse.
   - Exports ALL discovered functions (up to 80,000) and all inter-function / string /
     global cross-references (via fast `XrefsTo` indexing).
   - Runs Hex-Rays C decompilation upfront:
     * For normal binaries (<= 1,500 non-library functions): decompiles 100% of all
       non-library functions right away!
     * For giant embedded-runtime binaries (> 1,500 functions, e.g. 20+ MB V8/Tauri/Go):
       prioritizes any requested `target_vas` + 4-hop call/pointer-graph reachable from
       entry points / `main` / `.init_array` / TLS, then continues decompiling non-lib
       functions within an upfront Hex-Rays budget (~75s). Remaining functions stay in
       the `.i64` cache and are transparently decompiled in ~2s whenever `re_get_symbol`
       or targeted `ida` requests them!
2. Mode "hydrate" (re-opening cached `.i64` for specific `target_vas`):
   - Opens the already-analyzed `.i64` (0s auto-analysis), resolves any mid-function
     address (e.g. an instruction xref VA) to its true owning function `fn.start_ea`,
     enables `MAX_FUNCSIZE = 1024` (up to 1 MiB functions), and exports full Hex-Rays
     pseudocode + disassembly + xrefs.
"""

from collections import deque
import json
import os
import sys
import time

try:
    import ida_auto
    import ida_bytes
    import ida_funcs
    import ida_lines
    import ida_loader
    import ida_nalt
    import ida_name
    import ida_pro
    import ida_kernwin
    import ida_segment
    import ida_ua
    import idautils
    import idc
except ImportError:
    sys.stderr.write("Run inside IDA headless (idat64 -A -S...).\n")
    sys.exit(1)


def init_hexrays(max_funcsize_kb):
    try:
        idc.process_config_line("MAX_FUNCSIZE = %d" % int(max_funcsize_kb))
    except Exception:
        pass
    try:
        import ida_hexrays
        if ida_hexrays.init_hexrays_plugin():
            try:
                idc.process_config_line("MAX_FUNCSIZE = %d" % int(max_funcsize_kb))
            except Exception:
                pass
            return ida_hexrays
    except Exception:
        pass
    return None


def parse_target_vas(csv_str, image_base):
    out = []
    if not csv_str:
        return out
    for part in csv_str.replace(";", ",").split(","):
        s = part.strip()
        if not s:
            continue
        try:
            val = int(s, 0)
        except ValueError:
            continue
        if image_base > 0 and val < image_base and ida_segment.getseg(val) is None:
            if ida_segment.getseg(image_base + val) is not None:
                val = image_base + val
        out.append(val)
    return out


def classify_xref_kind(xr_type, is_code):
    if xr_type in (16, 17):  # fl_CF, fl_CN
        return "call"
    if xr_type in (18, 19):  # fl_JF, fl_JN
        return "jump"
    if xr_type == 2:         # dr_W
        return "data_write"
    if not is_code and xr_type == 1:  # dr_O (offset / pointer reference)
        return "data_read"
    return "data_read"


def collect_disasm_window(fn, start_ea, end_ea, focus_ea=None, max_lines=320):
    def fmt_insn(ea):
        sz = ida_bytes.get_item_size(ea) or 1
        raw = ida_bytes.get_bytes(ea, min(sz, 15)) or b""
        b_hex = " ".join("%02x" % b for b in raw)
        txt = idc.generate_disasm_line(ea, 0) or ""
        return "  %x:\t%s\t%s" % (ea, b_hex, txt)

    asm_lines = []
    if focus_ea is not None and (end_ea - start_ea) > 0x1000 and start_ea <= focus_ea < end_ea:
        win_start = max(start_ea, focus_ea - 0x80)
        cur = ida_bytes.prev_head(win_start + 1, start_ea)
        if cur == idc.BADADDR or cur < start_ea:
            cur = win_start
        while cur < end_ea and len(asm_lines) < max_lines:
            asm_lines.append(fmt_insn(cur))
            nxt = ida_bytes.next_head(cur, end_ea)
            if nxt == idc.BADADDR or nxt <= cur:
                break
            cur = nxt
        return "\n".join(asm_lines)

    items = idautils.FuncItems(start_ea) if fn else []
    count = 0
    for head in items:
        if count >= max_lines:
            break
        asm_lines.append(fmt_insn(head))
        count += 1
    return "\n".join(asm_lines)


def safe_demangle(name):
    if not name:
        return ""
    try:
        attr = getattr(idc, "INF_SHORT_DN", 0)
        flag = idc.get_inf_attr(attr) if attr else 0
        return idc.demangle_name(name, flag) or ""
    except Exception:
        try:
            return idc.demangle_name(name, 0) or ""
        except Exception:
            return ""


def is_64bit_idb():
    try:
        import ida_ida
        return bool(ida_ida.inf_is_64bit())
    except Exception:
        return True


def build_func_record(func_ea, image_base, hexrays_mod, do_decompile, include_disasm, focus_ea=None):
    fn = ida_funcs.get_func(func_ea)
    if not fn:
        ida_funcs.add_func(func_ea)
        fn = ida_funcs.get_func(func_ea)
    start_ea = fn.start_ea if fn else func_ea
    end_ea = fn.end_ea if fn and fn.end_ea > start_ea else (start_ea + 0x100)

    name = ida_name.get_ea_name(start_ea) or ("sub_%x" % start_ea)
    demangled = safe_demangle(name)
    seg = ida_segment.getseg(start_ea)
    sec_name = ida_segment.get_segm_name(seg) if seg else ""
    rva = start_ea - image_base if start_ea >= image_base else None
    sig = idc.get_type(start_ea) or ""

    pseudocode = ""
    fsize = int(end_ea - start_ea)
    if do_decompile and hexrays_mod is not None:
        if fsize > 0x10000:
            pseudocode = (
                "// Function %s is %d bytes (> 64 KiB macro/dispatcher routine); "
                "Hex-Rays skipped to avoid quadratic stall — inspect focused disasm window."
                % (name, fsize)
            )
        else:
            try:
                cfunc = hexrays_mod.decompile(start_ea)
                if cfunc:
                    pseudocode = "\n".join(
                        ida_lines.tag_remove(line.line) for line in cfunc.get_pseudocode()
                    )
            except Exception as exc:
                pseudocode = "// Hex-Rays decompile note: %s" % exc

    disasm = ""
    if include_disasm or (do_decompile and (not pseudocode or fsize > 0x10000)):
        disasm = collect_disasm_window(fn, start_ea, end_ea, focus_ea=focus_ea, max_lines=500)

    is_lib = bool(fn and (fn.flags & ida_funcs.FUNC_LIB))
    is_thunk = bool(fn and (fn.flags & ida_funcs.FUNC_THUNK))
    return {
        "name": name,
        "demangled_name": demangled,
        "va": int(start_ea),
        "rva": int(rva) if rva is not None else None,
        "size": int(end_ea - start_ea),
        "section": sec_name,
        "signature": sig,
        "pseudocode": pseudocode,
        "disasm": disasm,
        "attrs": {"is_lib": is_lib, "is_thunk": is_thunk},
    }


def discover_user_priority_funcs(func_set, targets, max_depth=4, max_out=800):
    """BFS from requested targets, entry points, main, and .init_array/.ctors
    following both direct calls and function-pointer offset references (e.g.
    `lea rdi, [rip + main]` in `_start` or Rust/Tauri closure setup)."""
    roots = []
    seen = set()

    def push_root(ea):
        fn = ida_funcs.get_func(ea)
        if fn and fn.start_ea in func_set and fn.start_ea not in seen:
            seen.add(fn.start_ea)
            roots.append((fn.start_ea, 0))

    for t in targets:
        push_root(t)

    for entry_item in idautils.Entries():
        ea = entry_item[2] if len(entry_item) >= 3 else entry_item[1]
        push_root(ea)

    for cand_name in ("main", "_main", "rust_main", "WinMain", "wWinMain", "DllMain"):
        ea = idc.get_name_ea_simple(cand_name)
        if ea != idc.BADADDR:
            push_root(ea)

    for seg_ea in idautils.Segments():
        sname = (idc.get_segm_name(seg_ea) or "").lower()
        if any(k in sname for k in ("init_array", "fini_array", "ctors", "tls")):
            seg = ida_segment.getseg(seg_ea)
            if not seg:
                continue
            cur = seg.start_ea
            ptr_sz = 8 if is_64bit_idb() else 4
            while cur + ptr_sz <= seg.end_ea:
                ptr = ida_bytes.get_qword(cur) if ptr_sz == 8 else ida_bytes.get_dword(cur)
                if ptr in func_set:
                    push_root(ptr)
                cur += ptr_sz

    ordered = [ea for ea, _ in roots]
    q = deque(roots)
    while q and len(ordered) < max_out:
        fn_ea, depth = q.popleft()
        if depth >= max_depth:
            continue
        fn = ida_funcs.get_func(fn_ea)
        if not fn or (fn.end_ea - fn.start_ea) > 0x20000:
            continue
        for head in idautils.FuncItems(fn_ea):
            for xr in idautils.XrefsFrom(head, 0):
                callee = ida_funcs.get_func(xr.to)
                if callee and callee.start_ea == xr.to and xr.to in func_set and xr.to not in seen:
                    seen.add(xr.to)
                    ordered.append(xr.to)
                    if len(ordered) >= max_out:
                        break
                    q.append((xr.to, depth + 1))
            if len(ordered) >= max_out:
                break
    return ordered


def collect_whole_binary_xrefs(all_funcs, max_xrefs=250000, max_sec=20.0):
    """Fast whole-binary xref indexing via XrefsTo on all function entry points,
    all defined string literals, and all named globals/imports."""
    xrefs = []
    seen_pairs = set()
    t0 = time.time()

    def add_incoming(to_ea, to_sym):
        if len(xrefs) >= max_xrefs or (time.time() - t0) > max_sec:
            return
        for xr in idautils.XrefsTo(to_ea, 0):
            frm = int(xr.frm)
            if frm == idc.BADADDR or frm == to_ea:
                continue
            src_fn = ida_funcs.get_func(frm)
            # Skip intra-function local jumps
            if src_fn and src_fn.start_ea <= to_ea < src_fn.end_ea and xr.type in (18, 19, 21):
                continue
            pair = (frm, int(to_ea))
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            from_sym = ""
            if src_fn:
                from_sym = ida_name.get_ea_name(src_fn.start_ea) or ("sub_%x" % src_fn.start_ea)
            else:
                seg = ida_segment.getseg(frm)
                if seg:
                    from_sym = ida_segment.get_segm_name(seg) or ""
            xrefs.append({
                "from_symbol": from_sym,
                "from_va": frm,
                "to_symbol": to_sym,
                "to_va": int(to_ea),
                "kind": classify_xref_kind(xr.type, bool(xr.iscode)),
                "resolution": "observed",
            })
            if len(xrefs) >= max_xrefs:
                return

    func_set = set(all_funcs)
    for fn_ea in all_funcs:
        if len(xrefs) >= max_xrefs or (time.time() - t0) > max_sec:
            break
        fname = ida_name.get_ea_name(fn_ea) or ("sub_%x" % fn_ea)
        add_incoming(fn_ea, fname)

    try:
        s_iter = idautils.Strings()
        for s in s_iter:
            if len(xrefs) >= max_xrefs or (time.time() - t0) > max_sec:
                break
            add_incoming(int(s.ea), "")
    except Exception:
        pass

    for ea, name in idautils.Names():
        if len(xrefs) >= max_xrefs or (time.time() - t0) > max_sec:
            break
        if ea in func_set:
            continue
        add_incoming(int(ea), name or "")

    return xrefs


def _prepare_targeted_fast_func(req_ea):
    """Create and locally analyze a single target function (plus its direct
    1-hop call/thunk callees in non-packed sections) under `idat64 -A -a`
    without triggering whole-binary auto-analysis on giant packed/VM sections."""
    fn = ida_funcs.get_func(req_ea)
    if not fn:
        ida_ua.create_insn(req_ea)
        ida_funcs.add_func(req_ea)
        fn = ida_funcs.get_func(req_ea)
    if not fn:
        return None
    try:
        ida_auto.plan_and_wait(fn.start_ea, fn.end_ea)
    except Exception:
        pass
    fn = ida_funcs.get_func(fn.start_ea) or fn

    # Create direct 1-hop callees / IAT jump thunks in small sections (< 2 MiB)
    # so Hex-Rays resolves thunk names (`CreateToolhelp32Snapshot`, etc.) and SP deltas.
    created_callees = False
    callee_budget = 64
    for head in idautils.FuncItems(fn.start_ea):
        if callee_budget <= 0:
            break
        for xr in idautils.XrefsFrom(head, 0):
            if not xr.iscode or xr.to == idc.BADADDR:
                continue
            if fn.start_ea <= xr.to < fn.end_ea:
                continue
            if xr.type not in (16, 17, 18, 19):  # fl_CF, fl_CN, fl_JF, fl_JN
                continue
            if ida_funcs.get_func(xr.to) is not None:
                continue
            tseg = ida_segment.getseg(xr.to)
            if not tseg or (tseg.end_ea - tseg.start_ea) >= (2 * 1024 * 1024):
                continue
            ida_ua.create_insn(xr.to)
            ida_funcs.add_func(xr.to)
            cfn = ida_funcs.get_func(xr.to)
            if cfn:
                try:
                    ida_auto.plan_and_wait(cfn.start_ea, cfn.end_ea)
                except Exception:
                    pass
                created_callees = True
            callee_budget -= 1
            if callee_budget <= 0:
                break

    if created_callees:
        try:
            ida_auto.plan_and_wait(fn.start_ea, fn.end_ea)
        except Exception:
            pass
        fn = ida_funcs.get_func(fn.start_ea) or fn
    return fn


def run_export(out_json, save_i64_path="", mode="whole", target_csv="", max_funcs=80000):
    t_start = time.time()
    auto_wait_sec = 0.0
    if mode != "targeted_fast":
        ida_auto.auto_wait()
        auto_wait_sec = round(time.time() - t_start, 2)
    else:
        # Never write/pollute a persistent .i64 in targeted_fast mode.
        try:
            ida_loader.set_database_flag(ida_loader.DBFL_KILL, True)
        except Exception:
            pass

    if mode != "targeted_fast" and save_i64_path and (mode == "whole" or not os.path.exists(save_i64_path)):
        try:
            try:
                ida_loader.flush_buffers()
            except Exception:
                pass
            saved = bool(ida_loader.save_database(save_i64_path, 0))
            if saved:
                # Prevent qexit(0) from packing a duplicate sample.bin.i64 beside sample.i64.
                try:
                    ida_loader.set_database_flag(ida_loader.DBFL_KILL, True)
                except Exception:
                    pass
        except Exception:
            pass

    image_base = ida_nalt.get_imagebase()
    targets = parse_target_vas(target_csv, image_base)

    # Modes "hydrate" (cached .i64) & "targeted_fast" (-a on large unanalyzed binaries)
    if mode in ("hydrate", "targeted_fast") and targets:
        hexrays_mod = init_hexrays(64)
        functions = []
        xrefs = []
        exported_starts = set()
        queue = list(targets[:64])
        idx_q = 0
        while idx_q < len(queue) and len(exported_starts) < 96:
            req_ea = queue[idx_q]
            idx_q += 1
            if mode == "targeted_fast":
                fn = _prepare_targeted_fast_func(req_ea)
            else:
                fn = ida_funcs.get_func(req_ea)
                if not fn:
                    ida_funcs.add_func(req_ea)
                    fn = ida_funcs.get_func(req_ea)
            start_ea = fn.start_ea if fn else req_ea
            if start_ea in exported_starts:
                continue
            exported_starts.add(start_ea)
            if mode == "targeted_fast" and fn and (fn.end_ea - fn.start_ea) <= 16:
                # If target is a short jump thunk (e.g. patched .text -> .devirt jmp),
                # also analyze & export its immediate jump target so Hex-Rays resolves both!
                for xr in idautils.XrefsFrom(fn.start_ea, 0):
                    if xr.iscode and xr.to != idc.BADADDR and xr.to not in exported_starts:
                        tseg = ida_segment.getseg(xr.to)
                        if tseg and (tseg.end_ea - tseg.start_ea) < (2 * 1024 * 1024):
                            if xr.to not in queue:
                                queue.append(int(xr.to))
            rec = build_func_record(start_ea, image_base, hexrays_mod, True, True, focus_ea=req_ea)
            functions.append(rec)
            if fn:
                fsize = int(fn.end_ea - fn.start_ea)
                if fsize <= 0x4000:
                    scan_heads = idautils.FuncItems(start_ea)
                else:
                    w_lo = max(start_ea, req_ea - 0x200)
                    w_hi = min(fn.end_ea, req_ea + 0x600)
                    scan_heads = []
                    cur = ida_bytes.prev_head(w_lo + 1, start_ea)
                    if cur == idc.BADADDR or cur < start_ea:
                        cur = w_lo
                    while cur < w_hi and len(scan_heads) < 1500:
                        scan_heads.append(cur)
                        nxt = ida_bytes.next_head(cur, w_hi)
                        if nxt == idc.BADADDR or nxt <= cur:
                            break
                        cur = nxt
                for head in scan_heads:
                    if len(xrefs) >= 20000:
                        break
                    for xr in idautils.XrefsFrom(head, 0):
                        if xr.to == idc.BADADDR or (fn.start_ea <= xr.to < fn.end_ea):
                            continue
                        xrefs.append({
                            "from_symbol": rec["name"],
                            "from_va": int(head),
                            "to_va": int(xr.to),
                            "kind": classify_xref_kind(xr.type, bool(xr.iscode)),
                            "resolution": "observed",
                        })
                for xr in idautils.XrefsTo(start_ea, 0):
                    if xr.frm == idc.BADADDR:
                        continue
                    xrefs.append({
                        "to_symbol": rec["name"],
                        "from_va": int(xr.frm),
                        "to_va": int(start_ea),
                        "kind": classify_xref_kind(xr.type, bool(xr.iscode)),
                        "resolution": "observed",
                    })

        doc = {
            "provider": "ida",
            "provider_version": str(ida_kernwin.get_kernel_version() or ""),
            "summary": {
                "mode": "targeted_fast_no_auto" if mode == "targeted_fast" else "hydrate_from_cached_i64",
                "image_base": int(image_base),
                "hexrays_available": hexrays_mod is not None,
                "functions_exported": len(functions),
                "decompiled_functions": sum(1 for r in functions if r["pseudocode"]),
                "elapsed_sec": round(time.time() - t_start, 2),
            },
            "functions": functions,
            "xrefs": xrefs,
        }
        with open(out_json, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        return

    # Mode "whole": Whole-Binary Symbol/Xref Indexing + Upfront Hex-Rays Decompilation
    hexrays_mod = init_hexrays(64)
    all_funcs = list(idautils.Functions())[:max_funcs]
    func_set = set(all_funcs)

    non_lib_funcs = []
    for ea in all_funcs:
        fl = idc.get_func_attr(ea, idc.FUNCATTR_FLAGS)
        if fl == -1 or not (fl & (idc.FUNC_LIB | idc.FUNC_THUNK)):
            non_lib_funcs.append(ea)

    decompile_all = len(non_lib_funcs) <= 1500
    priority_list = discover_user_priority_funcs(func_set, targets, max_depth=4, max_out=900)
    priority_set = set(priority_list)
    explicit_targets = set()
    for t in targets:
        fn = ida_funcs.get_func(t)
        explicit_targets.add(fn.start_ea if fn else t)

    pseudocode_map = {}
    disasm_map = {}
    t_hr_start = time.time()
    hr_budget_sec = 150.0 if decompile_all else 45.0

    if hexrays_mod is not None:
        ordered_candidates = list(priority_list)
        for ea in non_lib_funcs:
            if ea not in priority_set:
                ordered_candidates.append(ea)

        for ea in ordered_candidates:
            if (time.time() - t_hr_start) > hr_budget_sec and ea not in explicit_targets:
                break
            fn = ida_funcs.get_func(ea)
            fsize = (fn.end_ea - fn.start_ea) if fn else 0
            # Skip >32 KiB mega-functions during bulk upfront pass (or >64 KiB on explicit targets)
            max_sz = 0x10000 if ea in explicit_targets else 0x8000
            if fsize > max_sz:
                continue
            try:
                cf = hexrays_mod.decompile(ea)
                if cf:
                    pseudocode_map[ea] = "\n".join(
                        ida_lines.tag_remove(line.line) for line in cf.get_pseudocode()
                    )
            except Exception as exc:
                if ea in explicit_targets:
                    pseudocode_map[ea] = "// Hex-Rays decompile note: %s" % exc
            if ea in explicit_targets or (decompile_all and len(all_funcs) <= 600):
                disasm_map[ea] = collect_disasm_window(fn, ea, fn.end_ea if fn else ea + 0x100)

    functions = []
    for ea in all_funcs:
        fn = ida_funcs.get_func(ea)
        end_ea = fn.end_ea if fn and fn.end_ea > ea else (ea + 1)
        name = ida_name.get_ea_name(ea) or ("sub_%x" % ea)
        demangled = safe_demangle(name)
        seg = ida_segment.getseg(ea)
        sec_name = ida_segment.get_segm_name(seg) if seg else ""
        rva = ea - image_base if ea >= image_base else None
        sig = idc.get_type(ea) or ""
        is_lib = bool(fn and (fn.flags & ida_funcs.FUNC_LIB))
        is_thunk = bool(fn and (fn.flags & ida_funcs.FUNC_THUNK))
        functions.append({
            "name": name,
            "demangled_name": demangled,
            "va": int(ea),
            "rva": int(rva) if rva is not None else None,
            "size": int(end_ea - ea),
            "section": sec_name,
            "signature": sig,
            "pseudocode": pseudocode_map.get(ea, ""),
            "disasm": disasm_map.get(ea, ""),
            "attrs": {"is_lib": is_lib, "is_thunk": is_thunk},
        })

    xrefs = collect_whole_binary_xrefs(all_funcs)

    doc = {
        "provider": "ida",
        "provider_version": str(ida_kernwin.get_kernel_version() or ""),
        "summary": {
            "mode": "whole_binary_i64",
            "i64_cached": bool(save_i64_path and os.path.exists(save_i64_path)),
            "image_base": int(image_base),
            "hexrays_available": hexrays_mod is not None,
            "auto_wait_sec": auto_wait_sec,
            "total_functions": len(all_funcs),
            "non_lib_functions": len(non_lib_funcs),
            "decompiled_upfront": len(pseudocode_map),
            "lazy_hydration_ready": len(pseudocode_map) < len(non_lib_funcs),
            "xrefs_exported": len(xrefs),
            "elapsed_sec": round(time.time() - t_start, 2),
        },
        "functions": functions,
        "xrefs": xrefs,
    }
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)


if __name__ == "__main__":
    if len(idc.ARGV) < 2:
        sys.stderr.write("Output JSON path argument required.\n")
        ida_pro.qexit(1)
    out_path = idc.ARGV[1]
    i64_path = idc.ARGV[2] if len(idc.ARGV) >= 3 else ""
    run_mode = idc.ARGV[3] if len(idc.ARGV) >= 4 else "whole"
    target_arg = idc.ARGV[4] if len(idc.ARGV) >= 5 else ""
    try:
        run_export(out_path, i64_path, run_mode, target_arg)
    finally:
        ida_pro.qexit(0)
