#!/usr/bin/env python3
"""
ARTEX Headless IDA Pro + Hex-Rays Interactive IDB Mutator (IDA 8.x / 9.x IDAPython)

Applies a batch of analyst or AI mutations directly onto the persistent `.i64`
database (`sample.i64`), saves the updated `.i64`, and re-exports fresh Hex-Rays
pseudocode + disassembly for every touched function:
  - rename_symbol : ida_name.set_name(ea, new_name)
  - rename_lvar   : ida_hexrays.rename_lvar(func_ea, old_name, new_name)
  - retype_symbol : idc.SetType(ea, c_decl)
  - retype_lvar   : ida_hexrays.modify_user_lvar_info(func_ea, MLI_TYPE, lsi)
  - set_comment   : idc.set_cmt(ea, comment, 1)
  - patch_bytes   : ida_bytes.patch_bytes(ea, raw_bytes) + re-analyze
  - undefine      : ida_bytes.del_items(ea, DELIT_EXPAND, size)
  - make_code     : ida_ua.create_insn(ea) + plan_and_wait
  - make_func     : ida_ua.create_insn(ea) + ida_funcs.add_func(ea)
"""

import json
import os
import sys

try:
    import ida_auto
    import ida_bytes
    import ida_funcs
    import ida_lines
    import ida_loader
    import ida_nalt
    import ida_name
    import ida_offset
    import ida_pro
    import ida_segment
    import ida_typeinf
    import ida_ua
    import idautils
    import idc
except ImportError:
    sys.stderr.write("Run inside IDA headless (idat64 -A -S...).\n")
    sys.exit(1)


def init_hexrays():
    try:
        idc.process_config_line("MAX_FUNCSIZE = 1024")
    except Exception:
        pass
    try:
        import ida_hexrays
        if ida_hexrays.init_hexrays_plugin():
            return ida_hexrays
    except Exception:
        pass
    return None


def parse_hex_bytes(s):
    clean = (s or "").replace("0x", "").replace("\\x", "").replace(",", " ").strip()
    parts = clean.split()
    if len(parts) == 1 and len(parts[0]) >= 2 and len(parts[0]) % 2 == 0:
        return bytes.fromhex(parts[0])
    return bytes(int(p, 16) for p in parts if p)


def collect_disasm(fn, start_ea, max_lines=500):
    lines = []
    items = idautils.FuncItems(start_ea) if fn else []
    count = 0
    for head in items:
        if count >= max_lines:
            break
        sz = ida_bytes.get_item_size(head) or 1
        raw = ida_bytes.get_bytes(head, min(sz, 15)) or b""
        b_hex = " ".join("%02x" % b for b in raw)
        txt = idc.generate_disasm_line(head, 0) or ""
        lines.append("  %x:\t%s\t%s" % (head, b_hex, txt))
        count += 1
    return "\n".join(lines)


def parse_c_type(type_str):
    t = (type_str or "").strip().rstrip(";").strip()
    if not t:
        return None
    tif = ida_typeinf.tinfo_t()
    # Try direct type parse first, then dummy variable declaration (`<type> __artex_var;`)
    candidates = [t + ";", t + " __artex_tmp;"]
    flags = getattr(ida_typeinf, "PT_SIL", 0) | getattr(ida_typeinf, "PT_TYP", 0)
    for cand in candidates:
        try:
            res = ida_typeinf.parse_decl(tif, None, cand, flags)
            if res is not None and not tif.empty():
                return tif
        except Exception:
            pass
    # Fallback: try without PT_TYP (full var decl)
    try:
        res = ida_typeinf.parse_decl(tif, None, t + " __artex_tmp;", getattr(ida_typeinf, "PT_SIL", 0))
        if res is not None and not tif.empty():
            return tif
    except Exception:
        pass
    return None


def apply_retype_lvar(hexrays_mod, func_ea, var_name, type_str):
    if hexrays_mod is None:
        return False, "Hex-Rays plugin unavailable"
    tif = parse_c_type(type_str)
    if tif is None:
        return False, "Failed to parse C type: %s" % type_str
    cfunc = hexrays_mod.decompile(func_ea)
    if not cfunc:
        return False, "Decompilation failed for 0x%x" % func_ea
    target = None
    for lv in cfunc.get_lvars():
        if lv.name == var_name:
            target = lv
            break
    if target is None:
        return False, "Local variable '%s' not found in 0x%x" % (var_name, func_ea)
    lsi = hexrays_mod.lvar_saved_info_t()
    lsi.ll = target
    lsi.type = tif
    ok = hexrays_mod.modify_user_lvar_info(func_ea, hexrays_mod.MLI_TYPE, lsi)
    if ok:
        try:
            hexrays_mod.mark_cfunc_dirty(func_ea)
        except Exception:
            pass
        return True, ""
    return False, "modify_user_lvar_info returned False"


def export_func_snapshot(func_ea, image_base, hexrays_mod):
    fn = ida_funcs.get_func(func_ea)
    if not fn:
        return None
    start_ea = fn.start_ea
    end_ea = fn.end_ea if fn.end_ea > start_ea else start_ea + 0x40
    name = ida_name.get_ea_name(start_ea) or ("sub_%X" % start_ea)
    seg = ida_segment.getseg(start_ea)
    sec_name = ida_segment.get_segm_name(seg) if seg else ""
    rva = start_ea - image_base if start_ea >= image_base else None
    sig = idc.get_type(start_ea) or ""
    fsize = int(end_ea - start_ea)

    pseudocode = ""
    if hexrays_mod is not None and fsize <= 0x10000:
        try:
            hexrays_mod.mark_cfunc_dirty(start_ea)
        except Exception:
            pass
        try:
            cfunc = hexrays_mod.decompile(start_ea)
            if cfunc:
                pseudocode = "\n".join(
                    ida_lines.tag_remove(line.line) for line in cfunc.get_pseudocode()
                )
        except Exception as exc:
            pseudocode = "// Hex-Rays decompile note: %s" % exc

    disasm = collect_disasm(fn, start_ea, max_lines=500)
    return {
        "kind": "function",
        "name": name,
        "section": sec_name,
        "va": int(start_ea),
        "rva": int(rva) if rva is not None else None,
        "size": fsize,
        "signature": sig,
        "pseudocode": pseudocode,
        "disasm": disasm,
        "source": "ida",
    }


def main():
    args = list(idc.ARGV) if hasattr(idc, "ARGV") else sys.argv
    if len(args) < 4:
        sys.stderr.write("Usage: ida_mutate.py <ops_json> <out_json> <save_i64_path>\n")
        ida_pro.qexit(1)

    ops_path = args[1]
    out_path = args[2]
    save_i64_path = args[3]

    ida_auto.auto_wait()
    hexrays_mod = init_hexrays()
    image_base = int(ida_nalt.get_imagebase() or 0)

    with open(ops_path, "r", encoding="utf-8") as f:
        ops = json.load(f)

    results = []
    touched_funcs = set()

    def track_func(ea, explicit_func_va=None):
        cand = explicit_func_va if explicit_func_va else ea
        fn = ida_funcs.get_func(cand)
        if fn:
            touched_funcs.add(int(fn.start_ea))

    for op in ops:
        kind = str(op.get("op_kind", "")).strip()
        ea = int(op.get("va", 0))
        func_va = int(op.get("func_va") or 0) or None
        target_name = str(op.get("target_name", "") or "").strip()
        new_val = str(op.get("new_value", "") or "")
        patched_hex = str(op.get("patched_bytes", "") or "").strip()
        byte_len = int(op.get("byte_len") or 1)

        res = {"id": op.get("id", 0), "op_kind": kind, "va": ea, "ok": False, "error": "", "original_bytes": ""}
        try:
            if kind == "rename_symbol":
                fn = ida_funcs.get_func(ea)
                target_ea = fn.start_ea if (fn and func_va == fn.start_ea and ea == fn.start_ea) else ea
                flags = ida_name.SN_NOWARN | ida_name.SN_FORCE
                ok = bool(ida_name.set_name(target_ea, new_val.strip(), flags))
                res["ok"] = ok
                if not ok:
                    res["error"] = "set_name rejected '%s' at 0x%x" % (new_val, target_ea)
                track_func(target_ea, func_va)

            elif kind == "rename_lvar":
                if hexrays_mod is None:
                    res["error"] = "Hex-Rays unavailable"
                else:
                    fn = ida_funcs.get_func(func_va or ea)
                    if not fn:
                        res["error"] = "No function at 0x%x" % (func_va or ea)
                    else:
                        ok = bool(hexrays_mod.rename_lvar(fn.start_ea, target_name, new_val.strip()))
                        res["ok"] = ok
                        if not ok:
                            res["error"] = "rename_lvar('%s' -> '%s') failed" % (target_name, new_val)
                        else:
                            try:
                                hexrays_mod.mark_cfunc_dirty(fn.start_ea)
                            except Exception:
                                pass
                        touched_funcs.add(int(fn.start_ea))

            elif kind == "retype_lvar":
                fn = ida_funcs.get_func(func_va or ea)
                if not fn:
                    res["error"] = "No function at 0x%x" % (func_va or ea)
                else:
                    ok, err = apply_retype_lvar(hexrays_mod, fn.start_ea, target_name, new_val)
                    res["ok"] = ok
                    res["error"] = err
                    touched_funcs.add(int(fn.start_ea))

            elif kind == "retype_symbol":
                decl = new_val.strip()
                if decl and not decl.endswith(";"):
                    decl_semi = decl + ";"
                else:
                    decl_semi = decl
                ok = bool(idc.SetType(ea, decl_semi)) or bool(idc.SetType(ea, decl.rstrip(";")))
                res["ok"] = ok
                if not ok:
                    res["error"] = "SetType failed for '%s' at 0x%x" % (new_val, ea)
                track_func(ea, func_va)

            elif kind == "set_comment":
                ok = bool(idc.set_cmt(ea, new_val, 1))
                res["ok"] = ok
                track_func(ea, func_va)

            elif kind == "patch_bytes":
                raw = parse_hex_bytes(patched_hex)
                if not raw:
                    res["error"] = "Empty hex bytes"
                else:
                    orig = ida_bytes.get_bytes(ea, len(raw)) or b""
                    res["original_bytes"] = " ".join("%02X" % b for b in orig)
                    ida_bytes.patch_bytes(ea, raw)
                    ida_auto.plan_and_wait(ea, ea + len(raw))
                    # Re-create instruction if inside executable segment
                    seg = ida_segment.getseg(ea)
                    if seg and (seg.perm & ida_segment.SEGPERM_EXEC):
                        cur = ea
                        while cur < ea + len(raw):
                            sz = ida_ua.create_insn(cur)
                            if sz <= 0:
                                break
                            cur += sz
                        ida_auto.plan_and_wait(ea, ea + len(raw))
                    res["ok"] = True
                    track_func(ea, func_va)

            elif kind == "undefine":
                sz = max(1, min(byte_len, 4096))
                orig = ida_bytes.get_bytes(ea, min(sz, 64)) or b""
                res["original_bytes"] = " ".join("%02X" % b for b in orig)
                ida_bytes.del_items(ea, ida_bytes.DELIT_EXPAND, sz)
                res["ok"] = True
                track_func(ea, func_va)

            elif kind == "make_code":
                insn_sz = ida_ua.create_insn(ea)
                if insn_sz > 0:
                    ida_auto.plan_and_wait(ea, ea + max(insn_sz, 0x40))
                    res["ok"] = True
                else:
                    res["error"] = "create_insn failed at 0x%x" % ea
                track_func(ea, func_va)

            elif kind == "make_func":
                ida_ua.create_insn(ea)
                ok = bool(ida_funcs.add_func(ea))
                ida_auto.auto_wait()
                fn = ida_funcs.get_func(ea)
                res["ok"] = ok or (fn is not None)
                if fn:
                    touched_funcs.add(int(fn.start_ea))
                elif not ok:
                    res["error"] = "add_func failed at 0x%x" % ea

            elif kind == "make_data":
                nv = new_val.strip().lower()
                sz = {"db": 1, "dw": 2, "dd": 4, "dq": 8}.get(nv, byte_len if byte_len in (1, 2, 4, 8) else 1)
                ida_bytes.del_items(ea, ida_bytes.DELIT_EXPAND, sz)
                if sz == 2:
                    ok = bool(ida_bytes.create_word(ea, 2))
                elif sz == 4:
                    ok = bool(ida_bytes.create_dword(ea, 4))
                elif sz == 8:
                    ok = bool(ida_bytes.create_qword(ea, 8))
                else:
                    ok = bool(ida_bytes.create_byte(ea, 1))
                res["ok"] = ok
                if not ok:
                    res["error"] = "make_data(size=%d) failed at 0x%x" % (sz, ea)
                track_func(ea, func_va)

            elif kind == "make_offset":
                sz = byte_len if byte_len in (4, 8) else 8
                ida_bytes.del_items(ea, ida_bytes.DELIT_EXPAND, sz)
                ok = bool(ida_bytes.create_dword(ea, 4) if sz == 4 else ida_bytes.create_qword(ea, 8))
                if ok and new_val.strip().lower() != "scalar":
                    ida_offset.op_plain_offset(ea, 0, 0)
                res["ok"] = ok
                if not ok:
                    res["error"] = "make_offset(size=%d) failed at 0x%x" % (sz, ea)
                track_func(ea, func_va)

            elif kind == "make_string":
                sl = byte_len if byte_len > 0 else 0
                ok = bool(ida_bytes.create_strlit(ea, sl, ida_nalt.STRTYPE_C))
                res["ok"] = ok
                if not ok:
                    res["error"] = "create_strlit failed at 0x%x" % ea
                track_func(ea, func_va)

            else:
                res["error"] = "Unsupported op_kind: %s" % kind
        except Exception as exc:
            res["error"] = str(exc)

        results.append(res)

    ida_auto.auto_wait()

    # Persist changes directly into sample.i64!
    save_ok = False
    save_err = ""
    try:
        save_dir = os.path.dirname(save_i64_path)
        if save_dir and not os.path.exists(save_dir):
            os.makedirs(save_dir, exist_ok=True)
        save_ok = bool(ida_loader.save_database(save_i64_path, 0))
    except Exception as exc:
        save_err = str(exc)

    refreshed_symbols = []
    for fea in sorted(touched_funcs):
        snap = export_func_snapshot(fea, image_base, hexrays_mod)
        if snap is not None:
            refreshed_symbols.append(snap)

    payload = {
        "saved": save_ok,
        "save_error": save_err,
        "results": results,
        "symbols": refreshed_symbols,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f)

    ida_pro.qexit(0)


if __name__ == "__main__":
    main()
