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


_STANDARD_TILS_LOADED = False


def ensure_standard_tils():
    """Lazily attach standard Windows/POSIX TILs (e.g. ntapi) so PEXCEPTION_POINTERS,
    PEB, CONTEXT, and MACRO_STATUS/MACRO_PAGE symbolic constants resolve cleanly."""
    global _STANDARD_TILS_LOADED
    if _STANDARD_TILS_LOADED:
        return
    _STANDARD_TILS_LOADED = True
    try:
        idati = ida_typeinf.get_idati() if hasattr(ida_typeinf, "get_idati") else None
        existing = set()
        if idati is not None and hasattr(idati, "nbases"):
            for i in range(idati.nbases):
                try:
                    existing.add((idati.base(i).name or "").lower())
                except Exception:
                    pass
        add_til = getattr(ida_typeinf, "add_til", None)
        flags = getattr(ida_typeinf, "ADDTIL_DEFAULT", 0)
        if add_til is not None:
            for til_name in ("ntapi", "mssdk_win7", "mssdk_win10"):
                if til_name not in existing:
                    try:
                        add_til(til_name, flags)
                    except Exception:
                        pass
    except Exception:
        pass


def _ensure_local_enum(idati, tif, ename):
    bad = getattr(idc, "BADADDR", (1 << 64) - 1)
    tid = ida_typeinf.get_named_type_tid(ename) if hasattr(ida_typeinf, "get_named_type_tid") else bad
    if tid != bad:
        return tid
    try:
        etd = ida_typeinf.enum_type_data_t()
        if tif.get_enum_details(etd):
            local_tif = ida_typeinf.tinfo_t()
            local_tif.create_enum(etd)
            local_tif.set_named_type(idati, ename, getattr(ida_typeinf, "NTF_REPLACE", 0))
            tid = ida_typeinf.get_named_type_tid(ename)
            if tid != bad:
                return tid
    except Exception:
        pass
    try:
        tif.set_named_type(idati, ename, getattr(ida_typeinf, "NTF_REPLACE", 0))
        tid = ida_typeinf.get_named_type_tid(ename)
        if tid != bad:
            return tid
    except Exception:
        pass
    return bad


def resolve_enum_for_format(spec):
    """Resolve an IDA `M`-key symbolic constant spec (either an enum type name like
    `MACRO_STATUS` / `NTSTATUS_VEH`, or an enum member name like `STATUS_ACCESS_VIOLATION`
    / `PAGE_EXECUTE_READWRITE`) and materialize it into local idati if needed."""
    name = (spec or "").strip()
    if not name:
        return None, None, "Empty enum name"
    ensure_standard_tils()
    idati = ida_typeinf.get_idati() if hasattr(ida_typeinf, "get_idati") else None
    if idati is None:
        return None, None, "Local type library (idati) unavailable"

    # 1. Exact enum type name in idati or any base TIL.
    tils = [idati]
    if hasattr(idati, "nbases"):
        for i in range(idati.nbases):
            try:
                tils.append(idati.base(i))
            except Exception:
                pass

    for ti in tils:
        tif = ida_typeinf.tinfo_t()
        if tif.get_named_type(ti, name) and tif.is_enum():
            tid = _ensure_local_enum(idati, tif, name)
            return name, tid, ""

    # 2. Symbolic constant member name (e.g. STATUS_ACCESS_VIOLATION -> MACRO_STATUS).
    get_by_edm = getattr(ida_typeinf, "get_tinfo_by_edm_name", None)
    if get_by_edm is not None:
        for ti in tils:
            etif = ida_typeinf.tinfo_t()
            try:
                idx = get_by_edm(etif, ti, name)
            except Exception:
                idx = -1
            if isinstance(idx, int) and idx >= 0 and not etif.empty() and etif.is_enum():
                enm = etif.get_type_name()
                if enm:
                    tid = _ensure_local_enum(idati, etif, enm)
                    return enm, tid, ""

    # 3. Prefix heuristic: e.g. STATUS_FOO -> MACRO_STATUS
    if "_" in name:
        cand = "MACRO_" + name.split("_", 1)[0]
        for ti in tils:
            tif = ida_typeinf.tinfo_t()
            if tif.get_named_type(ti, cand) and tif.is_enum():
                tid = _ensure_local_enum(idati, tif, cand)
                return cand, tid, ""

    return None, None, "Enum or symbolic constant '%s' not found in local types or standard TILs (define it with define_type first if custom)" % name


def parse_c_type(type_str):
    t = (type_str or "").strip().rstrip(";").strip()
    if not t:
        return None
    tif = ida_typeinf.tinfo_t()
    # Try direct type parse first, then dummy variable declaration (`<type> __artex_var;`)
    candidates = [t + ";", t + " __artex_tmp;"]
    flags = getattr(ida_typeinf, "PT_SIL", 0) | getattr(ida_typeinf, "PT_TYP", 0)
    idati = ida_typeinf.get_idati() if hasattr(ida_typeinf, "get_idati") else None
    for attempt in range(2):
        for cand in candidates:
            try:
                res = ida_typeinf.parse_decl(tif, idati, cand, flags)
                if res is not None and not tif.empty():
                    return tif
            except Exception:
                pass
        # Fallback: try without PT_TYP (full var decl)
        try:
            res = ida_typeinf.parse_decl(tif, idati, t + " __artex_tmp;", getattr(ida_typeinf, "PT_SIL", 0))
            if res is not None and not tif.empty():
                return tif
        except Exception:
            pass
        if attempt == 0:
            ensure_standard_tils()
    return None


def _parse_int_literal(text):
    s = (text or "").strip().rstrip("uUlL").strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _extract_line_treeitems(cfunc, line_no_1based):
    sv = cfunc.get_pseudocode()
    if line_no_1based < 1 or line_no_1based > len(sv):
        return []
    raw = sv[line_no_1based - 1].line
    addr_size = int(getattr(ida_lines, "COLOR_ADDR_SIZE", 16))
    color_on = chr(ida_lines.COLOR_ON) if isinstance(ida_lines.COLOR_ON, int) else ida_lines.COLOR_ON
    color_addr = chr(ida_lines.COLOR_ADDR) if isinstance(ida_lines.COLOR_ADDR, int) else ida_lines.COLOR_ADDR
    titems = cfunc.treeitems
    tlen = len(titems)
    items = []
    seen = set()
    i = 0
    n = len(raw)
    while i + 2 + addr_size <= n:
        if raw[i] == color_on and raw[i + 1] == color_addr:
            try:
                idx = int(raw[i + 2 : i + 2 + addr_size], 16)
                if 0 <= idx < tlen and idx not in seen:
                    seen.add(idx)
                    items.append(titems[idx])
            except ValueError:
                pass
            i += 2 + addr_size
        else:
            i += 1
    return items


def apply_pseudocode_comment(hexrays_mod, func_ea, line_no, text):
    if hexrays_mod is None:
        return False, "Hex-Rays plugin unavailable"
    cfunc = hexrays_mod.decompile(func_ea)
    if not cfunc:
        return False, "Decompilation failed for 0x%x" % func_ea
    items = _extract_line_treeitems(cfunc, line_no)
    bad = getattr(idc, "BADADDR", (1 << 64) - 1)
    # Prefer statement items first, then expressions, scanning right-to-left on the line.
    stmt_eas, expr_eas = [], []
    for it in reversed(items):
        ea = int(getattr(it, "ea", bad))
        if ea == bad:
            continue
        if it.is_expr():
            if ea not in expr_eas:
                expr_eas.append(ea)
        else:
            if ea not in stmt_eas:
                stmt_eas.append(ea)
    cand_eas = stmt_eas + [e for e in expr_eas if e not in stmt_eas]
    if not cand_eas:
        return False, "No mappable ctree item on pseudocode line %d of 0x%x" % (line_no, func_ea)

    itp_names = ("ITP_SEMI", "ITP_BLOCK1", "ITP_CURLY1", "ITP_CURLY2", "ITP_COLON", "ITP_BRACE2", "ITP_EMPTYLINE")
    itps = [getattr(hexrays_mod, nm) for nm in itp_names if hasattr(hexrays_mod, nm)]
    clean_text = (text or "").strip()
    if clean_text == "":
        for ea in cand_eas:
            for itp in itps:
                loc = hexrays_mod.treeloc_t()
                loc.ea = ea
                loc.itp = itp
                cfunc.set_user_cmt(loc, "")
        cfunc.save_user_cmts()
        try:
            hexrays_mod.mark_cfunc_dirty(func_ea)
        except Exception:
            pass
        return True, ""

    needle = clean_text.splitlines()[0].strip()
    for ea in cand_eas[:6]:
        for itp in itps:
            loc = hexrays_mod.treeloc_t()
            loc.ea = ea
            loc.itp = itp
            cfunc.set_user_cmt(loc, clean_text)
            cfunc.save_user_cmts()
            try:
                hexrays_mod.mark_cfunc_dirty(func_ea)
            except Exception:
                pass
            chk = hexrays_mod.decompile(func_ea)
            if chk:
                sv = chk.get_pseudocode()
                lo = max(0, line_no - 3)
                hi = min(len(sv), line_no + 2)
                matched = False
                for idx in range(lo, hi):
                    if needle in ida_lines.tag_remove(sv[idx].line):
                        matched = True
                        break
                if matched:
                    return True, ""
                chk.set_user_cmt(loc, "")
                chk.save_user_cmts()
                cfunc = chk
            else:
                cfunc.set_user_cmt(loc, "")
                cfunc.save_user_cmts()
    return False, "Could not attach visible pseudocode comment at line %d of 0x%x" % (line_no, func_ea)


def apply_num_format(hexrays_mod, func_ea, insn_ea, target_name, fmt_name):
    raw_fmt = (fmt_name or "").strip()
    fmt = raw_fmt.lower()
    flag_map = {
        "char": ida_bytes.char_flag(),
        "hex": ida_bytes.hex_flag(),
        "dec": ida_bytes.dec_flag(),
        "bin": ida_bytes.bin_flag(),
        "oct": ida_bytes.oct_flag(),
        "default": 0,
    }
    is_enum = fmt.startswith("enum:")
    enum_name = None
    enum_tid = None
    if is_enum:
        enum_spec = raw_fmt[5:].strip()
        enum_name, enum_tid, e_err = resolve_enum_for_format(enum_spec)
        if not enum_name:
            return False, e_err
    elif fmt not in flag_map:
        return False, "Unsupported number format: %s (expected char|hex|dec|bin|oct|default|enum:<Name>)" % fmt_name
    if hexrays_mod is None:
        return False, "Hex-Rays plugin unavailable"

    line_no = None
    target_val = None
    tn = (target_name or "").strip()
    if tn:
        if ":" in tn and (tn.startswith("L") or tn.startswith("l")):
            lp, vp = tn.split(":", 1)
            if lp[1:].isdigit():
                line_no = int(lp[1:])
            target_val = _parse_int_literal(vp)
        elif (tn.startswith("L") or tn.startswith("l")) and tn[1:].isdigit():
            line_no = int(tn[1:])
        else:
            target_val = _parse_int_literal(tn)
            if target_val is None:
                return False, "Invalid set_num_format target_name: %s" % tn

    cfunc = hexrays_mod.decompile(func_ea)
    if not cfunc:
        return False, "Decompilation failed for 0x%x" % func_ea

    bad = getattr(idc, "BADADDR", (1 << 64) - 1)
    line_eas = None
    if line_no is not None:
        line_eas = set(int(getattr(it, "ea", bad)) for it in _extract_line_treeitems(cfunc, line_no))
        line_eas.discard(bad)
        if not line_eas:
            return False, "No mappable item on pseudocode line %d of 0x%x" % (line_no, func_ea)

    want_u64 = (target_val & 0xFFFFFFFFFFFFFFFF) if target_val is not None else None
    matches = []

    class _NumFinder(hexrays_mod.ctree_visitor_t):
        def __init__(self):
            super().__init__(hexrays_mod.CV_FAST)

        def visit_expr(self, e):
            if e.op == hexrays_mod.cot_num:
                val_u64 = int(e.n._value) & 0xFFFFFFFFFFFFFFFF
                eea = int(e.ea)
                if want_u64 is not None and val_u64 != want_u64:
                    # Also match signed 32-bit sign-extension or raw low byte
                    if (val_u64 & 0xFFFFFFFF) != (want_u64 & 0xFFFFFFFF) or (want_u64 >> 32) not in (0, 0xFFFFFFFF):
                        return 0
                if line_eas is not None and eea not in line_eas:
                    return 0
                if want_u64 is None and line_eas is None and insn_ea and insn_ea != func_ea and eea != insn_ea:
                    return 0
                raw_opnum = e.n.nf.opnum
                raw_nbytes = e.n.nf.org_nbytes
                opnum = ord(raw_opnum) if isinstance(raw_opnum, (str, bytes)) else int(raw_opnum)
                nbytes = ord(raw_nbytes) if isinstance(raw_nbytes, (str, bytes)) else int(raw_nbytes)
                matches.append((eea, opnum, nbytes))
            return 0

    _NumFinder().apply_to(cfunc.body, None)
    if not matches:
        return False, "No matching numeric constant in 0x%x (target=%s)" % (func_ea, tn or ("0x%x" % insn_ea))

    nf_map = hexrays_mod.restore_user_numforms(func_ea)
    if nf_map is None:
        nf_map = hexrays_mod.user_numforms_new()

    op_fn = None if is_enum else {
        "char": getattr(ida_bytes, "op_chr", None),
        "hex": getattr(ida_bytes, "op_hex", None),
        "dec": getattr(ida_bytes, "op_dec", None),
        "bin": getattr(ida_bytes, "op_bin", None),
        "oct": getattr(ida_bytes, "op_oct", None),
    }.get(fmt)

    updated = 0
    seen_ol = set()
    nf_fixed = getattr(hexrays_mod, "NF_FIXED", 0)
    for eea, opnum, nbytes in matches:
        if eea == bad or (eea, opnum) in seen_ol:
            continue
        seen_ol.add((eea, opnum))
        ol = hexrays_mod.operand_locator_t(eea, opnum)
        it = hexrays_mod.user_numforms_find(nf_map, ol)
        if it != hexrays_mod.user_numforms_end(nf_map):
            hexrays_mod.user_numforms_erase(nf_map, it)
        if is_enum or fmt != "default":
            nf = hexrays_mod.number_format_t(opnum)
            if is_enum:
                nf.flags = ida_bytes.enum_flag()
                nf.type_name = enum_name
            else:
                nf.flags = flag_map[fmt]
            try:
                nf.props = chr(nf_fixed) if isinstance(nf.props, str) else nf_fixed
            except Exception:
                pass
            if nbytes > 0:
                try:
                    nf.org_nbytes = chr(nbytes) if isinstance(nf.org_nbytes, str) else nbytes
                except Exception:
                    pass
            hexrays_mod.user_numforms_insert(nf_map, ol, nf)
        if is_enum:
            if enum_tid is not None and enum_tid != bad:
                try:
                    ida_bytes.op_enum(eea, opnum, enum_tid, 0)
                except Exception:
                    pass
        elif op_fn is not None:
            try:
                op_fn(eea, opnum)
            except Exception:
                pass
        updated += 1

    if updated == 0:
        return False, "Matched constant(s) had no instruction address to attach numform"

    hexrays_mod.save_user_numforms(func_ea, nf_map)
    try:
        hexrays_mod.mark_cfunc_dirty(func_ea)
    except Exception:
        pass
    return True, ""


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


def apply_ops_batch(ops, hexrays_mod, image_base, save_i64_path, keep_open=False):
    """Apply a batch of REartex IDB ops on the currently open IDA database (works both inside
    idat64 -S and inside persistent idalib sessions), save an atomic staged `.i64` snapshot,
    and return freshly decompiled snapshots for every touched function."""
    results = []
    warnings = []
    touched_funcs = set()

    def track_func(ea, explicit_func_va=None):
        cand = explicit_func_va if explicit_func_va else ea
        fn = ida_funcs.get_func(cand)
        if fn:
            touched_funcs.add(int(fn.start_ea))

    def track_callers(target_ea, cap, label):
        try:
            ref_count = 0
            seen_callers = set()
            extra_callers = set()
            for xref in idautils.XrefsTo(target_ea, 0):
                rf = ida_funcs.get_func(xref.frm)
                if not rf:
                    continue
                rva = int(rf.start_ea)
                if rva in seen_callers:
                    continue
                seen_callers.add(rva)
                if rva in touched_funcs:
                    continue
                if ref_count < cap:
                    touched_funcs.add(rva)
                    ref_count += 1
                else:
                    extra_callers.add(rva)
            if extra_callers:
                warnings.append(
                    "%s: refreshed first %d callers; %d additional caller(s) were not refreshed (cap %d)"
                    % (label, ref_count, len(extra_callers), cap)
                )
        except Exception as exc:
            warnings.append("%s caller refresh skipped: %s" % (label, exc))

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
                else:
                    track_callers(target_ea, 50, "rename_symbol@0x%x ('%s')" % (target_ea, new_val.strip()))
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
                decl_semi = decl + ";" if (decl and not decl.endswith(";")) else decl
                ok = bool(idc.SetType(ea, decl_semi)) or bool(idc.SetType(ea, decl.rstrip(";")))
                if not ok:
                    ensure_standard_tils()
                    ok = bool(idc.SetType(ea, decl_semi)) or bool(idc.SetType(ea, decl.rstrip(";")))
                res["ok"] = ok
                if not ok:
                    res["error"] = "SetType failed for '%s' at 0x%x" % (new_val, ea)
                else:
                    track_callers(ea, 25, "retype_symbol@0x%x" % ea)
                track_func(ea, func_va)

            elif kind == "set_comment":
                if target_name and (target_name.startswith("L") or target_name.startswith("l")) and target_name[1:].isdigit():
                    fn = ida_funcs.get_func(func_va or ea)
                    if not fn:
                        res["error"] = "No function at 0x%x" % (func_va or ea)
                    else:
                        ok, err = apply_pseudocode_comment(hexrays_mod, fn.start_ea, int(target_name[1:]), new_val)
                        res["ok"] = ok
                        res["error"] = err
                        touched_funcs.add(int(fn.start_ea))
                else:
                    ok = bool(idc.set_cmt(ea, new_val, 1))
                    res["ok"] = ok
                    if not ok:
                        res["error"] = "set_cmt failed at 0x%x" % ea
                    track_func(ea, func_va)

            elif kind == "define_type":
                decl = new_val.strip()
                if not decl:
                    res["error"] = "Empty C type declaration"
                elif decl.lower().startswith("#til "):
                    til_name = decl[5:].strip()
                    add_til = getattr(ida_typeinf, "add_til", None)
                    flags = getattr(ida_typeinf, "ADDTIL_DEFAULT", 0)
                    ok = bool(add_til and add_til(til_name, flags))
                    res["ok"] = ok
                    if not ok:
                        res["error"] = "add_til('%s') failed" % til_name
                else:
                    if not decl.endswith(";"):
                        decl += ";"
                    idati = ida_typeinf.get_idati() if hasattr(ida_typeinf, "get_idati") else None
                    hti = getattr(ida_typeinf, "HTI_DCL", 0)
                    err_cnt = int(ida_typeinf.parse_decls(idati, decl, None, hti))
                    if err_cnt != 0:
                        ensure_standard_tils()
                        err_cnt = int(ida_typeinf.parse_decls(idati, decl, None, hti))
                    res["ok"] = err_cnt == 0
                    if err_cnt != 0:
                        res["error"] = "parse_decls reported %d error(s)" % err_cnt
                    if func_va or ea:
                        track_func(ea, func_va)

            elif kind == "set_num_format":
                fn = ida_funcs.get_func(func_va or ea)
                if not fn:
                    res["error"] = "No function at 0x%x" % (func_va or ea)
                else:
                    ok, err = apply_num_format(hexrays_mod, fn.start_ea, ea, target_name, new_val)
                    res["ok"] = ok
                    res["error"] = err
                    touched_funcs.add(int(fn.start_ea))

            elif kind == "patch_bytes":
                raw = parse_hex_bytes(patched_hex)
                if not raw:
                    res["error"] = "Empty hex bytes"
                else:
                    orig = ida_bytes.get_bytes(ea, len(raw)) or b""
                    res["original_bytes"] = " ".join("%02X" % b for b in orig)
                    ida_bytes.patch_bytes(ea, raw)
                    ida_auto.plan_and_wait(ea, ea + len(raw))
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

    # Persist changes directly into staged .i64 (atomically swapped by Go caller).
    save_ok = False
    save_err = ""
    try:
        save_dir = os.path.dirname(save_i64_path)
        if save_dir and not os.path.exists(save_dir):
            os.makedirs(save_dir, exist_ok=True)
        try:
            ida_loader.flush_buffers()
        except Exception:
            pass
        save_flags = (getattr(ida_loader, "DBFL_TEMP", 0) | getattr(ida_loader, "DBFL_COMP", 0)) if keep_open else 0
        save_ok = bool(ida_loader.save_database(save_i64_path, save_flags))
        if save_ok and not keep_open:
            try:
                ida_loader.set_database_flag(ida_loader.DBFL_KILL, True)
            except Exception:
                pass
    except Exception as exc:
        save_err = str(exc)

    refreshed_symbols = []
    for fea in sorted(touched_funcs):
        snap = export_func_snapshot(fea, image_base, hexrays_mod)
        if snap is not None:
            refreshed_symbols.append(snap)

    return {
        "saved": save_ok,
        "save_error": save_err,
        "warnings": warnings,
        "results": results,
        "symbols": refreshed_symbols,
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

    payload = apply_ops_batch(ops, hexrays_mod, image_base, save_i64_path, keep_open=False)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f)

    ida_pro.qexit(0)


if __name__ == "__main__":
    main()
