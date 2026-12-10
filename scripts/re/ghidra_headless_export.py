#!/usr/bin/env python3
"""
ARTEX Headless Ghidra Static Export Script (Jython / PyGhidra compatible)

Exports normalized functions, decompiler reconstructions, assembly instructions,
and cross-references into a JSON document consumable by ARTEX's
`re_import_analysis` tool or `POST /api/tasks/{id}/re/import` endpoint.

Usage (BYO Ghidra 11+ / 12+ installation; never executes the target binary):
  analyzeHeadless <tmp_proj_dir> artex_proj -import <readonly_binary> -readOnly \
    -postScript ghidra_headless_export.py <output.json> -deleteProject
"""

import json
import sys

try:
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor
except ImportError:
    sys.stderr.write("Run inside Ghidra analyzeHeadless (-postScript).\n")
    sys.exit(1)


def export_program(prog, out_path, max_funcs=2000):
    monitor = ConsoleTaskMonitor()
    decomp = DecompInterface()
    decomp.openProgram(prog)

    image_base = prog.getImageBase().getOffset()
    functions = []
    xrefs = []

    fm = prog.getFunctionManager()
    listing = prog.getListing()
    ref_mgr = prog.getReferenceManager()

    for idx, fn in enumerate(fm.getFunctions(True)):
        if idx >= max_funcs:
            break
        entry = fn.getEntryPoint()
        va = entry.getOffset()
        rva = va - image_base if va >= image_base else None
        body = fn.getBody()
        size = body.getNumAddresses()

        pseudocode = ""
        res = decomp.decompileFunction(fn, 15, monitor)
        if res and res.decompileCompleted() and res.getDecompiledFunction():
            pseudocode = res.getDecompiledFunction().getC() or ""

        asm_lines = []
        ins_iter = listing.getInstructions(body, True)
        while ins_iter.hasNext() and len(asm_lines) < 250:
            ins = ins_iter.next()
            ins_va = ins.getAddress().getOffset()
            asm_lines.append("0x%x: %s" % (ins_va, ins.toString()))
            for ref in ref_mgr.getReferencesFrom(ins.getAddress()):
                to_addr = ref.getToAddress()
                if to_addr is None or not to_addr.isMemoryAddress():
                    continue
                to_va = to_addr.getOffset() & 0xFFFFFFFFFFFFFFFF
                rtype = ref.getReferenceType()
                kind = "data_read"
                if rtype.isCall():
                    kind = "call"
                elif rtype.isJump():
                    kind = "jump"
                elif rtype.isWrite():
                    kind = "data_write"
                if len(xrefs) < 10000:
                    xrefs.append({
                        "from_symbol": fn.getName(),
                        "from_va": ins_va & 0xFFFFFFFFFFFFFFFF,
                        "to_va": to_va,
                        "kind": kind,
                        "resolution": "observed",
                    })

        block = prog.getMemory().getBlock(entry)
        functions.append({
            "name": fn.getName(),
            "va": va,
            "rva": rva,
            "size": size,
            "section": block.getName() if block else "",
            "signature": fn.getPrototypeString(False, False),
            "pseudocode": pseudocode,
            "disasm": "\n".join(asm_lines),
        })

    doc = {
        "provider": "ghidra",
        "provider_version": str(prog.getMetadata().get("Created With Ghidra Version", "")),
        "summary": {
            "program_name": prog.getName(),
            "language_id": str(prog.getLanguageID()),
            "compiler_spec": str(prog.getCompilerSpec().getCompilerSpecID()),
            "image_base": image_base,
            "functions_exported": len(functions),
        },
        "functions": functions,
        "xrefs": xrefs,
    }
    with open(out_path, "w") as fh:
        json.dump(doc, fh, indent=2)


if __name__ == "__main__":
    args = getScriptArgs()  # noqa: F821 (injected by Ghidra ScriptRunner)
    if not args:
        raise RuntimeError("Output JSON path argument required")
    export_program(currentProgram, args[0])  # noqa: F821
