// ---------------------------------------------------------------------------
// IDA Pro View Synchronization Helper (Tab / F5 bidirectional ASM <-> Pseudocode)
// Correlates an ASM instruction VA with the closest Hex-Rays C pseudocode line
// (and vice versa) using call targets, globals, Hex-Rays [rbp-XXh] stack slot maps,
// immediate constants, and relative position inside the function.
// ---------------------------------------------------------------------------

import { parseAsmDocument, parseHexToBigInt } from "@/components/re-code-viewer";

interface ParsedPseudoInfo {
  lines: string[];
  bodyStartLine: number;
  cVarToAsmSlot: Map<string, string>; // e.g. "v33" -> "var_d0"
  asmSlotToCVar: Map<string, string>; // e.g. "var_d0" -> "v33"
}

const PSEUDO_STACK_DECL_RE =
  /^\s*[A-Za-z_][A-Za-z0-9_\s\*]*?\b([A-Za-z_][A-Za-z0-9_]*)(?:\s*\[[^\]]*\])?\s*;\s*\/\/.*\[(?:rbp|ebp)\s*-\s*0?([0-9a-fA-F]+)h?\]/i;

// Matches pure C/Hex-Rays local variable declarations (e.g. "int v1; // eax", "char buf[64];",
// "__int64 *ptr;") while rejecting executable statements (calls, assignments, return/goto/control).
const PSEUDO_GENERIC_DECL_RE =
  /^\s*(?:(?:const|volatile|unsigned|signed|struct|union|enum|static|register)\s+)*[A-Za-z_][A-Za-z0-9_]*(?:\s*[\*]+|\s+[A-Za-z_][A-Za-z0-9_]*)+(?:\s*\[[^\]]*\])*\s*;\s*(?:\/\/.*)?$/;

function isExecutablePseudoLine(trimmed: string): boolean {
  if (!trimmed || trimmed === "}") return true;
  if (/^(?:return|goto|if|for|while|do|switch|case|default|break|continue)\b/.test(trimmed)) return true;
  // Strip trailing // comment before checking for calls or assignments
  const codeOnly = trimmed.replace(/\/\/.*$/, "").trim();
  if (codeOnly.includes("(") || codeOnly.includes("=")) return true;
  return !PSEUDO_GENERIC_DECL_RE.test(trimmed);
}

function analyzePseudocode(pseudoCode: string): ParsedPseudoInfo {
  const lines = pseudoCode.replace(/\r\n/g, "\n").split("\n");
  const cVarToAsmSlot = new Map<string, string>();
  const asmSlotToCVar = new Map<string, string>();

  let inDecl = false;
  let bodyStartLine = 0;

  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (t === "{") {
      inDecl = true;
      bodyStartLine = i + 1;
      continue;
    }
    if (!inDecl) continue;
    if (t === "") {
      bodyStartLine = i + 1;
      break;
    }
    const m = lines[i].match(PSEUDO_STACK_DECL_RE);
    if (m) {
      const cName = m[1].toLowerCase();
      const hexOff = m[2].replace(/^0+/, "").toLowerCase() || "0";
      const asmSlot = `var_${hexOff}`;
      cVarToAsmSlot.set(cName, asmSlot);
      asmSlotToCVar.set(asmSlot, cName);
    } else if (isExecutablePseudoLine(t)) {
      bodyStartLine = i;
      break;
    }
  }

  return { lines, bodyStartLine, cVarToAsmSlot, asmSlotToCVar };
}

function extractAnchors(text: string): {
  subs: Set<string>;
  globals: Set<string>;
  idents: Set<string>;
  consts: Set<string>;
  isReturn: boolean;
} {
  const subs = new Set<string>();
  const globals = new Set<string>();
  const idents = new Set<string>();
  const consts = new Set<string>();

  const low = text.toLowerCase();
  const isReturn = /\b(?:return|ret|retn|retq)\b/.test(low);

  for (const m of text.matchAll(/\b(?:j_)?(?:sub_|fcn_)([0-9a-fA-F]{4,16})\b/gi)) {
    subs.add(`sub_${m[1].toLowerCase()}`);
  }
  for (const m of text.matchAll(/\b(?:qword|dword|word|byte|off|unk|stru|asc|xmmword)_[0-9a-fA-F]{4,16}\b/gi)) {
    globals.add(m[0].toLowerCase());
  }
  for (const m of text.matchAll(/\b([A-Za-z_][A-Za-z0-9_]{2,})\b/g)) {
    const w = m[1].toLowerCase();
    if (
      w.startsWith("loc_") ||
      w.startsWith("locret_") ||
      w === "short" ||
      w === "near" ||
      w === "ptr" ||
      w === "qword" ||
      w === "dword" ||
      w === "word" ||
      w === "byte" ||
      w === "xmmword" ||
      w === "mov" ||
      w === "lea" ||
      w === "call" ||
      w === "jmp" ||
      w === "jnz" ||
      w === "jz" ||
      w === "cmp" ||
      w === "test" ||
      w === "push" ||
      w === "pop" ||
      w === "rax" ||
      w === "rbx" ||
      w === "rcx" ||
      w === "rdx" ||
      w === "rsi" ||
      w === "rdi" ||
      w === "rbp" ||
      w === "rsp"
    ) {
      continue;
    }
    const cleanW = w.endsWith("_ptr") ? w.slice(0, -4) : w;
    idents.add(cleanW);
  }
  for (const m of text.matchAll(/\b0x([0-9a-fA-F]{2,16})\b|\b0?([0-9a-fA-F]{2,16})h\b/gi)) {
    const hex = (m[1] || m[2] || "").replace(/^0+/, "").toLowerCase();
    if (hex.length >= 2) {
      consts.add(hex);
      // Also capture low 32-bit tail (e.g. fs:0FFFFFFFFFFFFFEA0h <-> 0xFFFFFEA0)
      if (hex.length > 8) consts.add(hex.slice(-8).replace(/^0+/, ""));
    }
  }

  return { subs, globals, idents, consts, isReturn };
}

/**
 * Given an ASM instruction VA inside a function, find the best matching 0-based line
 * inside Hex-Rays C pseudocode so pressing Tab jumps to the corresponding C statement.
 */
export function findPseudoLineForAsm(asmCode: string, pseudoCode: string, targetVaHex?: string): number {
  if (!pseudoCode.trim()) return 0;
  const pseudo = analyzePseudocode(pseudoCode);
  if (!asmCode.trim() || !targetVaHex) return Math.min(pseudo.bodyStartLine, Math.max(0, pseudo.lines.length - 1));

  const rows = parseAsmDocument(asmCode);
  const insns = rows.filter((r) => r.type === "insn");
  if (insns.length === 0) return pseudo.bodyStartLine;

  const wantBig = parseHexToBigInt(targetVaHex);
  const wantHex = wantBig !== null ? `0x${wantBig.toString(16)}` : targetVaHex.toLowerCase();
  let insnIdx = insns.findIndex((r) => r.vaHex.toLowerCase() === wantHex);
  if (insnIdx < 0 && wantBig !== null) {
    insnIdx = insns.findIndex((r) => {
      const rb = parseHexToBigInt(r.vaHex);
      return rb !== null && rb >= wantBig;
    });
  }
  if (insnIdx < 0) insnIdx = 0;

  const targetInsn = insns[insnIdx];
  const mnem = (targetInsn.mnemonic || "").toLowerCase();
  const ops = (targetInsn.rawOperands || "").toLowerCase();

  // Only jump to function prototype line 0 when instruction 0 is an actual prologue/frame setup
  // (never when a thunk or frameless function begins directly with `call`, `jmp`, `ret`, etc.).
  const isFirstInsnPrologue =
    mnem === "endbr64" ||
    mnem === "endbr32" ||
    mnem === "pacibsp" ||
    mnem === "bti" ||
    mnem === "nop" ||
    mnem === "push" ||
    mnem === "stp" ||
    (mnem === "sub" && /^(?:rsp|esp|sp)\b/.test(ops.trim())) ||
    (mnem === "mov" && /^(?:rbp\s*,\s*rsp|ebp\s*,\s*esp|\[(?:rsp|esp)\+[^\]]+\]\s*,)/.test(ops.trim()));
  if (insnIdx === 0 && isFirstInsnPrologue) return 0;

  // Inspect a small ±1 instruction context around cursor for richer anchor matching
  const primaryText = `${targetInsn.mnemonic} ${targetInsn.rawOperands}`;
  const anchors = extractAnchors(primaryText);

  // Map IDA stack slot (`var_d0`) -> Hex-Rays C local var (`v33`)
  for (const id of Array.from(anchors.idents)) {
    const mappedC = pseudo.asmSlotToCVar.get(id);
    if (mappedC) anchors.idents.add(mappedC);
  }

  const asmRatio = insnIdx / Math.max(1, insns.length - 1);
  const bodyLen = Math.max(1, pseudo.lines.length - pseudo.bodyStartLine);

  let bestLine = Math.min(
    pseudo.lines.length - 1,
    pseudo.bodyStartLine + Math.round(asmRatio * (bodyLen - 1)),
  );
  let bestScore = -1e9;

  for (let i = pseudo.bodyStartLine; i < pseudo.lines.length; i++) {
    const line = pseudo.lines[i];
    const trim = line.trim();
    if (!trim || trim === "{" || trim === "}") continue;

    const la = extractAnchors(line);
    let score = 0;

    for (const s of anchors.subs) if (la.subs.has(s)) score += 120;
    for (const g of anchors.globals) if (la.globals.has(g)) score += 110;
    for (const id of anchors.idents) if (la.idents.has(id)) score += 55;
    for (const c of anchors.consts) if (la.consts.has(c)) score += 45;
    if (anchors.isReturn && la.isReturn) score += 70;

    const pseudoRatio = (i - pseudo.bodyStartLine) / Math.max(1, bodyLen - 1);
    score -= Math.abs(pseudoRatio - asmRatio) * 32;

    if (score > bestScore) {
      bestScore = score;
      bestLine = i;
    }
  }

  return bestLine;
}

/**
 * Given a 0-based line index inside Hex-Rays C pseudocode, find the best matching ASM
 * instruction VA so pressing Tab jumps directly to that instruction (in Text or CFG Graph!).
 */
export function findAsmVaForPseudoLine(
  asmCode: string,
  pseudoCode: string,
  pseudoLineIdx: number,
): string | undefined {
  if (!asmCode.trim()) return undefined;
  const rows = parseAsmDocument(asmCode);
  const insns = rows.filter((r) => r.type === "insn");
  if (insns.length === 0) return undefined;

  if (!pseudoCode.trim() || pseudoLineIdx <= 1) return insns[0].vaHex;

  const pseudo = analyzePseudocode(pseudoCode);
  const clampedIdx = Math.max(0, Math.min(pseudo.lines.length - 1, pseudoLineIdx));
  const targetLine = pseudo.lines[clampedIdx] ?? "";
  const anchors = extractAnchors(targetLine);

  // Map Hex-Rays C local var (`v33`) -> IDA ASM stack slot (`var_d0`)
  for (const id of Array.from(anchors.idents)) {
    const slot = pseudo.cVarToAsmSlot.get(id);
    if (slot) anchors.idents.add(slot);
  }

  // If clicking a local declaration line in header (`__int64 v33; // [rbp-D0h]`), jump to first ASM use of `var_D0`
  const isHeaderDecl = clampedIdx < pseudo.bodyStartLine;
  const bodyLen = Math.max(1, pseudo.lines.length - pseudo.bodyStartLine);
  const pseudoRatio = isHeaderDecl ? 0 : Math.max(0, (clampedIdx - pseudo.bodyStartLine) / Math.max(1, bodyLen - 1));

  let bestVa = insns[0].vaHex;
  let bestScore = -1e9;

  for (let i = 0; i < insns.length; i++) {
    const inItem = insns[i];
    const ia = extractAnchors(`${inItem.mnemonic} ${inItem.rawOperands}`);
    let score = 0;

    for (const s of anchors.subs) if (ia.subs.has(s)) score += 120;
    for (const g of anchors.globals) if (ia.globals.has(g)) score += 110;
    for (const id of anchors.idents) if (ia.idents.has(id)) score += 60;
    for (const c of anchors.consts) if (ia.consts.has(c)) score += 45;
    if (anchors.isReturn && ia.isReturn) score += 70;

    const asmRatio = i / Math.max(1, insns.length - 1);
    score -= Math.abs(asmRatio - pseudoRatio) * 32;

    if (score > bestScore) {
      bestScore = score;
      bestVa = inItem.vaHex;
    }
  }

  return bestVa;
}
