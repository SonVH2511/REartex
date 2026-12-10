/**
 * VS Code-style Sticky Scroll scope extraction for REartex Code Viewer & PoC capture.
 * Pure TypeScript (zero DOM/React dependencies) supporting:
 *   - Hex-Rays C / C++ (K&R and Allman brace style)
 *   - JADX Java / dnSpy C# / Kotlin / JS / Rust / Go (namespace, class/interface/enum/struct, methods)
 *   - XML (AndroidManifest.xml outer element stack)
 *   - Disassembly / IDA View-A (`proc near` / `endp` / `<func>:` headers)
 */

export type StickyScopeKind = "namespace" | "class" | "function" | "xml" | "asm_proc";

export interface StickyScope {
  /** 0-based line index of the declaration line (or -1 for synthetic enclosing class context) */
  lineIdx: number;
  /** 0-based inclusive closing line index of the scope */
  endLineIdx: number;
  /** Display line (single-line declaration header) */
  text: string;
  kind: StickyScopeKind;
  depth: number;
}

const CONTROL_HEAD_RE =
  /^(?:if|else|for|foreach|while|do|switch|case|default|try|catch|finally|synchronized|using|lock|unsafe|fixed|checked|unchecked|return|throw|yield|break|continue|goto|static\s*\{|@|new\b)/;

const NAMESPACE_RE = /^(?:namespace|module|mod)\s+[A-Za-z_][A-Za-z0-9_.:$]*/;

const TYPE_DECL_RE =
  /^(?:(?:public|private|protected|internal|static|final|abstract|sealed|partial|readonly|ref|extern|export|default|pub(?:\([^)]*\))?|unsafe|data|open|inner|inline)\s+)*(?:class|interface|enum|struct|record|trait|impl|union|@interface)\s+[A-Za-z_$@][A-Za-z0-9_$<>@:.,\s]*/;

const FUNC_DECL_HINT_RE = /\b[A-Za-z_$~][A-Za-z0-9_$:~]*\s*\(/;

function stripCommentsAndStrings(
  line: string,
  state: { inBlockComment: boolean },
): string {
  let out = "";
  let inStr: '"' | "'" | "`" | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    const next = line[i + 1] ?? "";
    if (state.inBlockComment) {
      if (ch === "*" && next === "/") {
        state.inBlockComment = false;
        i++;
      }
      continue;
    }
    if (inStr) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === "/" && next === "/") break;
    if (ch === "/" && next === "*") {
      state.inBlockComment = true;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      inStr = ch;
      continue;
    }
    out += ch;
  }
  return out;
}

function classifyBraceHeader(rawLines: string[], braceLineIdx: number): {
  headerLineIdx: number;
  text: string;
  kind: StickyScopeKind;
} | null {
  const beforeBrace = rawLines[braceLineIdx].split("{")[0].trim();

  // Walk upward across at most 4 lines to find the start of a multi-line or Allman header.
  let startIdx = braceLineIdx;
  if (!beforeBrace) {
    let j = braceLineIdx - 1;
    while (j >= Math.max(0, braceLineIdx - 4)) {
      const t = rawLines[j].trim();
      if (!t || t.startsWith("//") || t.startsWith("/*") || t.startsWith("*")) {
        j--;
        continue;
      }
      if (t.endsWith(";") || t === "{" || t === "}") return null;
      startIdx = j;
      break;
    }
    if (startIdx === braceLineIdx) return null;
  }

  // If the line ends with `)` or `throws ...` or `:` without an opening `(`, scan up for the signature start.
  let combined = rawLines.slice(startIdx, braceLineIdx + 1).map((s) => s.split("{")[0].trim()).filter(Boolean).join(" ");
  let scanUp = startIdx - 1;
  while (
    scanUp >= Math.max(0, braceLineIdx - 6) &&
    combined.includes(")") &&
    !combined.includes("(")
  ) {
    const prev = rawLines[scanUp].trim();
    if (!prev || prev.endsWith(";") || prev === "{" || prev === "}" || prev.startsWith("//")) break;
    startIdx = scanUp;
    combined = prev + " " + combined;
    scanUp--;
  }

  // Clean trailing `{` and inline comment for classification.
  const head = combined.replace(/\/\/.*$/, "").replace(/\/\*.*?\*\//g, "").trim();
  if (!head || head.endsWith("=") || /=\s*(?:new\b|\[|\()/.test(head) || head.endsWith("=>") || head.endsWith("->")) {
    // Allow Rust `fn foo() -> Ret` and Go `func foo()`!
    if (!/^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:fn|func)\b/.test(head)) {
      return null;
    }
  }
  if (head.includes("=") && !TYPE_DECL_RE.test(head) && !/\b(?:default|operator)\b/.test(head) && !/\([^)]*=/.test(head)) {
    return null;
  }
  if (CONTROL_HEAD_RE.test(head)) return null;
  if (head === "static") return null;

  const display = rawLines[startIdx].replace(/\t/g, "    ").trimEnd();
  if (NAMESPACE_RE.test(head)) {
    return { headerLineIdx: startIdx, text: display, kind: "namespace" };
  }
  if (TYPE_DECL_RE.test(head)) {
    return { headerLineIdx: startIdx, text: display, kind: "class" };
  }
  if (
    FUNC_DECL_HINT_RE.test(head) &&
    !head.endsWith(";") &&
    !/^(?:return|throw|await|yield)\b/.test(head)
  ) {
    // Guard against Java anonymous class `new Foo() {` or fluent call chains `.foo(x) {`
    if (/\bnew\s+[A-Za-z_$]/.test(head) || head.startsWith(".")) return null;
    return { headerLineIdx: startIdx, text: display, kind: "function" };
  }
  return null;
}

function extractXmlStickyScopes(rawLines: string[]): StickyScope[] {
  const scopes: StickyScope[] = [];
  const stack: Array<{ tag: string; lineIdx: number; text: string; depth: number }> = [];
  let inComment = false;
  let openTag: { tag: string; lineIdx: number; text: string; buf: string } | null = null;

  for (let i = 0; i < rawLines.length; i++) {
    let s = rawLines[i];
    if (inComment) {
      const end = s.indexOf("-->");
      if (end < 0) continue;
      s = s.slice(end + 3);
      inComment = false;
    }
    const cStart = s.indexOf("<!--");
    if (cStart >= 0) {
      const cEnd = s.indexOf("-->", cStart + 4);
      if (cEnd < 0) {
        s = s.slice(0, cStart);
        inComment = true;
      } else {
        s = s.slice(0, cStart) + s.slice(cEnd + 3);
      }
    }
    const trim = s.trim();
    if (!trim || trim.startsWith("<?") || trim.startsWith("<!")) continue;

    if (openTag) {
      openTag.buf += " " + trim;
      if (trim.includes(">")) {
        const selfClose = /\/>\s*$/.test(openTag.buf.split(">")[0] + ">");
        if (!selfClose) {
          stack.push({
            tag: openTag.tag,
            lineIdx: openTag.lineIdx,
            text: openTag.text,
            depth: stack.length,
          });
        }
        openTag = null;
      }
      continue;
    }

    const closeMatch = trim.match(/^<\/([A-Za-z_][A-Za-z0-9_.:-]*)\s*>/);
    if (closeMatch) {
      const name = closeMatch[1];
      for (let k = stack.length - 1; k >= 0; k--) {
        if (stack[k].tag === name) {
          const item = stack.splice(k, 1)[0];
          if (i > item.lineIdx) {
            scopes.push({
              lineIdx: item.lineIdx,
              endLineIdx: i,
              text: item.text,
              kind: "xml",
              depth: item.depth,
            });
          }
          break;
        }
      }
      continue;
    }

    const startMatch = trim.match(/^<([A-Za-z_][A-Za-z0-9_.:-]*)(?=[\s/>]|$)/);
    if (startMatch) {
      const tag = startMatch[1];
      const disp = rawLines[i].replace(/\t/g, "    ").trimEnd();
      if (trim.includes(">")) {
        const isSelfClose = /\/>\s*$/.test(trim) || trim.includes(`</${tag}>`);
        if (!isSelfClose) {
          stack.push({ tag, lineIdx: i, text: disp, depth: stack.length });
        }
      } else {
        openTag = { tag, lineIdx: i, text: disp, buf: trim };
      }
    }
  }

  for (const rem of stack) {
    if (rawLines.length - 1 > rem.lineIdx) {
      scopes.push({
        lineIdx: rem.lineIdx,
        endLineIdx: rawLines.length - 1,
        text: rem.text,
        kind: "xml",
        depth: rem.depth,
      });
    }
  }
  scopes.sort((a, b) => a.lineIdx - b.lineIdx || a.depth - b.depth);
  return scopes;
}

/**
 * Extract all structural scopes (namespace, class, method/function, or XML elements)
 * from decompiled pseudocode or XML text.
 */
export function extractCodeStickyScopes(code: string): StickyScope[] {
  if (!code || !code.trim()) return [];
  const rawLines = code.replace(/\r\n/g, "\n").split("\n");
  const firstNonEmpty = rawLines.find((l) => l.trim().length > 0)?.trim() ?? "";
  if (firstNonEmpty.startsWith("<?xml") || /^<(?:manifest|resources|application|vector|selector|network-security-config)\b/i.test(firstNonEmpty)) {
    return extractXmlStickyScopes(rawLines);
  }

  const scopes: StickyScope[] = [];
  const braceStack: Array<{ scope?: StickyScope }> = [];
  const cmtState = { inBlockComment: false };

  for (let i = 0; i < rawLines.length; i++) {
    const clean = stripCommentsAndStrings(rawLines[i], cmtState);
    if (!clean.includes("{") && !clean.includes("}")) continue;

    for (let c = 0; c < clean.length; c++) {
      const ch = clean[c];
      if (ch === "{") {
        let scope: StickyScope | undefined;
        // Classify only the first `{` opening a block on this line when not inside a function body
        const insideFunc = braceStack.some((b) => b.scope?.kind === "function");
        const hdr = !insideFunc ? classifyBraceHeader(rawLines, i) : null;
        if (hdr) {
          scope = {
            lineIdx: hdr.headerLineIdx,
            endLineIdx: rawLines.length - 1,
            text: hdr.text,
            kind: hdr.kind,
            depth: braceStack.filter((b) => b.scope).length,
          };
          scopes.push(scope);
        }
        braceStack.push({ scope });
      } else if (ch === "}") {
        const popped = braceStack.pop();
        if (popped?.scope) {
          popped.scope.endLineIdx = i;
        }
      }
    }
  }

  // Drop trivial single-line scopes (`int foo() { return 1; }`)
  return scopes.filter((s) => s.endLineIdx > s.lineIdx);
}

/**
 * Extract enclosing function/proc scopes from parsed ASM / Linear View rows.
 */
export function extractAsmStickyScopes(
  rows: ReadonlyArray<{ type: string; rawText: string; vaHex?: string; labelName?: string }>,
): StickyScope[] {
  const scopes: StickyScope[] = [];
  let active: StickyScope | null = null;
  const procRe = /([A-Za-z_.$?@~][A-Za-z0-9_.$?@:~<>]*)\s+proc\s+(?:near|far)\b/i;
  const endpRe = /\bendp\b/i;
  const objdumpRe = /^[0-9a-fA-F]{4,16}\s+<([^>]+)>:\s*$/;

  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const txt = (r.rawText || "").trim();
    if (!txt) continue;

    if (r.type === "proc" || procRe.test(txt)) {
      if (endpRe.test(txt)) {
        if (active) {
          active.endLineIdx = i;
          active = null;
        }
        continue;
      }
      if (active) {
        active.endLineIdx = Math.max(active.lineIdx, i - 1);
      }
      const m = txt.match(procRe);
      const label = m ? `${m[1]} proc` : txt;
      active = {
        lineIdx: i,
        endLineIdx: rows.length - 1,
        text: r.vaHex ? `${r.vaHex}  ${label}` : label,
        kind: "asm_proc",
        depth: 0,
      };
      scopes.push(active);
      continue;
    }

    const om = txt.match(objdumpRe);
    if (om) {
      if (active) {
        active.endLineIdx = Math.max(active.lineIdx, i - 1);
      }
      active = {
        lineIdx: i,
        endLineIdx: rows.length - 1,
        text: txt,
        kind: "asm_proc",
        depth: 0,
      };
      scopes.push(active);
    }
  }
  return scopes.filter((s) => s.endLineIdx > s.lineIdx + 1);
}

/**
 * Compute up to `maxLines` enclosing sticky headers visible when `topLineIdx` (0-based)
 * is at the top of the scrollable viewport (or start of a cropped PoC slice).
 * Only pins scopes whose declaration line has already scrolled above `topLineIdx`.
 */
export function getActiveStickyScopes(
  scopes: ReadonlyArray<StickyScope>,
  topLineIdx: number,
  maxLines = 3,
): StickyScope[] {
  if (topLineIdx <= 0 || scopes.length === 0 || maxLines <= 0) return [];
  const active = scopes.filter((s) => s.lineIdx < topLineIdx && s.endLineIdx >= topLineIdx);
  if (active.length <= maxLines) return active;
  // Preserve outermost class/namespace + innermost enclosing declarations
  return [active[0], ...active.slice(-(maxLines - 1))];
}

/**
 * Derive an optional synthetic enclosing class header when viewing a single extracted
 * JADX / dnSpy method symbol (e.g. `com.apex.setup.Stage1LoaderApplication.onCreate`)
 * whose snippet text contains no outer `class ... {` line.
 */
export function deriveEnclosingClassHint(
  symbolName?: string,
  code?: string,
): string | null {
  if (!symbolName || !code) return null;
  const clean = symbolName.trim();
  if (!clean || clean.endsWith(".xml") || clean.endsWith(".json")) return null;
  if (/^\s*(?:public|private|protected|internal|static|final|abstract|sealed|partial|\s)*(?:class|interface|enum|struct|record)\s+/m.test(code)) {
    return null;
  }
  const lastDot = clean.lastIndexOf(".");
  if (lastDot <= 0 || lastDot >= clean.length - 1) return null;
  const parent = clean.slice(0, lastDot);
  const clsShort = parent.includes(".") ? parent.slice(parent.lastIndexOf(".") + 1) : parent;
  if (!clsShort || !/^[A-Z_$][A-Za-z0-9_$<>]*$/.test(clsShort)) return null;
  return `class ${parent}`;
}
