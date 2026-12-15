// Authentic Disassembler Symbol Color System (IDA Pro / Binary Ninja / Ghidra / JADX)
// Strictly separates real disassembler function & symbol origins:
//   - Entry / Export    → Emerald (main, _start, DllMain, JNI_OnLoad, Android lifecycle hooks)
//   - User Function     → Blue / Sky (regular application functions: sub_*, app methods)
//   - Native / Lib      → Violet (FLIRT static libs, linked libraries, JNI native, stdlib)
//   - API / Import      → Pink (IAT / PLT imports, OS APIs, dynamically resolved APIs)
//   - Data / String     → Amber (strings, manifest XML, data tables)

import {
  Binary,
  Cpu,
  Flag,
  Layers,
  type LucideIcon,
  PlugZap,
  Quote,
} from "lucide-react";

import { t } from "@/i18n";
import type { RETopologyOriginClass } from "@/lib/types";

export type DisasmSymbolKind =
  | "entry"
  | "user"
  | "native_lib"
  | "dynamic_api"
  | "string"
  | "artifact";

export type DisasmCodeKind = "entry" | "user" | "native_lib" | "dynamic_api";

export interface DisasmColorMeta {
  kind: DisasmSymbolKind;
  label: string;
  shortLabel: string;
  icon: LucideIcon;
  iconBg: string;
  iconText: string;
  dot: string;
  text: string;
  chip: string;
  hex: string;
}

export const DISASM_COLOR_META: Record<DisasmSymbolKind, DisasmColorMeta> = {
  entry: {
    kind: "entry",
    label: t("Entry / Export"),
    shortLabel: t("Entry"),
    icon: Flag,
    iconBg: "bg-emerald-500/15 border border-emerald-500/30",
    iconText: "text-emerald-600 dark:text-emerald-400",
    dot: "bg-emerald-500",
    text: "text-emerald-700 dark:text-emerald-400",
    chip: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
    hex: "#10b981",
  },
  user: {
    kind: "user",
    label: t("User function"),
    shortLabel: t("User Fn"),
    icon: Cpu,
    iconBg: "bg-blue-500/15 border border-blue-500/30",
    iconText: "text-blue-600 dark:text-sky-400",
    dot: "bg-blue-500 dark:bg-sky-400",
    text: "text-blue-700 dark:text-sky-300",
    chip: "border-blue-500/25 bg-blue-500/10 text-blue-700 dark:text-sky-300",
    hex: "#3b82f6",
  },
  native_lib: {
    kind: "native_lib",
    label: t("Native / Linked Lib"),
    shortLabel: t("Native / Lib"),
    icon: Layers,
    iconBg: "bg-violet-500/15 border border-violet-500/30",
    iconText: "text-violet-600 dark:text-violet-400",
    dot: "bg-violet-500 dark:bg-violet-400",
    text: "text-violet-700 dark:text-violet-300",
    chip: "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300",
    hex: "#8b5cf6",
  },
  dynamic_api: {
    kind: "dynamic_api",
    label: t("API / Import"),
    shortLabel: t("API / Import"),
    icon: PlugZap,
    iconBg: "bg-pink-500/15 border border-pink-500/30",
    iconText: "text-pink-600 dark:text-pink-400",
    dot: "bg-pink-500 dark:bg-pink-400",
    text: "text-pink-700 dark:text-pink-300",
    chip: "border-pink-500/30 bg-pink-500/10 text-pink-700 dark:text-pink-300",
    hex: "#ec4899",
  },
  string: {
    kind: "string",
    label: t("Data / String"),
    shortLabel: t("Data"),
    icon: Quote,
    iconBg: "bg-amber-500/15 border border-amber-500/30",
    iconText: "text-amber-600 dark:text-amber-400",
    dot: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-300",
    chip: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300",
    hex: "#d97706",
  },
  artifact: {
    kind: "artifact",
    label: t("Binary / Stage"),
    shortLabel: t("Binary"),
    icon: Binary,
    iconBg: "bg-slate-500/15 border border-slate-500/30",
    iconText: "text-slate-600 dark:text-slate-300",
    dot: "bg-slate-500",
    text: "text-slate-700 dark:text-slate-300",
    chip: "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300",
    hex: "#64748b",
  },
};

export const DISASM_LEGEND_ORDER: DisasmSymbolKind[] = [
  "entry",
  "user",
  "native_lib",
  "dynamic_api",
];

export const ENTRY_METHOD_RE =
  /^(?:_?start|main|wmain|WinMain|wWinMain|DllMain|DriverEntry|JNI_OnLoad|JNI_OnUnload|TlsCallback\w*|attachBaseContext|onCreate|onResume|onStart|onStartCommand|onReceive|onBind|onDestroy|onRevoke|onAccessibilityEvent|onServiceConnected|instantiateApplication|Application_Start|Main)$/;

const IMPORT_PREFIX_RE = /^(?:__imp_|imp_|j_imp_|plt_|thunk_|extern_)/i;
const NATIVE_LIB_NAME_RE =
  /(?:^Java_|^JNI_|^std::|^__cxa_|^__gnu_|^_Z[A-Z0-9]|zip4j|zlib|openssl|boringssl|okhttp|retrofit|bouncycastle|androidx|kotlin|protobuf|sqlite|libcurl|msvcrt|ucrtbase|vcruntime|nativebridge|jniloader)/i;
const ENTRY_ROLE_RE = /\b(?:entrypoint|entry point|entry \/ bootstrap|entry & initialization)\b/i;

export interface SymbolColorInput {
  kind?: string;
  origin_class?: RETopologyOriginClass;
  library_owner?: string;
  name?: string;
  shortName?: string;
  role?: string;
  resolved_apis?: string[];
  signature?: string;
}

/**
 * Classifies a function / symbol strictly by its real Disassembler Origin:
 *   artifact → string/data → import/API → entry/export → native/linked library → regular user function.
 * Note: Entry points (`main`, `_start`, `kind === "entry"`) take priority over CRT library_owner tags!
 */
export function classifyDisasmSymbol(input: SymbolColorInput): DisasmSymbolKind {
  const kind = (input.kind || "").toLowerCase();
  const orig = input.origin_class;
  const fullName = (input.name || "").trim();
  const shortName =
    (input.shortName || "").trim() ||
    (fullName.includes("::")
      ? fullName.split("::").pop() || fullName
      : fullName.includes(".")
        ? fullName.split(".").pop() || fullName
        : fullName);
  const role = (input.role || "").trim();
  const sig = (input.signature || "").trim();

  if (kind === "artifact" || orig === "artifact") return "artifact";
  if (
    kind === "string" ||
    kind === "data" ||
    orig === "string" ||
    fullName.toLowerCase().endsWith(".xml") ||
    fullName.toLowerCase().includes("androidmanifest")
  ) {
    return "string";
  }

  // 1. Imported / External / Dynamic APIs (IDA pink/magenta)
  if (kind === "api" || kind === "import" || orig === "dynamic_api" || IMPORT_PREFIX_RE.test(shortName)) {
    return "dynamic_api";
  }

  // 2. Entry / Export / Lifecycle (Emerald — MUST run before library_owner so `main` / CRT entry isn't tagged Native Lib!)
  if (kind === "entry" || kind === "export" || ENTRY_METHOD_RE.test(shortName) || ENTRY_ROLE_RE.test(role)) {
    return "entry";
  }

  // 3. Native / Linked Libraries (IDA FLIRT cyan)
  if (
    orig === "native_lib" ||
    Boolean(input.library_owner) ||
    /\bnative\b/.test(sig) ||
    NATIVE_LIB_NAME_RE.test(fullName)
  ) {
    return "native_lib";
  }

  return "user";
}

export function toCodeDisasmKind(kind: DisasmSymbolKind): DisasmCodeKind {
  switch (kind) {
    case "entry":
      return "entry";
    case "native_lib":
      return "native_lib";
    case "dynamic_api":
      return "dynamic_api";
    default:
      return "user";
  }
}
