"use client";

import * as React from "react";
import {
  CheckIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  CopyIcon,
  EyeIcon,
  EyeOffIcon,
  PinIcon,
  SearchIcon,
  WrapTextIcon,
  XIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  type CodeTokenKind,
  isXmlDocument,
  tokenizeXmlLine,
} from "@/lib/re-code-palette";
import {
  deriveEnclosingClassHint,
  extractAsmStickyScopes,
  extractCodeStickyScopes,
  getActiveStickyScopes,
  type StickyScope,
} from "@/lib/re-sticky-scroll";
import { type DisasmCodeKind, ENTRY_METHOD_RE } from "@/lib/re-symbol-colors";
import { cn } from "@/lib/utils";

// ---------------------------------------------------------------------------
// Read-Only Disassembly & Decompiled Pseudocode Viewer + Shared Syntax Engine
// - Shared tokenizers (`tokenizeCodeLine`, `parseAsmDocument`, `tokenClassName`)
//   are reused 1:1 by `/poc-render` (`<REPoCFrame>` / `<RECFGPocFrame>`).
// ---------------------------------------------------------------------------

export const BYTES_PER_LINE = 6;

const C_CONTROL_KEYWORDS = new Set([
  "if",
  "else",
  "for",
  "while",
  "do",
  "switch",
  "case",
  "default",
  "break",
  "continue",
  "return",
  "goto",
  "try",
  "catch",
  "finally",
  "throw",
  "throws",
  "foreach",
  "using",
  "namespace",
  "package",
  "import",
  "await",
  "yield",
  "lock",
  "new",
]);

const C_TYPE_KEYWORDS = new Set([
  "void",
  "bool",
  "boolean",
  "byte",
  "sbyte",
  "char",
  "short",
  "ushort",
  "int",
  "uint",
  "long",
  "ulong",
  "float",
  "double",
  "decimal",
  "string",
  "object",
  "var",
  "class",
  "interface",
  "public",
  "private",
  "protected",
  "internal",
  "sealed",
  "abstract",
  "virtual",
  "override",
  "async",
  "readonly",
  "final",
  "synchronized",
  "native",
  "extends",
  "implements",
  "this",
  "base",
  "super",
  "null",
  "ref",
  "out",
  "params",
  "signed",
  "unsigned",
  "const",
  "static",
  "extern",
  "volatile",
  "register",
  "inline",
  "struct",
  "union",
  "enum",
  "typedef",
  "sizeof",
  "alignof",
  "size_t",
  "ssize_t",
  "intptr_t",
  "uintptr_t",
  "ptrdiff_t",
  "uint8_t",
  "uint16_t",
  "uint32_t",
  "uint64_t",
  "int8_t",
  "int16_t",
  "int32_t",
  "int64_t",
  "pthread_t",
  "__int8",
  "__int16",
  "__int32",
  "__int64",
  "__int128",
  "__fastcall",
  "__cdecl",
  "__stdcall",
  "__thiscall",
  "__vectorcall",
  "__usercall",
  "__userpurge",
  "__noreturn",
  "__spoils",
  "true",
  "false",
  "NULL",
  "nullptr",
]);

const IDA_MACROS = new Set([
  "_BYTE",
  "_WORD",
  "_DWORD",
  "_QWORD",
  "_OWORD",
  "_TBYTE",
  "_UNKNOWN",
  "BYREF",
  "LODWORD",
  "HIDWORD",
  "LOWORD",
  "HIWORD",
  "LOBYTE",
  "HIBYTE",
  "SLOBYTE",
  "SHIBYTE",
  "SLOWORD",
  "SHIWORD",
  "SLODWORD",
  "SHIDWORD",
  "BYTE1",
  "BYTE2",
  "BYTE3",
  "BYTE4",
  "BYTE5",
  "BYTE6",
  "SBYTE1",
  "SBYTE2",
  "WORD1",
  "WORD2",
  "WORD3",
  "DWORD1",
  "DWORD2",
  "COERCE_FLOAT",
  "COERCE_DOUBLE",
  "COERCE_UNSIGNED_INT",
  "COERCE_UNSIGNED_INT64",
  "__PAIR64__",
  "__PAIR128__",
  "__ROL4__",
  "__ROR4__",
  "__ROL8__",
  "__ROR8__",
]);

const ASM_PREFIXES = new Set(["lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack", "data16", "rex.w"]);

export const ASM_BRANCH_OPS = new Set([
  "call",
  "callq",
  "jmp",
  "jmpq",
  "ljmp",
  "je",
  "jne",
  "jz",
  "jnz",
  "ja",
  "jae",
  "jb",
  "jbe",
  "jg",
  "jge",
  "jl",
  "jle",
  "js",
  "jns",
  "jo",
  "jno",
  "jp",
  "jnp",
  "jcxz",
  "jecxz",
  "jrcxz",
  "ret",
  "retq",
  "retn",
  "leave",
  "syscall",
  "sysenter",
  "int",
  "int3",
  "ud2",
  "b",
  "bl",
  "br",
  "blr",
  "cbz",
  "cbnz",
  "tbz",
  "tbnz",
  "b.eq",
  "b.ne",
  "b.gt",
  "b.lt",
  "b.ge",
  "b.le",
  "b.hi",
  "b.ls",
]);

const ASM_MOVE_OPS = new Set([
  "mov",
  "movq",
  "movl",
  "movw",
  "movb",
  "movabs",
  "movabsq",
  "movzx",
  "movzbl",
  "movzwl",
  "movsx",
  "movsxd",
  "movslq",
  "movaps",
  "movups",
  "movapd",
  "movupd",
  "movdqa",
  "movdqu",
  "movsd",
  "movss",
  "lea",
  "leaq",
  "push",
  "pushq",
  "pop",
  "popq",
  "xchg",
  "cmove",
  "cmovne",
  "cmovz",
  "cmovnz",
  "cmova",
  "cmovae",
  "cmovb",
  "cmovbe",
  "cmovg",
  "cmovge",
  "cmovl",
  "cmovle",
  "cmovs",
  "cmovns",
  "ldr",
  "ldrb",
  "ldrh",
  "ldp",
  "str",
  "strb",
  "strh",
  "stp",
  "adr",
  "adrp",
]);

const ASM_MEM_TYPES = new Set([
  "byte",
  "word",
  "dword",
  "qword",
  "xmmword",
  "ymmword",
  "zmmword",
  "tbyte",
  "ptr",
  "offset",
  "short",
  "near",
  "far",
  "proc",
  "endp",
  "db",
  "dw",
  "dd",
  "dq",
]);

const ASM_REGISTERS = new Set([
  "rax",
  "rbx",
  "rcx",
  "rdx",
  "rsi",
  "rdi",
  "rbp",
  "rsp",
  "rip",
  "r8",
  "r9",
  "r10",
  "r11",
  "r12",
  "r13",
  "r14",
  "r15",
  "eax",
  "ebx",
  "ecx",
  "edx",
  "esi",
  "edi",
  "ebp",
  "esp",
  "eip",
  "r8d",
  "r9d",
  "r10d",
  "r11d",
  "r12d",
  "r13d",
  "r14d",
  "r15d",
  "ax",
  "bx",
  "cx",
  "dx",
  "si",
  "di",
  "bp",
  "sp",
  "r8w",
  "r9w",
  "r10w",
  "r11w",
  "r12w",
  "r13w",
  "r14w",
  "r15w",
  "al",
  "bl",
  "cl",
  "dl",
  "ah",
  "bh",
  "ch",
  "dh",
  "sil",
  "dil",
  "bpl",
  "spl",
  "r8b",
  "r9b",
  "r10b",
  "r11b",
  "r12b",
  "r13b",
  "r14b",
  "r15b",
  "cs",
  "ds",
  "es",
  "fs",
  "gs",
  "ss",
  "lr",
  "fp",
  "pc",
  "xzr",
  "wzr",
  ...Array.from({ length: 32 }, (_, i) => `xmm${i}`),
  ...Array.from({ length: 32 }, (_, i) => `ymm${i}`),
  ...Array.from({ length: 31 }, (_, i) => `x${i}`),
  ...Array.from({ length: 31 }, (_, i) => `w${i}`),
]);

export type TokenKind = CodeTokenKind;

export { isXmlDocument, tokenizeXmlLine };

export interface CodeToken {
  kind: TokenKind;
  text: string;
  ident?: string;
  localLabel?: string;
  navTarget?: { va?: string; name?: string };
}

export type REIDAActionKind =
  | "rename"
  | "retype"
  | "comment"
  | "patch"
  | "undefine"
  | "make_code"
  | "make_func"
  | "make_data"
  | "make_offset"
  | "make_string";

export interface RECodeActionPayload {
  action: REIDAActionKind;
  language: "pseudocode" | "asm";
  va?: string; // e.g. "0x5cba3a"
  rawBytes?: string; // e.g. "48 81 EC C8 00 00 00"
  mnemonic?: string;
  rawOperands?: string; // e.g. "offset ZSTD_trace_decompress_end ; ..."
  tokenText?: string; // e.g. "v33" or "sub_646A80" or "main"
  tokenKind?: TokenKind;
  isLocalVar?: boolean;
  lineNumber?: number; // 1-based line number in current view (used for managed source comments)
}

// Disassembler-grade classification of function & symbol tokens (IDA Pro / Binja / JADX)
// Separates: User Functions (Gold/Blue) · Entry/Lifecycle (Emerald) · Native/Stdlib (Cyan) · OS/Dynamic APIs (Magenta/Pink)
const OS_API_NAMES = new Set([
  // Win32 / NT / GUI / Process / Sync / Registry / Crypto / WinHTTP / Injection / Anti-Debug
  "virtualalloc", "virtualallocex", "virtualprotect", "virtualprotectex", "virtualfree", "virtualquery", "virtualqueryex",
  "createthread", "createremotethread", "openprocess", "openthread", "writeprocessmemory", "readprocessmemory",
  "getcurrentprocess", "getcurrentprocessid", "getcurrentthread", "getcurrentthreadid",
  "terminateprocess", "terminatethread", "exitprocess", "exitthread", "getexitcodeprocess", "getexitcodethread",
  "resumethread", "suspendthread", "getthreadcontext", "setthreadcontext", "queueuserapc",
  "loadlibrary", "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "freelibrary",
  "getprocaddress", "getmodulehandle", "getmodulehandlea", "getmodulehandlew", "getmodulehandleexa", "getmodulehandleexw",
  "getmodulefilenamea", "getmodulefilenamew", "getcommandlinea", "getcommandlinew", "getstartupinfoa", "getstartupinfow",
  "isdebuggerpresent", "checkremotedebuggerpresent", "outputdebugstringa", "outputdebugstringw",
  "setunhandledexceptionfilter", "unhandledexceptionfilter", "addvectoredexceptionhandler", "raiseexception",
  "createprocessa", "createprocessw", "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw", "winexec",
  "shgetfolderpatha", "shgetfolderpathw", "urldownloadtofilea", "urldownloadtofilew",
  "createfilea", "createfilew", "readfile", "writefile", "deletefilea", "deletefilew",
  "copyfilea", "copyfilew", "movefilea", "movefilew", "movefileexa", "movefileexw",
  "createdirectorya", "createdirectoryw", "removedirectorya", "removedirectoryw",
  "getfileattributesa", "getfileattributesw", "setfileattributesa", "setfileattributesw",
  "getfilesize", "getfilesizeex", "setfilepointer", "setfilepointerex", "flushfilebuffers",
  "createfilemappinga", "createfilemappingw", "mapviewoffile", "unmapviewoffile",
  "closehandle", "duplicatehandle", "deviceiocontrol", "findfirstfilea", "findfirstfilew", "findnextfilea", "findnextfilew", "findclose",
  "getsystemdirectorya", "getsystemdirectoryw", "getwindowsdirectorya", "getwindowsdirectoryw",
  "gettemppatha", "gettemppathw", "gettempfilenamea", "gettempfilenamew",
  "getenvironmentvariablea", "getenvironmentvariablew", "expandenvironmentstringsa", "expandenvironmentstringsw",
  "getcomputernamea", "getcomputernamew", "getusernamea", "getusernamew", "getversionexa", "getversionexw",
  "getsysteminfo", "getnativesysteminfo", "getlasterror", "setlasterror", "sleepex",
  "heapalloc", "heapfree", "heaprealloc", "getprocessheap", "localalloc", "localfree",
  "globalalloc", "globalfree", "globallock", "globalunlock",
  "createmutexa", "createmutexw", "openmutexa", "openmutexw", "releasemutex",
  "createeventa", "createeventw", "setevent", "resetevent", "waitforsingleobject", "waitformultipleobjects",
  "initializecriticalsection", "entercriticalsection", "leavecriticalsection", "deletecriticalsection",
  "createpipe", "createnamedpipea", "createnamedpipew", "connectnamedpipe", "callnamedpipea", "callnamedpipew", "waitnamedpipea", "waitnamedpipew",
  "widechartomultibyte", "multibytetowidechar",
  "lstrcmpa", "lstrcmpw", "lstrcmpia", "lstrcmpiw", "lstrcpya", "lstrcpyw", "lstrcata", "lstrcatw", "lstrlena", "lstrlenw", "wsprintfa", "wsprintfw",
  "getstdhandle", "writeconsolea", "writeconsolew", "readconsolea", "readconsolew", "allocconsole", "freeconsole",
  "createtoolhelp32snapshot", "process32first", "process32firstw", "process32next", "process32nextw",
  "module32first", "module32firstw", "module32next", "module32nextw",
  "openprocesstoken", "adjusttokenprivileges", "lookupprivilegevaluea", "lookupprivilegevaluew", "gettokeninformation",
  "openscmanagera", "openscmanagerw", "createservicea", "createservicew", "openservicea", "openservicew", "startservicea", "startservicew", "closeservicehandle",
  "findresourcea", "findresourcew", "loadresource", "lockresource", "sizeofresource",
  "messageboxa", "messageboxw", "messageboxexa", "messageboxexw",
  "registerclassa", "registerclassw", "registerclassexa", "registerclassexw",
  "createwindowexa", "createwindowexw", "destroywindow", "showwindow", "updatewindow", "movewindow", "setwindowpos", "enablewindow",
  "defwindowproca", "defwindowprocw", "getmessagea", "getmessagew", "peekmessagea", "peekmessagew",
  "translatemessage", "dispatchmessagea", "dispatchmessagew", "postquitmessage",
  "sendmessagea", "sendmessagew", "postmessagea", "postmessagew",
  "getwindowtexta", "getwindowtextw", "setwindowtexta", "setwindowtextw", "getwindowtextlengtha", "getwindowtextlengthw",
  "getdlgitem", "getdlgitemtexta", "getdlgitemtextw", "setdlgitemtexta", "setdlgitemtextw", "dialogboxparama", "dialogboxparamw", "enddialog",
  "beginpaint", "endpaint", "invalidaterect", "getclientrect", "getwindowrect",
  "loadicona", "loadiconw", "loadcursora", "loadcursorw", "loadstringa", "loadstringw",
  "settimer", "killtimer", "getsystemmetrics", "findwindowa", "findwindoww", "enumwindows",
  "openclipboard", "closeclipboard", "getclipboarddata", "setclipboarddata",
  "getdc", "releasedc", "bitblt", "createcompatibledc", "createcompatiblebitmap", "selectobject", "deleteobject", "deletedc",
  "coinitialize", "coinitializeex", "cocreateinstance", "couninitialize",
  "regopenkeyexa", "regopenkeyexw", "regsetvalueexa", "regsetvalueexw", "regqueryvalueexa", "regqueryvalueexw", "regclosekey",
  "internetopena", "internetopenw", "internetopenurla", "internetopenurlw", "internetreadfile", "internetclosehandle",
  "winhttpopen", "winhttpconnect", "winhttpopenrequest", "winhttpsendrequest", "winhttpreceiveresponse", "winhttpreaddata", "winhttpclosehandle",
  "wsastartup", "wsacleanup", "wsasocket", "wsasocketa", "wsasocketw", "setwindowshookexa", "setwindowshookexw", "callnexthookex", "unhookwindowshookex",
  "getasynckeystate", "getkeystate", "getforegroundwindow", "gettickcount", "gettickcount64", "queryperformancecounter", "getsystemtime", "getlocaltime",
  "cryptacquirecontexta", "cryptacquirecontextw", "cryptdecrypt", "cryptencrypt", "cryptcreatehash", "crypthashdata", "cryptderivekey", "cryptreleasecontext",
  "bcryptopenalgorithmprovider", "bcryptdecrypt", "bcryptencrypt", "bcryptgeneratesymmetrickey", "bcryptclosealgorithmprovider",
  // POSIX / Linux syscalls & dynamic loader
  "syscall", "ptrace", "dlopen", "dlsym", "dlclose", "mmap", "munmap", "mprotect",
  "fork", "vfork", "execve", "execvp", "execl", "system", "popen", "kill", "prctl",
  "socket", "connect", "bind", "listen", "accept", "send", "sendto", "recv", "recvfrom",
  "setsockopt", "getsockopt", "getaddrinfo", "ioctl", "chmod", "chown", "unlink", "openat", "readlink",
  // Android / Java / .NET OS, Reflection, Crypto, Network & Security APIs
  "isdebuggerconnected", "killprocess", "mypid", "forname", "getdeclaredmethod", "getdeclaredfield",
  "getdeclaredconstructor", "getmethod", "getfield", "setaccessible", "invoke", "newinstance",
  "getinstance", "dofinal", "digest", "openconnection", "setrequestmethod", "setrequestproperty",
  "getresponsecode", "getinputstream", "getoutputstream", "geterrorstream", "disconnect",
  "getruntime", "exec", "loadlibrary", "startactivity", "startservice", "startforegroundservice",
  "sendbroadcast", "registerreceiver", "unregisterreceiver", "getsystemservice", "getpackagemanager",
  "getpackageinfo", "checkselfpermission", "requestpermissions", "openfileoutput", "openfileinput",
  "getsharedpreferences", "getcontentresolver", "establish", "addaddress", "adddnsserver",
  "addroute", "addallowedapplication", "adddisallowedapplication", "protect", "setsession",
  "createnotificationchannel", "notify", "loadurl", "evaluatejavascript", "addjavascriptinterface",
  "setjavascriptenabled", "performglobalaction", "getrootinactivewindow", "findaccessibilitynodeinfosbytext",
  "findaccessibilitynodeinfosbyviewid", "performaction", "halt",
  "dexclassloader", "inmemorydexclassloader", "pathclassloader", "basedexclassloader",
  "processbuilder", "httpurlconnection", "httpsurlconnection", "sslsocket", "dexfile",
]);

const OS_API_PREFIX_RE =
  /^(?:__imp_|imp_|j_imp_|plt_|Nt[A-Z]|Zw[A-Z]|Rtl[A-Z]|Ldr[A-Z]|Crypt[A-Z]|BCrypt[A-Z]|WinHttp[A-Z]|Internet[A-Z]|Http[A-Z]|WSA[A-Z]|Reg(?:Open|Set|Query|Create|Delete)[A-Z])/;

const STD_LIB_FUNC_NAMES = new Set([
  // C / C++ standard library & runtime
  "malloc", "calloc", "realloc", "free", "memcpy", "memmove", "memset", "memcmp", "memchr",
  "strlen", "strnlen", "strcpy", "strncpy", "strcat", "strncat", "strcmp", "strncmp", "strcasecmp",
  "strchr", "strrchr", "strstr", "strtok", "strtol", "strtoul", "atoi", "atol", "atof",
  "printf", "fprintf", "sprintf", "snprintf", "vsnprintf", "puts", "putchar", "scanf", "sscanf",
  "fopen", "fclose", "fread", "fwrite", "fseek", "ftell", "fflush", "fgets", "feof", "ferror",
  "qsort", "bsearch", "rand", "srand", "time", "clock", "gettimeofday", "sleep", "usleep", "nanosleep",
  "pthread_create", "pthread_join", "pthread_mutex_lock", "pthread_mutex_unlock",
  "exit", "abort", "atexit", "__stack_chk_fail", "__assert_fail", "__cxa_throw", "__cxa_begin_catch",
  // Java / Kotlin / .NET common runtime & IO library methods
  "tostring", "valueof", "getbytes", "tochararray", "equals", "equalsignorecase", "compareto",
  "contains", "startswith", "endswith", "indexof", "lastindexof", "substring", "split",
  "replace", "replaceall", "trim", "tolowercase", "touppercase", "isempty", "length", "size",
  "charat", "format", "matches", "append", "insert", "delete", "clear", "add", "addall", "remove",
  "get", "set", "put", "putall", "containskey", "containsvalue", "keyset", "entryset", "values",
  "iterator", "hasnext", "next", "toarray", "aslist", "sort", "copyof", "copyofrange", "arraycopy",
  "fill", "write", "read", "flush", "close", "skip", "available", "mark", "reset",
  "getpath", "getabsolutepath", "getcanonicalpath", "getname", "getparent", "getparentfile",
  "exists", "isfile", "isdirectory", "mkdir", "mkdirs", "listfiles", "renameto", "createnewfile",
  "getfd", "sync", "tobytearray", "wrap", "allocate", "order", "flip", "rewind", "array",
  "getint", "getlong", "getshort", "putint", "putlong", "putstring", "putboolean", "getstring",
  "getboolean", "edit", "apply", "commit", "currenttimemillis", "nanotime", "start", "join",
  "interrupt", "isalive", "currentthread", "getmessage", "printstacktrace", "getcause",
  "getclass", "getsimplename", "getsuperclass", "getclassloader", "getfilesdir", "getcachedir",
  "getdir", "getassets", "open", "list", "getpackagename", "getapplicationcontext", "getapplicationinfo",
  "getresources", "decode", "encode", "encodetostring", "parseint", "parselong", "tohexstring",
  "min", "max", "abs", "floor", "ceil", "round", "update", "init",
]);

const OS_OWNER_CLASSES = new Set([
  "debug", "process", "runtime", "system", "class", "dexclassloader", "inmemorydexclassloader",
  "cipher", "messagedigest", "mac", "secretkeyfactory", "activitymanager", "packagemanager",
  "telephonymanager", "connectivitymanager", "settings", "binder", "parcel", "log",
  "httpurlconnection", "httpsurlconnection", "url", "socket", "marshal", "assembly",
]);

function classifyCallTokenKind(
  tok: string,
  prevOwner?: string,
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>,
): "entry_func" | "func" | "lib_func" | "import_sym" {
  const lower = tok.toLowerCase();
  if (symbolKinds) {
    const qualified = prevOwner ? symbolKinds.get(`${prevOwner.toLowerCase()}.${lower}`) : undefined;
    const direct = qualified ?? symbolKinds.get(lower);
    if (direct === "entry") return "entry_func";
    if (direct === "native_lib") return "lib_func";
    if (direct === "dynamic_api") return "import_sym";
    if (direct === "user") return "func";
  }
  if (ENTRY_METHOD_RE.test(tok)) return "entry_func";
  if (OS_API_PREFIX_RE.test(tok) || OS_API_NAMES.has(lower)) return "import_sym";
  if (prevOwner && OS_OWNER_CLASSES.has(prevOwner.toLowerCase())) return "import_sym";
  if (STD_LIB_FUNC_NAMES.has(lower) || /^(?:_Z[A-Z0-9]|std::|j_(?:mem|str|m?alloc|free|printf))/.test(tok)) {
    return "lib_func";
  }
  return "func";
}

const SENTINEL_HEX_CONSTANTS = new Set<bigint>([
  BigInt("0x7fff"),
  BigInt("0x8000"),
  BigInt("0xfffe"),
  BigInt("0xffff"),
  BigInt("0x7fffffff"),
  BigInt("0x80000000"),
  BigInt("0xfffffffe"),
  BigInt("0xffffffff"),
  BigInt("0x7fffffffffffffff"),
  BigInt("0x8000000000000000"),
  BigInt("0xfffffffffffffffe"),
  BigInt("0xffffffffffffffff"),
]);

function isNavigableHexAddress(bi: bigint | null): bi is bigint {
  return bi !== null && bi >= BigInt(0x1000) && !SENTINEL_HEX_CONSTANTS.has(bi);
}

const C_TOKEN_RE =
  /(\/\/.*$|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|@[A-Za-z_][A-Za-z0-9_]*|\b0x[0-9a-fA-F]+(?:u|U|l|L|ll|LL|ull|ULL|i64)?\b|\b\d+(?:u|U|l|L|ll|LL|ull|ULL|i64)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b|->|==|!=|<=|>=|&&|\|\||<<|>>|[{}()[\];,*&+\-/<>=!~^?:]+)/gm;

export function tokenizePseudocodeLine(
  rawLine: string,
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>,
  tabSpaces = "  ",
): CodeToken[] {
  const line = rawLine.replace(/\t/g, tabSpaces);
  const out: CodeToken[] = [];
  let lastIdx = 0;
  C_TOKEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null = C_TOKEN_RE.exec(line);

  while (m !== null) {
    if (m.index > lastIdx) {
      out.push({ kind: "plain", text: line.slice(lastIdx, m.index) });
    }
    const tok = m[0];
    const afterIdx = m.index + tok.length;

    if (tok.startsWith("//") || tok.startsWith("/*")) {
      const isDecoded = /^\/\/\s*(?:decoded:|->\s)/i.test(tok);
      out.push({ kind: isDecoded ? "decoded_comment" : "comment", text: tok });
    } else if (tok.startsWith('"') || tok.startsWith("'")) {
      out.push({ kind: "string", text: tok });
    } else if (tok.startsWith("@")) {
      out.push({ kind: "annotation", text: tok });
    } else if (/^0x[0-9a-fA-F]+/i.test(tok)) {
      const hexClean = tok.match(/^0x[0-9a-fA-F]+/i)?.[0] ?? tok;
      const bi = parseHexToBigInt(hexClean);
      if (isNavigableHexAddress(bi)) {
        const norm = `0x${bi.toString(16)}`;
        out.push({ kind: "addr_ref", text: tok, ident: norm, navTarget: { va: norm } });
      } else {
        out.push({ kind: "number", text: tok });
      }
    } else if (/^\d/.test(tok)) {
      out.push({ kind: "number", text: tok });
    } else if (/^[A-Za-z_]/.test(tok)) {
      const rest = line.slice(afterIdx);
      const isCall = /^\s*\(/.test(rest);
      const lower = tok.toLowerCase();
      // Inspect preceding non-whitespace tokens for `new ClassName(` or `Owner.method(`
      let prevNonWs: CodeToken | undefined;
      let prevPrevNonWs: CodeToken | undefined;
      for (let i = out.length - 1; i >= 0; i--) {
        if (out[i].text.trim().length > 0) {
          if (!prevNonWs) prevNonWs = out[i];
          else {
            prevPrevNonWs = out[i];
            break;
          }
        }
      }
      const prevOwner =
        (prevNonWs?.text === "." || prevNonWs?.text === "->" || prevNonWs?.text === "::") &&
        prevPrevNonWs &&
        /^[A-Za-z_][A-Za-z0-9_]*$/.test(prevPrevNonWs.text)
          ? prevPrevNonWs.text
          : undefined;

      if (C_CONTROL_KEYWORDS.has(tok)) {
        out.push({ kind: "control", text: tok });
      } else if (C_TYPE_KEYWORDS.has(tok)) {
        out.push({ kind: "type", text: tok });
      } else if (IDA_MACROS.has(tok)) {
        out.push({ kind: "macro", text: tok });
      } else if (/^(?:qword_|dword_|word_|byte_|off_|unk_|stru_|asc_|xmmword_)/i.test(tok)) {
        const hexSuffix = tok.match(/_([0-9a-fA-F]{5,16})$/)?.[1];
        out.push({
          kind: "global_sym",
          text: tok,
          ident: lower,
          navTarget: hexSuffix ? { va: `0x${hexSuffix}` } : undefined,
        });
      } else if (/^(?:sub_|fcn_|j_sub_)[0-9a-fA-F]{4,16}$/i.test(tok)) {
        const hexPart = tok.replace(/^(?:j_)?(?:sub_|fcn_)/i, "");
        out.push({
          kind: "sub_ref",
          text: tok,
          ident: lower,
          navTarget: { va: `0x${hexPart}`, name: tok },
        });
      } else if (isCall && prevNonWs?.text === "new" && /^[A-Z][A-Za-z0-9_]*$/.test(tok)) {
        const isDynamicLoader = OS_API_NAMES.has(lower);
        out.push({
          kind: isDynamicLoader ? "import_sym" : "class_ref",
          text: tok,
          ident: lower,
          navTarget: tok.length >= 2 ? { name: tok } : undefined,
        });
      } else if (isCall) {
        const callKind = classifyCallTokenKind(tok, prevOwner, symbolKinds);
        out.push({
          kind: callKind,
          text: tok,
          ident: lower,
          navTarget: tok.length >= 2 ? { name: tok } : undefined,
        });
      } else if (/^[A-Z][A-Z0-9_]{2,}$/.test(tok) && !/^[A-Z]+$/.test(tok.replace(/_/g, ""))) {
        // ALL_CAPS_CONSTANTS (e.g. UTF_8, MODE_PRIVATE)
        out.push({ kind: "global_sym", text: tok, ident: lower });
      } else if (/^[A-Z][A-Za-z0-9_]*[a-z][A-Za-z0-9_]*$/.test(tok)) {
        // PascalCase Class / Type references (e.g. File, FileOutputStream, Throwable, HmacAesDecryptor)
        const isQualifiedRef = /^\s*\./.test(rest) || prevNonWs?.text === "new";
        out.push({
          kind: "class_ref",
          text: tok,
          ident: lower,
          navTarget: isQualifiedRef && tok.length >= 3 ? { name: tok } : undefined,
        });
      } else {
        out.push({
          kind: "var",
          text: tok,
          ident: lower,
        });
      }
    } else {
      out.push({ kind: "op", text: tok });
    }

    lastIdx = afterIdx;
    m = C_TOKEN_RE.exec(line);
  }

  if (lastIdx < line.length) {
    out.push({ kind: "plain", text: line.slice(lastIdx) });
  }
  return out;
}

const ASM_OPERAND_RE =
  /(;.*$|#.*$|'(?:\\.|[^'\\])*'|<[^>\n]+>|\b0x[0-9a-fA-F]+\b|-?\b0?[0-9a-fA-F]+h\b|\b(?:sub_|fcn_|j_sub_)[0-9a-fA-F]{4,16}\b|\b(?:loc_|locret_)[0-9a-fA-F]{4,16}\b|\b(?:var_|arg_)[0-9a-fA-F]+\b|\b[A-Za-z_][A-Za-z0-9_.]*\b|\b\d+\b|[\[\]+*\-,:=])/g;

export function tokenizeAsmOperands(
  rawSrc: string,
  knownFrameVars?: Set<string>,
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>,
): CodeToken[] {
  const src = rawSrc.replace(/\t+/g, " ").replace(/\s{2,}/g, " ").trim();
  if (!src) return [];
  const out: CodeToken[] = [];
  let lastIdx = 0;
  ASM_OPERAND_RE.lastIndex = 0;
  let m: RegExpExecArray | null = ASM_OPERAND_RE.exec(src);

  while (m !== null) {
    if (m.index > lastIdx) {
      out.push({ kind: "plain", text: src.slice(lastIdx, m.index) });
    }
    const tok = m[0];
    const lower = tok.toLowerCase();

    if (tok.startsWith(";") || tok.startsWith("#")) {
      out.push({ kind: "comment", text: tok });
    } else if (tok.startsWith("'") && tok.endsWith("'")) {
      out.push({ kind: "string", text: tok });
    } else if (tok.startsWith("<") && tok.endsWith(">")) {
      const inner = tok.slice(1, -1);
      const baseSym = inner.split("+")[0];
      const isPlt = /@plt$/i.test(baseSym);
      const cleanBase = baseSym.replace(/@plt$/i, "");
      const isNav = !cleanBase.startsWith(".") && cleanBase.length >= 2;
      const symKind = isPlt
        ? "import_sym"
        : isNav
          ? classifyCallTokenKind(cleanBase, undefined, symbolKinds)
          : "comment";
      out.push({
        kind: symKind === "func" && /^(?:sub_|fcn_)/i.test(cleanBase) ? "sub_ref" : symKind,
        text: tok,
        ident: isNav ? cleanBase.toLowerCase() : undefined,
        navTarget: isNav ? { name: cleanBase } : undefined,
      });
    } else if (/^0x[0-9a-fA-F]+$/i.test(tok)) {
      const bi = parseHexToBigInt(tok);
      if (isNavigableHexAddress(bi)) {
        const norm = `0x${bi.toString(16)}`;
        out.push({ kind: "addr_ref", text: tok, ident: norm, navTarget: { va: norm } });
      } else {
        out.push({ kind: "number", text: tok });
      }
    } else if (/^-?0?[0-9a-fA-F]+h$/i.test(tok) && /\d/.test(tok[0] === "-" ? tok.slice(1) : tok)) {
      out.push({ kind: "number", text: tok });
    } else if (/^(?:sub_|fcn_|j_sub_)[0-9a-fA-F]{4,16}$/i.test(tok)) {
      const hexPart = tok.replace(/^(?:j_)?(?:sub_|fcn_)/i, "");
      out.push({ kind: "sub_ref", text: tok, ident: lower, navTarget: { va: `0x${hexPart}`, name: tok } });
    } else if (/^(?:loc_|locret_)[0-9a-fA-F]{4,16}$/i.test(tok)) {
      out.push({ kind: "label_ref", text: tok, ident: lower, localLabel: lower });
    } else if (/^(?:var_|arg_)[0-9a-fA-F]+$/i.test(tok)) {
      out.push({ kind: "stack_var", text: tok, ident: lower });
    } else if (/^(?:qword_|dword_|word_|byte_|off_|unk_|stru_|asc_|xmmword_)[0-9a-fA-F]+$/i.test(tok) || lower.endsWith("_ptr")) {
      const hexSuffix = tok.match(/_([0-9a-fA-F]{5,16})$/)?.[1];
      out.push({
        kind: "global_sym",
        text: tok,
        ident: lower,
        navTarget: hexSuffix ? { va: `0x${hexSuffix}` } : undefined,
      });
    } else if (ASM_REGISTERS.has(lower)) {
      out.push({ kind: "asm_reg", text: tok, ident: lower });
    } else if (ASM_MEM_TYPES.has(lower)) {
      out.push({ kind: "macro", text: tok });
    } else if (/^\d+$/.test(tok)) {
      out.push({ kind: "number", text: tok });
    } else if (/^[A-Za-z_]/.test(tok)) {
      const baseIdent = lower.split(".")[0];
      if (knownFrameVars?.has(baseIdent)) {
        out.push({ kind: "stack_var", text: tok, ident: baseIdent });
      } else {
        // Highlight imported symbols (offset/IAT/Win32/POSIX), native libs (FLIRT/stdlib), entry points, and user functions distinctly!
        const prevNonWs = [...out].reverse().find((t) => t.text.trim().length > 0);
        const isOffsetImport =
          prevNonWs?.text.toLowerCase() === "offset" &&
          !/^(?:sub_|fcn_|loc_|off_|unk_|asc_|stru_|byte_|word_|dword_|qword_)/i.test(tok);
        const resolvedKind = isOffsetImport
          ? "import_sym"
          : classifyCallTokenKind(tok, undefined, symbolKinds);
        out.push({
          kind: resolvedKind,
          text: tok,
          ident: lower,
          navTarget: tok.length >= 2 && !tok.includes(".") ? { name: tok } : undefined,
        });
      }
    } else {
      out.push({ kind: "op", text: tok });
    }

    lastIdx = m.index + tok.length;
    m = ASM_OPERAND_RE.exec(src);
  }
  if (lastIdx < src.length) {
    out.push({ kind: "plain", text: src.slice(lastIdx) });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Structured IDA Pro Disassembly Rows (with 6-byte downward continuation!)
// ---------------------------------------------------------------------------
export type StructuredAsmRow =
  | {
      type: "insn";
      va: number;
      vaHex: string;
      addr: string;
      bytes: string; // At most 6 bytes (`XX XX XX XX XX XX`)
      fullBytes: string; // Full instruction bytes for patching/copy
      dataLabel?: string; // Optional IDA inline data label (e.g. `off_1426420`, `asc_402010`)
      mnemonic: string;
      opKind: TokenKind;
      operands: CodeToken[];
      rawOperands: string;
      rawText: string;
    }
  | {
      type: "bytes_cont";
      va: number;
      vaHex: string;
      addr: string;
      bytes: string;
      rawText: string;
    }
  | {
      type: "stub_def";
      va: number;
      vaHex: string;
      addr: string;
      varName: string;
      rhsTokens: CodeToken[];
      rawText: string;
    }
  | {
      type: "proc_dir";
      va: number;
      vaHex: string;
      addr: string;
      symName: string;
      directive: string;
      rawText: string;
    }
  | {
      type: "label";
      va: number;
      vaHex: string;
      addr: string;
      labelName: string;
      labelId: string;
      xrefComment: string;
      rawText: string;
    }
  | {
      type: "addr_comment";
      va: number;
      vaHex: string;
      addr: string;
      comment: string;
      rawText: string;
    }
  | {
      type: "addr_blank";
      va: number;
      vaHex: string;
      addr: string;
      rawText: string;
    }
  | {
      type: "banner";
      tokens: CodeToken[];
      rawText: string;
    };

const IDA_PREFIX_LINE_RE = /^([.A-Za-z0-9_$-]+):([0-9a-fA-F]{6,16})(?:\t(.*)|\s+(.*))?$/;
const STUB_DEF_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/;
const PROC_DIR_RE = /^([A-Za-z_.$?@][A-Za-z0-9_.$?@]*)\s+(proc\s+near|proc\s+far|endp)$/i;
const LOCAL_LABEL_RE = /^([A-Za-z_][A-Za-z0-9_]*):(?:\s*(;.*))?$/i;
const ASM_LABEL_HDR_RE = /^([0-9a-fA-F]{6,16})\s+(<[^>]+>:)\s*$/;
const HEX_BYTES_SEQ_RE = /^([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)$/;

export function parseHexToBigInt(raw?: string): bigint | null {
  if (!raw) return null;
  const clean = raw.split("#")[0].trim().replace(/^0x/i, "");
  if (!clean || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  try {
    return BigInt(`0x${clean}`);
  } catch {
    return null;
  }
}

export function normVaHex(raw?: string | bigint): string | null {
  if (typeof raw === "bigint") return `0x${raw.toString(16)}`;
  const bi = parseHexToBigInt(raw);
  return bi !== null ? `0x${bi.toString(16)}` : null;
}

const MAX_U32_BIG = BigInt("0xffffffff");

function fmtSecAddr(sec: string, va: bigint): string {
  const hex =
    va > MAX_U32_BIG
      ? va.toString(16).toUpperCase().padStart(16, "0")
      : va.toString(16).toUpperCase().padStart(8, "0");
  return `${sec}:${hex}`;
}

function classifyMnemonic(mnemonic: string): TokenKind {
  const parts = mnemonic.trim().toLowerCase().split(/\s+/);
  const primary = parts[parts.length - 1] || "";
  if (primary === "db" || primary === "dw" || primary === "dd" || primary === "dq") return "macro";
  if (ASM_BRANCH_OPS.has(primary)) return "asm_branch";
  if (ASM_MOVE_OPS.has(primary)) return "asm_move";
  return "asm_alu";
}

function emitInsnWithByteWrap(
  out: StructuredAsmRow[],
  sec: string,
  baseVA: bigint,
  byteList: string[],
  mnemonic: string,
  operandStr: string,
  rawLine: string,
  knownFrameVars: Set<string>,
  dataLabel?: string,
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>,
) {
  const upperBytes = byteList.map((b) => b.toUpperCase());
  const firstChunk = upperBytes.slice(0, BYTES_PER_LINE).join(" ");
  const fullBytes = upperBytes.join(" ");
  out.push({
    type: "insn",
    va: Number(baseVA),
    vaHex: `0x${baseVA.toString(16)}`,
    addr: fmtSecAddr(sec, baseVA),
    bytes: firstChunk,
    fullBytes,
    dataLabel: dataLabel || undefined,
    mnemonic,
    opKind: classifyMnemonic(mnemonic),
    operands: tokenizeAsmOperands(operandStr, knownFrameVars, symbolKinds),
    rawOperands: operandStr,
    rawText: rawLine,
  });

  for (let offset = BYTES_PER_LINE; offset < upperBytes.length; offset += BYTES_PER_LINE) {
    const chunk = upperBytes.slice(offset, offset + BYTES_PER_LINE).join(" ");
    const cva = baseVA + BigInt(offset);
    out.push({
      type: "bytes_cont",
      va: Number(cva),
      vaHex: `0x${cva.toString(16)}`,
      addr: fmtSecAddr(sec, cva),
      bytes: chunk,
      rawText: "",
    });
  }
}

export function parseAsmDocument(
  code: string,
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>,
): StructuredAsmRow[] {
  const lines = code.replace(/\r\n/g, "\n").split("\n");
  const knownFrameVars = new Set<string>();

  for (const rawLine of lines) {
    const pm = rawLine.match(IDA_PREFIX_LINE_RE);
    if (pm && pm[4]) {
      const sm = pm[4].trim().match(STUB_DEF_RE);
      if (sm) knownFrameVars.add(sm[1].toLowerCase());
    }
  }

  const out: StructuredAsmRow[] = [];

  for (const line of lines) {
    const trimEnd = line.trimEnd();
    const trim = trimEnd.trim();
    if (!trim) {
      out.push({ type: "banner", tokens: [], rawText: "" });
      continue;
    }

    const idaMatch = trimEnd.match(IDA_PREFIX_LINE_RE);
    if (idaMatch) {
      const sec = idaMatch[1];
      const baseVABig = parseHexToBigInt(idaMatch[2]) ?? BigInt(0);
      const baseVA = Number(baseVABig);
      const vaHex = `0x${baseVABig.toString(16)}`;
      const addrStr = fmtSecAddr(sec, baseVABig);

      if (idaMatch[3] !== undefined) {
        const cols = idaMatch[3].split("\t");
        const bytesRaw = (cols[0] ?? "").trim();
        let dataLabel = "";
        let mnemonic = (cols[1] ?? "").trim();
        let operandStr = (cols.slice(2).join(" ") ?? "").trim();
        // Recognize 4-column IDA data rows: <BYTES>\t<LABEL>\t<db|dw|dd|dq|align>\t<OPERANDS>
        if (
          cols.length >= 4 &&
          /^[A-Za-z_.$?@][A-Za-z0-9_.$?@]*$/.test(mnemonic) &&
          /^(?:db|dw|dd|dq|align)$/i.test((cols[2] ?? "").trim())
        ) {
          dataLabel = mnemonic;
          mnemonic = (cols[2] ?? "").trim();
          operandStr = cols.slice(3).join(" ").trim();
        }
        const byteList = bytesRaw ? bytesRaw.split(/\s+/).filter(Boolean) : [];
        if (mnemonic) {
          emitInsnWithByteWrap(out, sec, baseVABig, byteList, mnemonic, operandStr, trimEnd, knownFrameVars, dataLabel, symbolKinds);
          continue;
        }
      }

      const rest = (idaMatch[4] ?? "").trim();
      if (!rest) {
        out.push({ type: "addr_blank", va: baseVA, vaHex, addr: addrStr, rawText: trimEnd });
        continue;
      }
      if (rest.startsWith(";")) {
        out.push({ type: "addr_comment", va: baseVA, vaHex, addr: addrStr, comment: rest, rawText: trimEnd });
        continue;
      }
      const procMatch = rest.match(PROC_DIR_RE);
      if (procMatch) {
        out.push({
          type: "proc_dir",
          va: baseVA,
          vaHex,
          addr: addrStr,
          symName: procMatch[1],
          directive: procMatch[2].replace(/\s+/g, " "),
          rawText: trimEnd,
        });
        continue;
      }
      const stubMatch = rest.match(STUB_DEF_RE);
      if (stubMatch) {
        out.push({
          type: "stub_def",
          va: baseVA,
          vaHex,
          addr: addrStr,
          varName: stubMatch[1],
          rhsTokens: tokenizeAsmOperands(`= ${stubMatch[2]}`, knownFrameVars, symbolKinds),
          rawText: trimEnd,
        });
        continue;
      }
      const lblMatch = rest.match(LOCAL_LABEL_RE);
      if (lblMatch) {
        out.push({
          type: "label",
          va: baseVA,
          vaHex,
          addr: addrStr,
          labelName: lblMatch[1],
          labelId: lblMatch[1].toLowerCase(),
          xrefComment: lblMatch[2] ?? "",
          rawText: trimEnd,
        });
        continue;
      }
    }

    const hdr = trim.match(ASM_LABEL_HDR_RE);
    if (hdr) {
      const vaBig = parseHexToBigInt(hdr[1]) ?? BigInt(0);
      out.push({
        type: "banner",
        rawText: trim,
        tokens: [
          { kind: "asm_addr", text: `${fmtSecAddr(".text", vaBig)} ` },
          { kind: "func", text: hdr[2] },
        ],
      });
      continue;
    }

    if (trim.startsWith(";") || trim.startsWith("#")) {
      out.push({ type: "banner", rawText: trim, tokens: [{ kind: "comment", text: trim }] });
      continue;
    }

    const colonIdx = trim.indexOf(":");
    if (colonIdx > 0 && colonIdx <= 20) {
      const addrCand = trim.slice(0, colonIdx).trim();
      if (/^(?:0x)?[0-9a-fA-F]{4,16}$/i.test(addrCand)) {
        const baseVABig = parseHexToBigInt(addrCand) ?? BigInt(0);
        let after = trim.slice(colonIdx + 1).trimStart();
        let byteList: string[] = [];

        const tabParts = after.split("\t");
        if (tabParts.length >= 2 && HEX_BYTES_SEQ_RE.test(tabParts[0].trim())) {
          byteList = tabParts[0].trim().split(/\s+/);
          after = tabParts.slice(1).join(" ").trimStart();
        } else {
          const byteMatch = after.match(/^((?:[0-9a-fA-F]{2}\s+){1,15})\s+([A-Za-z].*)$/);
          if (byteMatch) {
            byteList = byteMatch[1].trim().split(/\s+/);
            after = byteMatch[2].trimStart();
          }
        }

        const normalizedAfter = after.replace(/\t+/g, " ").trim();
        const words = normalizedAfter.split(/\s+/);
        if (words.length > 0 && /^[A-Za-z.]/.test(words[0])) {
          let mnemonic = words[0];
          let restStartIdx = 1;
          if (ASM_PREFIXES.has(words[0].toLowerCase()) && words.length >= 2 && /^[A-Za-z.]/.test(words[1])) {
            mnemonic = `${words[0]} ${words[1]}`;
            restStartIdx = 2;
          }
          let operandStr = "";
          const mPos = normalizedAfter.indexOf(words[restStartIdx - 1]);
          if (mPos >= 0) {
            operandStr = normalizedAfter.slice(mPos + words[restStartIdx - 1].length).trimStart();
          }
          emitInsnWithByteWrap(out, ".text", baseVABig, byteList, mnemonic, operandStr, line, knownFrameVars, undefined, symbolKinds);
          continue;
        }
      }
    }

    out.push({ type: "banner", rawText: line, tokens: tokenizeAsmOperands(line, knownFrameVars, symbolKinds) });
  }

  return out;
}

/** Shared single-line tokenizer for pseudocode (C/Java/C#/Go/Rust) and XML manifests. */
export function tokenizeCodeLine(
  rawLine: string,
  isXml: boolean,
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>,
  tabSpaces = "  ",
): CodeToken[] {
  if (isXml) {
    return tokenizeXmlLine(rawLine, tabSpaces);
  }
  return tokenizePseudocodeLine(rawLine, symbolKinds, tabSpaces);
}

// Unified GitHub Light & Dark token palette (synced 1:1 with `RE_CODE_PALETTE` in `@/lib/re-code-palette`)
// NOTE: `asm_addr` and `asm_bytes` are FULLY selectable & copyable (NO `select-none`!).
export function tokenClassName(kind: TokenKind): string {
  switch (kind) {
    case "comment":
      return "italic text-[#57606a] dark:text-[#8b949e]";
    case "decoded_comment":
      return "italic font-medium text-[#0f766e] dark:text-[#4ec9b0]";
    case "string":
      return "text-[#0a3069] dark:text-[#a5d6ff]";
    case "control":
      return "text-[#cf222e] dark:text-[#ff7b72]";
    case "type":
      return "text-[#cf222e] dark:text-[#ff7b72]";
    case "macro":
      return "text-[#0f766e] dark:text-[#56d4dd]";
    case "class_ref":
      return "text-[#953800] dark:text-[#ffa657]";
    case "annotation":
      return "text-[#8250df] dark:text-[#d2a8ff]";
    case "xml_tag":
      return "text-[#116329] dark:text-[#7ee787]";
    case "xml_attr":
      return "text-[#0550ae] dark:text-[#79c0ff]";
    case "entry_func":
      return "text-[#047857] underline decoration-[#047857]/30 underline-offset-3 hover:decoration-[#047857] dark:text-[#34d399] dark:decoration-[#34d399]/35 dark:hover:decoration-[#34d399]";
    case "func":
      return "text-[#0969da] dark:text-[#58a6ff]";
    case "lib_func":
      return "text-[#7c3aed] dark:text-[#a78bfa]";
    case "import_sym":
      return "text-[#d63384] underline decoration-[#d63384]/30 underline-offset-3 hover:decoration-[#d63384] dark:text-[#f472b6] dark:decoration-[#f472b6]/35 dark:hover:decoration-[#f472b6]";
    case "sub_ref":
      return "text-[#0969da] underline decoration-[#0969da]/35 underline-offset-3 hover:decoration-[#0969da] dark:text-[#58a6ff] dark:decoration-[#58a6ff]/40 dark:hover:decoration-[#58a6ff]";
    case "global_sym":
      return "text-[#953800] dark:text-[#ffa657]";
    case "label_ref":
      return "text-[#953800] underline decoration-[#953800]/35 underline-offset-3 hover:decoration-[#953800] dark:text-[#ffa657] dark:decoration-[#ffa657]/40 dark:hover:decoration-[#ffa657]";
    case "stack_var":
      return "text-[#0550ae] dark:text-[#79c0ff]";
    case "number":
      return "text-[#0550ae] dark:text-[#79c0ff]";
    case "addr_ref":
      return "text-[#0550ae] underline decoration-[#0550ae]/35 underline-offset-3 hover:decoration-[#0550ae] dark:text-[#79c0ff] dark:decoration-[#79c0ff]/40 dark:hover:decoration-[#79c0ff]";
    case "var":
      return "text-[#1f2328] dark:text-[#e6edf3]";
    case "op":
      return "text-[#57606a] dark:text-[#9198a1]";
    case "asm_addr":
      return "text-[#6e7781] dark:text-[#7d8590]";
    case "asm_bytes":
      return "text-[#57606a] dark:text-[#8b949e]";
    case "asm_branch":
      return "text-[#cf222e] dark:text-[#ff7b72]";
    case "asm_move":
      return "text-[#0550ae] dark:text-[#79c0ff]";
    case "asm_alu":
      return "text-[#0a3069] dark:text-[#58a6ff]";
    case "asm_reg":
      return "text-[#6639ba] dark:text-[#d2a8ff]";
    default:
      return "text-[#1f2328] dark:text-[#e6edf3]";
  }
}


export interface RECodeViewerProps {
  code: string;
  language: "pseudocode" | "asm";
  title?: string;
  badge?: string;
  headerExtra?: React.ReactNode;
  headerSlot?: React.ReactNode;
  emptyMessage?: string;
  fillHeight?: boolean;
  fontSize?: number;
  symbolName?: string;
  funcVa?: string;
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>;
  scrollToVa?: string;
  scrollToLine?: string;
  activeVa?: string;
  activeLine?: number;
  isActivePane?: boolean;
  focusToken?: number;
  onPaneFocus?: () => void;
  onCursorChange?: (info: { va?: string; rowIdx?: number; tokenText?: string }) => void;
  onLocalJump?: (fromVa?: string, toVa?: string) => void;
  onNavigate?: (target: { va?: string; name?: string; openNewTab?: boolean }) => void;
  onToggleGraph?: (currentVa?: string) => void;
  onTabSwitch?: (info: { va?: string; rowIdx: number }) => void;
  onGoBack?: () => void;
  onOpenJumpModal?: () => void;
  onShowXrefs?: (target: { va?: string; name?: string }) => void;
  onReachTop?: () => void;
  onReachBottom?: () => void;
  loadingTop?: boolean;
  loadingBottom?: boolean;
  prependToken?: number;
}

function clickableTargetForToken(tk: CodeToken): { va?: string; name?: string } | null {
  if (tk.navTarget) return tk.navTarget;
  if (tk.kind === "addr_ref") {
    const va = normVaHex(tk.text);
    return va ? { va } : null;
  }
  if (tk.kind === "sub_ref" || tk.kind === "func" || tk.kind === "import_sym" || tk.kind === "lib_func") {
    return { name: tk.text };
  }
  return null;
}

function highlightSearchText(text: string, query: string): React.ReactNode {
  if (!query) return text;
  const low = text.toLowerCase();
  const qLow = query.toLowerCase();
  const idx = low.indexOf(qLow);
  if (idx < 0) return text;
  const parts: React.ReactNode[] = [];
  let pos = 0;
  let matchIdx = idx;
  let k = 0;
  while (matchIdx >= 0) {
    if (matchIdx > pos) parts.push(text.slice(pos, matchIdx));
    parts.push(
      <mark key={k++} className="rounded-[2px] bg-amber-300/75 px-0.5 text-foreground dark:bg-amber-500/45">
        {text.slice(matchIdx, matchIdx + query.length)}
      </mark>,
    );
    pos = matchIdx + query.length;
    matchIdx = low.indexOf(qLow, pos);
  }
  if (pos < text.length) parts.push(text.slice(pos));
  return parts;
}

export function RECodeViewer({
  code,
  language,
  title,
  badge,
  headerExtra,
  headerSlot,
  emptyMessage,
  fillHeight = true,
  fontSize = 13.5,
  symbolName,
  funcVa,
  symbolKinds,
  scrollToVa,
  scrollToLine,
  activeVa,
  activeLine,
  isActivePane,
  focusToken,
  onPaneFocus,
  onCursorChange,
  onLocalJump,
  onNavigate,
  onToggleGraph,
  onTabSwitch,
  onGoBack,
  onOpenJumpModal,
  onShowXrefs,
  onReachTop,
  onReachBottom,
  loadingTop,
  loadingBottom,
  prependToken,
}: RECodeViewerProps) {
  const [searchOpen, setSearchOpen] = React.useState(false);
  const [searchQuery, setSearchQuery] = React.useState("");
  const [activeMatchIdx, setActiveMatchIdx] = React.useState(0);
  const [showBytes, setShowBytes] = React.useState(false);
  const [wrapLines, setWrapLines] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const [topVisibleLine, setTopVisibleLine] = React.useState(0);
  const [selectedRowIdx, setSelectedRowIdx] = React.useState<number | null>(null);
  const [selectedVa, setSelectedVa] = React.useState<string | undefined>(undefined);

  const rootRef = React.useRef<HTMLDivElement>(null);
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const searchInputRef = React.useRef<HTMLInputElement>(null);
  const prevScrollHeightRef = React.useRef<number>(0);

  const isAsm = language === "asm";
  const isXml = React.useMemo(() => !isAsm && isXmlDocument(code, symbolName), [code, isAsm, symbolName]);

  const codeLines = React.useMemo(() => {
    if (isAsm || !code) return [];
    return code.replace(/\r\n/g, "\n").split("\n");
  }, [code, isAsm]);

  const asmRows = React.useMemo(() => {
    if (!isAsm || !code) return [];
    return parseAsmDocument(code, symbolKinds);
  }, [code, isAsm, symbolKinds]);

  const labelRowById = React.useMemo(() => {
    const map = new Map<string, { idx: number; vaHex: string }>();
    if (!isAsm) return map;
    asmRows.forEach((r, idx) => {
      if (r.type === "label") {
        map.set(r.labelId.toLowerCase(), { idx, vaHex: r.vaHex });
      }
    });
    return map;
  }, [asmRows, isAsm]);

  const { addrColCh, mnemonicColCh } = React.useMemo(() => {
    let maxAddr = 10;
    let maxMnem = 7;
    for (const r of asmRows) {
      if ((r.type === "insn" || r.type === "label") && r.addr.length > maxAddr) {
        maxAddr = r.addr.length;
      }
      if (r.type === "insn" && r.mnemonic.length > maxMnem) {
        maxMnem = r.mnemonic.length;
      }
    }
    return {
      addrColCh: Math.min(Math.max(maxAddr, 10), 34),
      mnemonicColCh: Math.min(Math.max(maxMnem + 1, 8), 16),
    };
  }, [asmRows]);

  const stickyScopes = React.useMemo<StickyScope[]>(() => {
    if (!code) return [];
    return isAsm ? extractAsmStickyScopes(asmRows) : extractCodeStickyScopes(code);
  }, [asmRows, code, isAsm]);

  const enclosingClassHint = React.useMemo(() => {
    if (isAsm || !symbolName || !code) return null;
    return deriveEnclosingClassHint(symbolName, code);
  }, [code, isAsm, symbolName]);

  const activeSticky = React.useMemo(
    () => getActiveStickyScopes(stickyScopes, topVisibleLine, 2),
    [stickyScopes, topVisibleLine],
  );

  // Search match row indices
  const matchRows = React.useMemo<number[]>(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [];
    const out: number[] = [];
    if (isAsm) {
      asmRows.forEach((row, idx) => {
        const hay =
          row.type === "insn"
            ? `${row.vaHex} ${row.mnemonic} ${row.rawOperands}`.toLowerCase()
            : row.type === "label"
              ? `${row.vaHex} ${row.labelName}`.toLowerCase()
              : row.rawText.toLowerCase();
        if (hay.includes(q)) out.push(idx);
      });
    } else {
      codeLines.forEach((ln, idx) => {
        if (ln.toLowerCase().includes(q)) out.push(idx);
      });
    }
    return out;
  }, [asmRows, codeLines, isAsm, searchQuery]);

  React.useEffect(() => {
    setActiveMatchIdx(0);
  }, [searchQuery, code]);

  const jumpToRowIndex = React.useCallback((rowIdx: number) => {
    const el = scrollRef.current?.querySelector<HTMLElement>(`[data-row-idx="${rowIdx}"]`);
    if (el) {
      el.scrollIntoView({ block: "center", behavior: "smooth" });
    }
  }, []);

  React.useEffect(() => {
    if (matchRows.length > 0 && activeMatchIdx < matchRows.length) {
      jumpToRowIndex(matchRows[activeMatchIdx]);
    }
  }, [activeMatchIdx, matchRows, jumpToRowIndex]);

  // Preserve scroll position when earlier chunks are prepended in Linear View
  React.useLayoutEffect(() => {
    if (!prependToken || !scrollRef.current) return;
    const prevH = prevScrollHeightRef.current;
    const curH = scrollRef.current.scrollHeight;
    if (prevH > 0 && curH > prevH) {
      scrollRef.current.scrollTop += curH - prevH;
    }
    prevScrollHeightRef.current = curH;
  }, [prependToken, code]);

  React.useEffect(() => {
    if (!focusToken) return;
    rootRef.current?.focus({ preventScroll: true });
  }, [focusToken]);

  // Scroll to target VA in ASM or line number in Pseudocode
  const highlightVaNorm = React.useMemo(() => {
    const raw = scrollToVa || activeVa;
    if (!raw) return null;
    return normVaHex(raw.split("#")[0])?.toLowerCase() ?? null;
  }, [scrollToVa, activeVa]);

  const highlightLineNum = React.useMemo(() => {
    if (scrollToLine) {
      const n = Number.parseInt(scrollToLine.split("#")[0], 10);
      if (!Number.isNaN(n)) return n;
    }
    return activeLine ?? null;
  }, [scrollToLine, activeLine]);

  React.useEffect(() => {
    if (!isAsm || !scrollToVa) return;
    const targetNorm = normVaHex(scrollToVa.split("#")[0])?.toLowerCase();
    if (!targetNorm) return;
    const idx = asmRows.findIndex(
      (r) => (r.type === "insn" || r.type === "label") && r.vaHex.toLowerCase() === targetNorm,
    );
    if (idx >= 0) {
      setSelectedRowIdx(idx);
      setSelectedVa(targetNorm);
      jumpToRowIndex(idx);
    }
  }, [asmRows, isAsm, jumpToRowIndex, scrollToVa]);

  React.useEffect(() => {
    if (isAsm || !scrollToLine) return;
    const n = Number.parseInt(scrollToLine.split("#")[0], 10);
    if (!Number.isNaN(n) && n >= 0) {
      setSelectedRowIdx(n);
      jumpToRowIndex(n);
    }
  }, [isAsm, jumpToRowIndex, scrollToLine]);

  const handleCopy = React.useCallback(() => {
    if (!code) return;
    void navigator.clipboard.writeText(code).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    });
  }, [code]);

  const handleScroll = React.useCallback(
    (e: React.UIEvent<HTMLDivElement>) => {
      const el = e.currentTarget;
      const lineH = Math.max(18, Math.round(fontSize * 1.62));
      setTopVisibleLine(Math.max(0, Math.floor(el.scrollTop / lineH)));
      if (onReachTop && !loadingTop && el.scrollTop < 120) {
        prevScrollHeightRef.current = el.scrollHeight;
        onReachTop();
      }
      if (onReachBottom && !loadingBottom && el.scrollHeight - el.scrollTop - el.clientHeight < 180) {
        onReachBottom();
      }
    },
    [fontSize, loadingBottom, loadingTop, onReachBottom, onReachTop],
  );

  const handleJumpLocalLabel = React.useCallback(
    (labelId: string, fromVa?: string) => {
      const found = labelRowById.get(labelId.toLowerCase());
      if (found) {
        setSelectedRowIdx(found.idx);
        setSelectedVa(found.vaHex);
        onLocalJump?.(fromVa, found.vaHex);
        jumpToRowIndex(found.idx);
        return;
      }
      const hexMatch = labelId.match(/(?:loc_|locret_)([0-9a-fA-F]{4,16})/i);
      if (hexMatch) {
        const va = normVaHex(hexMatch[1]);
        if (va) {
          const idx = asmRows.findIndex(
            (r) => (r.type === "insn" || r.type === "label") && r.vaHex.toLowerCase() === va.toLowerCase(),
          );
          if (idx >= 0) {
            setSelectedRowIdx(idx);
            setSelectedVa(va);
            onLocalJump?.(fromVa, va);
            jumpToRowIndex(idx);
            return;
          }
          onNavigate?.({ va });
        }
      }
    },
    [asmRows, jumpToRowIndex, labelRowById, onLocalJump, onNavigate],
  );

  const handleKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      const targetEl = e.target as HTMLElement | null;
      if (targetEl && (targetEl.tagName === "INPUT" || targetEl.tagName === "TEXTAREA" || targetEl.isContentEditable)) {
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        setSearchOpen(true);
        window.setTimeout(() => searchInputRef.current?.focus(), 20);
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey) return;

      const k = e.key;
      if (k === " " && isAsm && onToggleGraph) {
        e.preventDefault();
        onToggleGraph(selectedVa || activeVa || funcVa);
        return;
      }
      if ((k === "Tab" || k === "F5") && onTabSwitch) {
        e.preventDefault();
        onTabSwitch({
          va: selectedVa || activeVa || funcVa,
          rowIdx: selectedRowIdx ?? activeLine ?? topVisibleLine,
        });
        return;
      }
      if ((k === "g" || k === "G") && onOpenJumpModal) {
        e.preventDefault();
        onOpenJumpModal();
        return;
      }
      if ((k === "x" || k === "X") && onShowXrefs) {
        e.preventDefault();
        onShowXrefs({
          va: selectedVa || activeVa || funcVa,
          name: symbolName,
        });
        return;
      }
      if (k === "Escape" && !searchOpen && onGoBack) {
        e.preventDefault();
        onGoBack();
      }
    },
    [
      activeLine,
      activeVa,
      funcVa,
      isAsm,
      onGoBack,
      onOpenJumpModal,
      onShowXrefs,
      onTabSwitch,
      onToggleGraph,
      searchOpen,
      selectedRowIdx,
      selectedVa,
      symbolName,
      topVisibleLine,
    ],
  );

  const activeMatchRow = matchRows.length > 0 ? matchRows[activeMatchIdx % matchRows.length] : -1;
  const trimmedSearch = searchQuery.trim();
  const lineHeightPx = Math.round(fontSize * 1.62);

  return (
    <div
      ref={rootRef}
      tabIndex={0}
      onFocus={() => onPaneFocus?.()}
      onMouseDown={() => onPaneFocus?.()}
      onKeyDown={handleKeyDown}
      className={cn(
        "flex min-h-0 flex-col bg-background outline-none",
        fillHeight && "h-full",
      )}
    >
      {/* Compact Pane Header */}
      <div className="flex h-8 shrink-0 items-center justify-between gap-2 border-b bg-muted/35 px-2.5">
        <div className="flex min-w-0 items-center gap-2">
          {isActivePane !== undefined && (
            <span
              className={cn(
                "size-1.5 shrink-0 rounded-full transition-colors",
                isActivePane ? "bg-blue-500" : "bg-muted-foreground/30",
              )}
            />
          )}
          {headerSlot ?? (
            <>
              {title && <span className="truncate text-xs font-medium text-foreground">{title}</span>}
              {badge && (
                <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                  {badge}
                </span>
              )}
            </>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-1">
          {headerExtra}

          {searchOpen ? (
            <div className="flex items-center gap-1 rounded border bg-background px-1.5 py-0.5">
              <SearchIcon className="h-3 w-3 text-muted-foreground" />
              <input
                ref={searchInputRef}
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && matchRows.length > 0) {
                    setActiveMatchIdx((i) => (i + (e.shiftKey ? matchRows.length - 1 : 1)) % matchRows.length);
                  } else if (e.key === "Escape") {
                    setSearchOpen(false);
                    setSearchQuery("");
                  }
                }}
                placeholder="Find…"
                className="w-28 bg-transparent text-[11px] outline-none"
              />
              {trimmedSearch && (
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {matchRows.length > 0 ? `${activeMatchIdx + 1}/${matchRows.length}` : "0"}
                </span>
              )}
              <button
                type="button"
                className="rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                disabled={matchRows.length === 0}
                onClick={() => setActiveMatchIdx((i) => (i + matchRows.length - 1) % matchRows.length)}
                title="Previous match"
              >
                <ChevronUpIcon className="h-3 w-3" />
              </button>
              <button
                type="button"
                className="rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                disabled={matchRows.length === 0}
                onClick={() => setActiveMatchIdx((i) => (i + 1) % matchRows.length)}
                title="Next match"
              >
                <ChevronDownIcon className="h-3 w-3" />
              </button>
              <button
                type="button"
                className="rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                onClick={() => {
                  setSearchOpen(false);
                  setSearchQuery("");
                }}
                title="Close search"
              >
                <XIcon className="h-3 w-3" />
              </button>
            </div>
          ) : (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-6 w-6"
              title="Find in view (Ctrl+F)"
              onClick={() => {
                setSearchOpen(true);
                window.setTimeout(() => searchInputRef.current?.focus(), 20);
              }}
            >
              <SearchIcon className="h-3.5 w-3.5" />
            </Button>
          )}

          {isAsm && (
            <Button
              type="button"
              variant={showBytes ? "secondary" : "ghost"}
              size="sm"
              className="h-6 gap-1 px-1.5 text-[11px]"
              title="Toggle opcode bytes"
              onClick={() => setShowBytes((v) => !v)}
            >
              {showBytes ? <EyeIcon className="h-3 w-3" /> : <EyeOffIcon className="h-3 w-3" />}
              Bytes
            </Button>
          )}

          {!isAsm && (
            <Button
              type="button"
              variant={wrapLines ? "secondary" : "ghost"}
              size="icon"
              className="h-6 w-6"
              title="Toggle line wrap"
              onClick={() => setWrapLines((v) => !v)}
            >
              <WrapTextIcon className="h-3.5 w-3.5" />
            </Button>
          )}

          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-6 w-6"
            title="Copy code"
            disabled={!code}
            onClick={handleCopy}
          >
            {copied ? <CheckIcon className="h-3.5 w-3.5 text-emerald-600" /> : <CopyIcon className="h-3.5 w-3.5" />}
          </Button>
        </div>
      </div>

      {/* Sticky Scope Bar */}
      {(enclosingClassHint || activeSticky.length > 0) && (
        <div className="shrink-0 border-b bg-muted/25 px-3 py-1 font-mono text-[11px] text-muted-foreground">
          {enclosingClassHint && (
            <div className="flex items-center gap-1.5 truncate">
              <PinIcon className="h-2.5 w-2.5 shrink-0 opacity-60" />
              <span className="truncate">{enclosingClassHint}</span>
            </div>
          )}
          {activeSticky.map((sc) => (
            <button
              key={sc.lineIdx}
              type="button"
              onClick={() => jumpToRowIndex(Math.max(0, sc.lineIdx))}
              className="flex w-full cursor-pointer items-center gap-1.5 truncate text-left hover:text-foreground"
            >
              <PinIcon className="h-2.5 w-2.5 shrink-0 opacity-60" />
              <span className="truncate">{sc.text}</span>
            </button>
          ))}
        </div>
      )}

      {/* Code / ASM Body */}
      {!code.trim() ? (
        <div className="flex flex-1 items-center justify-center p-6 text-xs text-muted-foreground">
          {emptyMessage || "No listing available for this symbol."}
        </div>
      ) : (
        <div
          ref={scrollRef}
          onScroll={handleScroll}
          className="min-h-0 flex-1 overflow-auto font-mono select-text"
          style={{ fontSize, lineHeight: `${lineHeightPx}px` }}
        >
          {loadingTop && (
            <div className="py-1 text-center font-sans text-[10.5px] text-muted-foreground">
              Loading previous addresses…
            </div>
          )}
          <div className="min-w-fit py-2">
            {isAsm
              ? asmRows.map((row, idx) => {
                  const isMatch = idx === activeMatchRow;
                  const isVaTarget =
                    highlightVaNorm !== null &&
                    (row.type === "insn" || row.type === "label") &&
                    row.vaHex.toLowerCase() === highlightVaNorm;
                  const isSelected = selectedRowIdx === idx;

                  if (row.type === "label") {
                    return (
                      <div
                        key={idx}
                        data-row-idx={idx}
                        onClick={() => {
                          setSelectedRowIdx(idx);
                          setSelectedVa(row.vaHex);
                          onCursorChange?.({ va: row.vaHex, rowIdx: idx, tokenText: row.labelName });
                        }}
                        className={cn(
                          "flex items-baseline gap-3 px-3 pt-2 pb-0.5 whitespace-pre",
                          (isMatch || isVaTarget) && "bg-amber-500/15",
                          !isMatch && !isVaTarget && isSelected && "bg-blue-500/10",
                        )}
                      >
                        <span
                          style={{ minWidth: `${addrColCh}ch` }}
                          className="shrink-0 text-muted-foreground/75"
                        >
                          {row.addr}
                        </span>
                        <span className="font-semibold text-[#0550ae] dark:text-[#79c0ff]">
                          {highlightSearchText(`${row.labelName}:`, trimmedSearch)}
                        </span>
                        {row.xrefComment && (
                          <span className="text-[#57606a] italic dark:text-[#8b949e]">{row.xrefComment}</span>
                        )}
                      </div>
                    );
                  }

                  if (row.type === "insn") {
                    const bytesPreview = showBytes ? row.fullBytes.slice(0, 18) : "";
                    return (
                      <div
                        key={idx}
                        data-row-idx={idx}
                        onClick={() => {
                          setSelectedRowIdx(idx);
                          setSelectedVa(row.vaHex);
                          onCursorChange?.({ va: row.vaHex, rowIdx: idx, tokenText: row.mnemonic });
                        }}
                        className={cn(
                          "flex items-baseline gap-3 px-3 whitespace-pre hover:bg-muted/35",
                          (isMatch || isVaTarget) && "bg-amber-500/15",
                          !isMatch && !isVaTarget && isSelected && "bg-blue-500/10",
                        )}
                      >
                        <span
                          style={{ minWidth: `${addrColCh}ch` }}
                          className="shrink-0 text-muted-foreground/75"
                        >
                          {row.addr}
                        </span>
                        {showBytes && (
                          <span
                            style={{ minWidth: "18ch" }}
                            className="shrink-0 truncate text-muted-foreground/70"
                          >
                            {bytesPreview}
                          </span>
                        )}
                        <span
                          style={{ minWidth: `${mnemonicColCh}ch` }}
                          className={cn("shrink-0 font-semibold", tokenClassName(row.opKind))}
                        >
                          {highlightSearchText(row.mnemonic, trimmedSearch)}
                        </span>
                        <span className="min-w-0">
                          {row.operands.map((tk, ti) => {
                            if (tk.localLabel) {
                              return (
                                <button
                                  key={ti}
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleJumpLocalLabel(tk.localLabel!, row.vaHex);
                                  }}
                                  className={cn("cursor-pointer hover:underline", tokenClassName(tk.kind))}
                                >
                                  {highlightSearchText(tk.text, trimmedSearch)}
                                </button>
                              );
                            }
                            const nav = clickableTargetForToken(tk);
                            if (nav && onNavigate) {
                              return (
                                <button
                                  key={ti}
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onNavigate(nav);
                                  }}
                                  className={cn("cursor-pointer hover:underline", tokenClassName(tk.kind))}
                                >
                                  {highlightSearchText(tk.text, trimmedSearch)}
                                </button>
                              );
                            }
                            return (
                              <span key={ti} className={tokenClassName(tk.kind)}>
                                {highlightSearchText(tk.text, trimmedSearch)}
                              </span>
                            );
                          })}
                        </span>
                      </div>
                    );
                  }

                  return (
                    <div
                      key={idx}
                      data-row-idx={idx}
                      className={cn(
                        "px-3 whitespace-pre text-muted-foreground/80",
                        isMatch && "bg-amber-500/15",
                      )}
                    >
                      {highlightSearchText(row.rawText, trimmedSearch)}
                    </div>
                  );
                })
              : codeLines.map((line, idx) => {
                  const tokens = tokenizeCodeLine(line, isXml, symbolKinds);
                  const isMatch = idx === activeMatchRow;
                  const isLineTarget = highlightLineNum === idx;
                  const isSelected = selectedRowIdx === idx;
                  return (
                    <div
                      key={idx}
                      data-row-idx={idx}
                      onClick={() => {
                        setSelectedRowIdx(idx);
                        onCursorChange?.({ rowIdx: idx });
                      }}
                      className={cn(
                        "flex items-baseline px-2 hover:bg-muted/35",
                        wrapLines ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                        (isMatch || isLineTarget) && "bg-amber-500/15",
                        !isMatch && !isLineTarget && isSelected && "bg-blue-500/10",
                      )}
                    >
                      <span className="mr-3 w-10 shrink-0 select-none text-right text-[11px] text-muted-foreground/60">
                        {idx + 1}
                      </span>
                      <span className="min-w-0 flex-1">
                        {tokens.length === 0 ? (
                          " "
                        ) : (
                          tokens.map((tk, ti) => {
                            const nav = clickableTargetForToken(tk);
                            if (nav && onNavigate) {
                              return (
                                <button
                                  key={ti}
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onNavigate({ ...nav, openNewTab: true });
                                  }}
                                  className={cn("cursor-pointer hover:underline", tokenClassName(tk.kind))}
                                >
                                  {highlightSearchText(tk.text, trimmedSearch)}
                                </button>
                              );
                            }
                            return (
                              <span key={ti} className={tokenClassName(tk.kind)}>
                                {highlightSearchText(tk.text, trimmedSearch)}
                              </span>
                            );
                          })
                        )}
                      </span>
                    </div>
                  );
                })}
          </div>
          {loadingBottom && (
            <div className="py-1 text-center font-sans text-[10.5px] text-muted-foreground">
              Loading next addresses…
            </div>
          )}
        </div>
      )}
    </div>
  );
}
