"use client";

import * as React from "react";
import {
  CheckIcon,
  CopyIcon,
  EyeIcon,
  GitForkIcon,
  KeyboardIcon,
  MessageSquareIcon,
  MoreHorizontalIcon,
  NavigationIcon,
  NetworkIcon,
  PencilIcon,
  PinIcon,
  SearchIcon,
  SparklesIcon,
  TypeIcon,
  WrapTextIcon,
  WrenchIcon,
  XIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuShortcut,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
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
// IDA Pro Authentic Disassembly & Hex-Rays Pseudocode Viewer
// - Font: Fira Code SemiBold (600)
// - ASM Layout: IDA section:address | 6-bytes/line with downward continuation | aligned stub defs, labels & instructions
// - Full address & opcode byte text selection + copy
// - Interactive IDA actions & hotkeys: N (Rename), Y (Type), ; (Comment), E (Patch), U (Undef), C (MakeCode), P (MakeFunc), Space (CFG Graph)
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

const IDA_PREFIX_LINE_RE = /^([.A-Za-z0-9_]+):([0-9a-fA-F]{6,16})(?:\t(.*)|\s+(.*))?$/;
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
      return "text-[#0e7490] dark:text-[#22d3ee]";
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
  /** Optional custom left-side header content (e.g. open function tabs or ASM mode strip) to merge into a single 32px pane bar. */
  headerSlot?: React.ReactNode;
  emptyMessage?: string;
  maxHeightClass?: string;
  fillHeight?: boolean;
  fontSize?: number;
  funcVa?: string;
  symbolName?: string;
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>;
  isActivePane?: boolean;
  focusToken?: number;
  scrollToLine?: string;
  preserveScrollOnChange?: boolean;
  prependToken?: number;
  scrollToVa?: string;
  hasPrev?: boolean;
  hasNext?: boolean;
  loadingPrev?: boolean;
  loadingNext?: boolean;
  onReachTop?: () => void;
  onReachBottom?: () => void;
  onPaneFocus?: () => void;
  onCursorChange?: (info: { va?: string; rowIdx: number; tokenText?: string; tokenKind?: TokenKind }) => void;
  onLocalJump?: (fromVa: string | undefined, toVa: string | undefined) => void;
  onNavigate?: (target: { va?: string; name?: string; openNewTab?: boolean }) => void;
  onAction?: (payload: RECodeActionPayload) => void;
  onToggleGraph?: (currentVa?: string) => void;
  onTabSwitch?: (info: { va?: string; rowIdx: number }) => void;
  onGoBack?: () => void;
  onOpenJumpModal?: () => void;
  onShowXrefs?: (target: { va?: string; name?: string }) => void;
  onShowShortcuts?: () => void;
}

export interface CaretSegment {
  segKey: string;
  tokenIdx?: number;
  text: string;
  separateCell?: boolean;
  ident?: string;
  localLabel?: string;
  navTarget?: { va?: string; name?: string };
  kind?: TokenKind;
  tokenText?: string;
}

export function getClickedCharOffset(e: React.MouseEvent<HTMLElement>, fullText: string): number {
  try {
    const el = e.currentTarget;
    const doc = document as Document & {
      caretPositionFromPoint?: (x: number, y: number) => { offset: number; offsetNode: Node } | null;
      caretRangeFromPoint?: (x: number, y: number) => Range | null;
    };
    let node: Node | null = null;
    let offset = 0;
    if (typeof doc.caretPositionFromPoint === "function") {
      const pos = doc.caretPositionFromPoint(e.clientX, e.clientY);
      if (pos) {
        node = pos.offsetNode;
        offset = pos.offset;
      }
    } else if (typeof doc.caretRangeFromPoint === "function") {
      const range = doc.caretRangeFromPoint(e.clientX, e.clientY);
      if (range) {
        node = range.startContainer;
        offset = range.startOffset;
      }
    }
    if (node && el.contains(node) && node.nodeType === Node.TEXT_NODE) {
      let acc = 0;
      const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
      let cur = walker.nextNode();
      while (cur) {
        if (cur === node) return Math.max(0, Math.min(fullText.length, acc + offset));
        acc += (cur.textContent || "").length;
        cur = walker.nextNode();
      }
    }
  } catch {
    /* ignore */
  }
  return 0;
}

export function renderTextWithCaret(text: string, showCaret: boolean, charOffset = 0): React.ReactNode {
  if (!showCaret) return text;
  const off = Math.max(0, Math.min(text.length, charOffset));
  return (
    <>
      {off > 0 ? text.slice(0, off) : null}
      <span className="ida-caret" aria-hidden="true" />
      {off < text.length ? text.slice(off) : null}
    </>
  );
}

export function segmentMaxOffset(segs: CaretSegment[], idx: number): number {
  const seg = segs[idx];
  if (!seg) return 0;
  if (idx === segs.length - 1 || seg.separateCell) return seg.text.length;
  return Math.max(0, seg.text.length - 1);
}

export function stepSegmentCaret(
  segs: CaretSegment[],
  curSegKey: string | undefined,
  curOffset: number | undefined,
  delta: -1 | 1,
  byWord: boolean,
): { seg: CaretSegment; charOffset: number } | "prev_row" | "next_row" {
  const nonEmpty = segs.filter((s) => s.text.length > 0);
  if (nonEmpty.length === 0) return delta > 0 ? "next_row" : "prev_row";

  let idx = curSegKey ? nonEmpty.findIndex((s) => s.segKey === curSegKey) : 0;
  if (idx < 0) idx = 0;
  const off = Math.max(0, Math.min(nonEmpty[idx].text.length, curOffset ?? 0));

  if (byWord) {
    if (delta > 0) {
      for (let j = idx + 1; j < nonEmpty.length; j++) {
        if (nonEmpty[j].text.trim().length > 0) return { seg: nonEmpty[j], charOffset: 0 };
      }
      const last = nonEmpty[nonEmpty.length - 1];
      if (idx === nonEmpty.length - 1 && off >= last.text.length) return "next_row";
      return { seg: last, charOffset: last.text.length };
    } else {
      if (off > 0 && nonEmpty[idx].text.trim().length > 0) {
        return { seg: nonEmpty[idx], charOffset: 0 };
      }
      for (let j = idx - 1; j >= 0; j--) {
        if (nonEmpty[j].text.trim().length > 0) return { seg: nonEmpty[j], charOffset: 0 };
      }
      if (idx === 0 && off === 0) return "prev_row";
      return { seg: nonEmpty[0], charOffset: 0 };
    }
  }

  if (delta > 0) {
    const maxO = segmentMaxOffset(nonEmpty, idx);
    if (off < maxO) return { seg: nonEmpty[idx], charOffset: off + 1 };
    if (idx + 1 < nonEmpty.length) return { seg: nonEmpty[idx + 1], charOffset: 0 };
    return "next_row";
  } else {
    if (off > 0) return { seg: nonEmpty[idx], charOffset: off - 1 };
    if (idx > 0) return { seg: nonEmpty[idx - 1], charOffset: segmentMaxOffset(nonEmpty, idx - 1) };
    return "prev_row";
  }
}

export function segmentPosToCol(segs: CaretSegment[], segKey: string | undefined, charOffset: number | undefined): number {
  const nonEmpty = segs.filter((s) => s.text.length > 0);
  if (nonEmpty.length === 0) return 0;
  let col = 0;
  for (const s of nonEmpty) {
    if (s.segKey === segKey) {
      return col + Math.max(0, Math.min(s.text.length, charOffset ?? 0));
    }
    col += s.text.length + (s.separateCell ? 1 : 0);
  }
  return 0;
}

export function colToSegmentPos(
  segs: CaretSegment[],
  targetCol: number,
): { seg: CaretSegment; charOffset: number } | null {
  const nonEmpty = segs.filter((s) => s.text.length > 0);
  if (nonEmpty.length === 0) return null;
  let col = 0;
  const want = Math.max(0, targetCol);
  for (let i = 0; i < nonEmpty.length; i++) {
    const s = nonEmpty[i];
    const span = s.text.length + (s.separateCell ? 1 : 0);
    if (want < col + span || i === nonEmpty.length - 1) {
      const localOff = Math.min(want - col, segmentMaxOffset(nonEmpty, i));
      return { seg: s, charOffset: Math.max(0, localOff) };
    }
    col += span;
  }
  const last = nonEmpty[nonEmpty.length - 1];
  return { seg: last, charOffset: last.text.length };
}

function getAsmRowSegments(row: StructuredAsmRow): CaretSegment[] {
  switch (row.type) {
    case "insn": {
      const segs: CaretSegment[] = [];
      if (row.dataLabel) {
        segs.push({
          segKey: "data_label",
          text: row.dataLabel,
          separateCell: true,
          ident: row.dataLabel.toLowerCase(),
          kind: "global_sym",
          tokenText: row.dataLabel,
        });
      }
      segs.push({
        segKey: "mnemonic",
        text: row.mnemonic,
        separateCell: true,
        kind: row.opKind,
      });
      row.operands.forEach((tk, i) => {
        segs.push({
          segKey: `tok:${i}`,
          tokenIdx: i,
          text: tk.text,
          ident: tk.ident,
          localLabel: tk.localLabel,
          navTarget: tk.navTarget,
          kind: tk.kind,
          tokenText: tk.text.trim() ? tk.text : undefined,
        });
      });
      return segs;
    }
    case "stub_def": {
      const segs: CaretSegment[] = [
        {
          segKey: "stub_var",
          text: row.varName,
          separateCell: true,
          ident: row.varName.toLowerCase(),
          kind: "stack_var",
          tokenText: row.varName,
        },
      ];
      row.rhsTokens.forEach((tk, i) => {
        segs.push({
          segKey: `tok:${i}`,
          tokenIdx: i,
          text: tk.text,
          ident: tk.ident,
          localLabel: tk.localLabel,
          navTarget: tk.navTarget,
          kind: tk.kind,
          tokenText: tk.text.trim() ? tk.text : undefined,
        });
      });
      return segs;
    }
    case "label":
      return [
        {
          segKey: "label",
          text: `${row.labelName}:`,
          ident: row.labelId,
          kind: "label_ref",
          tokenText: row.labelName,
        },
      ];
    case "proc_dir":
      return [
        {
          segKey: "proc_sym",
          text: row.symName,
          separateCell: true,
          ident: row.symName.toLowerCase(),
          kind: "func",
          tokenText: row.symName,
        },
        {
          segKey: "proc_dir",
          text: row.directive,
          kind: "type",
        },
      ];
    case "addr_comment":
      return [{ segKey: "comment", text: row.comment, kind: "comment" }];
    case "banner":
      return row.tokens.map((tk, i) => ({
        segKey: `tok:${i}`,
        tokenIdx: i,
        text: tk.text,
        ident: tk.ident,
        localLabel: tk.localLabel,
        navTarget: tk.navTarget,
        kind: tk.kind,
        tokenText: tk.text.trim() ? tk.text : undefined,
      }));
    default:
      return [];
  }
}

function getPseudoRowSegments(tokens: CodeToken[]): CaretSegment[] {
  return tokens.map((tk, i) => ({
    segKey: `tok:${i}`,
    tokenIdx: i,
    text: tk.text,
    ident: tk.ident,
    localLabel: tk.localLabel,
    navTarget: tk.navTarget,
    kind: tk.kind,
    tokenText: tk.text.trim() ? tk.text : undefined,
  }));
}

interface ActiveCursor {
  rowIdx: number;
  segKey?: string;
  charOffset?: number;
  tokenIdx?: number;
  va?: string;
  rawBytes?: string;
  mnemonic?: string;
  rawOperands?: string;
  tokenText?: string;
  tokenKind?: TokenKind;
  localLabel?: string;
  navTarget?: { va?: string; name?: string };
}

export function RECodeViewer({
  code,
  language,
  title,
  badge,
  headerExtra,
  headerSlot,
  emptyMessage = "// No code available",
  maxHeightClass = "max-h-[52vh]",
  fillHeight = false,
  fontSize = 13.5,
  funcVa,
  symbolName,
  symbolKinds,
  isActivePane = false,
  focusToken = 0,
  scrollToLine,
  preserveScrollOnChange = false,
  prependToken = 0,
  scrollToVa,
  hasPrev = false,
  hasNext = false,
  loadingPrev = false,
  loadingNext = false,
  onReachTop,
  onReachBottom,
  onPaneFocus,
  onCursorChange,
  onLocalJump,
  onNavigate,
  onAction,
  onToggleGraph,
  onTabSwitch,
  onGoBack,
  onOpenJumpModal,
  onShowXrefs,
  onShowShortcuts,
}: RECodeViewerProps) {
  const [selectedIdent, setSelectedIdent] = React.useState<string | null>(null);
  const [cursor, setCursor] = React.useState<ActiveCursor | null>(null);
  const [findQuery, setFindQuery] = React.useState("");
  const [showFind, setShowFind] = React.useState(false);
  const [showBytes, setShowBytes] = React.useState(true);
  const [wrapLines, setWrapLines] = React.useState(false);
  const [stickyScroll, setStickyScroll] = React.useState(true);
  const [topVisibleRow, setTopVisibleRow] = React.useState(0);
  const [copied, setCopied] = React.useState(false);
  const stickyRafRef = React.useRef<number | null>(null);
  const scrollContainerRef = React.useRef<HTMLDivElement>(null);
  const prevScrollHeightRef = React.useRef<number>(0);
  const lastPrependTokenRef = React.useRef<number>(0);
  const lastScrollToVaRef = React.useRef<string>("");
  const lastScrollToLineRef = React.useRef<string>("");
  const lastFocusTokenRef = React.useRef<number>(0);
  const preferredColRef = React.useRef<number>(0);
  const onCursorChangeRef = React.useRef(onCursorChange);
  onCursorChangeRef.current = onCursorChange;

  const trimmed = code.trim();

  const isXmlDoc = React.useMemo(
    () => language === "pseudocode" && isXmlDocument(code, symbolName),
    [language, code, symbolName],
  );

  const pseudoLines = React.useMemo(() => {
    if (!trimmed || language !== "pseudocode") return [];
    return code
      .replace(/\r\n/g, "\n")
      .split("\n")
      .map((ln) => tokenizeCodeLine(ln, isXmlDoc, symbolKinds));
  }, [code, trimmed, language, isXmlDoc, symbolKinds]);

  const allAsmRows = React.useMemo(() => {
    if (!trimmed || language !== "asm") return [];
    return parseAsmDocument(code, symbolKinds);
  }, [code, trimmed, language, symbolKinds]);

  const asmRows = React.useMemo(() => {
    if (!showBytes) return allAsmRows.filter((r) => r.type !== "bytes_cont");
    return allAsmRows;
  }, [allAsmRows, showBytes]);

  // VS Code-style Sticky Scroll scopes (C/Java/C#/XML or ASM proc near)
  const stickyScopes = React.useMemo<StickyScope[]>(() => {
    if (!trimmed) return [];
    if (language === "pseudocode") return extractCodeStickyScopes(code);
    return extractAsmStickyScopes(asmRows);
  }, [trimmed, language, code, asmRows]);

  const enclosingClassHint = React.useMemo(
    () => (language === "pseudocode" ? deriveEnclosingClassHint(symbolName, code) : null),
    [language, symbolName, code],
  );

  const activeStickyLines = React.useMemo<StickyScope[]>(() => {
    if (!stickyScroll || !trimmed) return [];
    const totalRows = language === "pseudocode" ? pseudoLines.length : asmRows.length;
    const base = getActiveStickyScopes(stickyScopes, topVisibleRow, enclosingClassHint ? 2 : 3);
    if (enclosingClassHint && (base.length > 0 || topVisibleRow > 0)) {
      return [
        { lineIdx: -1, endLineIdx: Math.max(0, totalRows - 1), text: `${enclosingClassHint} {`, kind: "class", depth: 0 },
        ...base,
      ];
    }
    return base;
  }, [stickyScroll, trimmed, language, pseudoLines.length, asmRows.length, stickyScopes, topVisibleRow, enclosingClassHint]);

  const measureTopVisibleRow = React.useCallback((el: HTMLDivElement) => {
    const scrollTop = el.scrollTop;
    if (scrollTop <= 2) {
      setTopVisibleRow(0);
      return;
    }
    const tbody = el.querySelector("table > tbody");
    const rows = tbody?.children;
    if (!rows || rows.length === 0) {
      setTopVisibleRow(0);
      return;
    }
    // O(log N) binary search over rendered table rows to handle wrapped lines cleanly
    let lo = 0;
    let hi = rows.length - 1;
    let best = 0;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const tr = rows[mid] as HTMLElement;
      const top = tr.offsetTop;
      const bottom = top + tr.offsetHeight;
      if (bottom <= scrollTop + 2) {
        best = Math.min(rows.length - 1, mid + 1);
        lo = mid + 1;
      } else if (top > scrollTop + 2) {
        hi = mid - 1;
      } else {
        best = mid;
        break;
      }
    }
    const tr = rows[best] as HTMLElement | undefined;
    const rawIdx = tr?.getAttribute("data-row-idx");
    const parsed = rawIdx !== null && rawIdx !== undefined ? Number(rawIdx) : best;
    setTopVisibleRow(Number.isFinite(parsed) && parsed >= 0 ? parsed : best);
  }, []);

  React.useEffect(() => {
    return () => {
      if (stickyRafRef.current !== null) {
        window.cancelAnimationFrame(stickyRafRef.current);
      }
    };
  }, []);

  const lineCount = language === "pseudocode" ? pseudoLines.length : asmRows.length;
  const qLower = findQuery.trim().toLowerCase();

  const updateCursor = React.useCallback((next: ActiveCursor | null) => {
    setCursor(next);
    if (next) {
      onCursorChangeRef.current?.({
        va: next.va,
        rowIdx: next.rowIdx,
        tokenText: next.tokenText,
        tokenKind: next.tokenKind,
      });
    }
  }, []);

  React.useEffect(() => {
    if (preserveScrollOnChange) return;
    setSelectedIdent(null);
    // If parent passed a fresh scrollToVa / scrollToLine target (e.g. returning from CFG Graph, Tab sync, or Back history),
    // do NOT blindly wipe scrollTop to 0!
    const hasPendingScroll =
      (language === "asm" && Boolean(scrollToVa) && scrollToVa !== lastScrollToVaRef.current) ||
      (language === "pseudocode" && Boolean(scrollToLine) && scrollToLine !== lastScrollToLineRef.current);
    if (!hasPendingScroll) {
      setCursor(null);
      if (scrollContainerRef.current) {
        scrollContainerRef.current.scrollTop = 0;
        scrollContainerRef.current.scrollLeft = 0;
      }
      setTopVisibleRow(0);
    }
  }, [code, preserveScrollOnChange]); // eslint-disable-line react-hooks/exhaustive-deps

  // Focus this viewport imperatively when Tab / F5 switches panes into it
  React.useEffect(() => {
    if (focusToken > 0 && focusToken !== lastFocusTokenRef.current) {
      lastFocusTokenRef.current = focusToken;
      scrollContainerRef.current?.focus({ preventScroll: true });
    }
  }, [focusToken]);

  // Preserve exact visual viewport position when earlier address chunks are prepended above
  React.useLayoutEffect(() => {
    const el = scrollContainerRef.current;
    if (!el) return;
    if (prependToken > 0 && prependToken !== lastPrependTokenRef.current) {
      lastPrependTokenRef.current = prependToken;
      const delta = el.scrollHeight - prevScrollHeightRef.current;
      if (delta > 0) {
        el.scrollTop += delta;
      }
    }
    prevScrollHeightRef.current = el.scrollHeight;
  }, [code, prependToken]);

  // Sync cursor & scroll to target VA in ASM mode (when leaving CFG Graph, pressing Tab from Pseudocode, jumping G, or pressing Esc Back!)
  React.useEffect(() => {
    if (language !== "asm" || !scrollToVa || scrollToVa === lastScrollToVaRef.current) return;
    const el = scrollContainerRef.current;
    if (!el || asmRows.length === 0) return;
    const rawTarget = scrollToVa.split("#")[0].trim();
    const wantBig = parseHexToBigInt(rawTarget);
    const norm = wantBig !== null ? `0x${wantBig.toString(16)}` : rawTarget.toLowerCase();

    let matchIdx = asmRows.findIndex((r) => r.type === "insn" && r.vaHex.toLowerCase() === norm);
    if (matchIdx < 0 && wantBig !== null) {
      matchIdx = asmRows.findIndex((r) => {
        if (!("vaHex" in r)) return false;
        const rBig = parseHexToBigInt(r.vaHex);
        return rBig !== null && rBig >= wantBig;
      });
    }

    if (matchIdx >= 0) {
      lastScrollToVaRef.current = scrollToVa;
      const row = asmRows[matchIdx];
      const firstSeg = getAsmRowSegments(row)[0];
      preferredColRef.current = 0;
      updateCursor({
        rowIdx: matchIdx,
        segKey: firstSeg?.segKey,
        charOffset: 0,
        tokenIdx: firstSeg?.tokenIdx,
        va: "vaHex" in row ? row.vaHex : norm,
        rawBytes: row.type === "insn" ? row.fullBytes : undefined,
        mnemonic: row.type === "insn" ? row.mnemonic : undefined,
        rawOperands: row.type === "insn" ? row.rawOperands : undefined,
        tokenText: firstSeg?.tokenText,
        tokenKind: firstSeg?.kind,
        localLabel: firstSeg?.localLabel,
        navTarget: firstSeg?.navTarget,
      });
      const scrollNow = () => {
        const domRow = scrollContainerRef.current?.querySelector<HTMLElement>(`[data-row-idx="${matchIdx}"]`);
        domRow?.scrollIntoView({ behavior: "auto", block: "center" });
      };
      scrollNow();
      const raf = window.requestAnimationFrame(scrollNow);
      return () => window.cancelAnimationFrame(raf);
    }
  }, [asmRows, language, scrollToVa, updateCursor]);

  // Sync cursor & scroll to target C line in Pseudocode mode (when pressing Tab / F5 from IDA View-A or restoring history!)
  React.useEffect(() => {
    if (language !== "pseudocode" || !scrollToLine || scrollToLine === lastScrollToLineRef.current) return;
    if (pseudoLines.length === 0) return;
    const parsedLine = Number.parseInt(scrollToLine.split("#")[0], 10);
    if (Number.isNaN(parsedLine)) return;
    lastScrollToLineRef.current = scrollToLine;
    const clamped = Math.max(0, Math.min(pseudoLines.length - 1, parsedLine));
    const segs = getPseudoRowSegments(pseudoLines[clamped] || []);
    const firstNonWs = segs.find((s) => s.text.trim().length > 0) ?? segs[0];
    preferredColRef.current = firstNonWs ? segmentPosToCol(segs, firstNonWs.segKey, 0) : 0;
    updateCursor({
      rowIdx: clamped,
      segKey: firstNonWs?.segKey,
      charOffset: 0,
      tokenIdx: firstNonWs?.tokenIdx,
      va: funcVa,
      tokenText: firstNonWs?.tokenText,
      tokenKind: firstNonWs?.kind,
      localLabel: firstNonWs?.localLabel,
      navTarget: firstNonWs?.navTarget,
    });
    const scrollNow = () => {
      const domRow = scrollContainerRef.current?.querySelector<HTMLElement>(`[data-row-idx="${clamped}"]`);
      domRow?.scrollIntoView({ behavior: "auto", block: "center" });
    };
    scrollNow();
    const raf = window.requestAnimationFrame(scrollNow);
    return () => window.cancelAnimationFrame(raf);
  }, [funcVa, language, pseudoLines, scrollToLine, updateCursor]);

  const handleViewportScroll = (e: React.UIEvent<HTMLDivElement>) => {
    const el = e.currentTarget;
    prevScrollHeightRef.current = el.scrollHeight;
    if (stickyScroll && stickyRafRef.current === null) {
      stickyRafRef.current = window.requestAnimationFrame(() => {
        stickyRafRef.current = null;
        const cur = scrollContainerRef.current;
        if (cur) measureTopVisibleRow(cur);
      });
    }
    if (onReachTop && hasPrev && !loadingPrev && el.scrollTop < 120) {
      onReachTop();
    }
    if (onReachBottom && hasNext && !loadingNext && el.scrollHeight - el.scrollTop - el.clientHeight < 280) {
      onReachBottom();
    }
  };

  const jumpToStickyLine = React.useCallback((scope: StickyScope) => {
    if (scope.lineIdx < 0) return;
    const el = scrollContainerRef.current;
    if (!el) return;
    const target = el.querySelector<HTMLElement>(`[data-row-idx="${scope.lineIdx}"]`);
    if (target) {
      el.scrollTo({ top: Math.max(0, target.offsetTop - 4), behavior: "smooth" });
    }
  }, []);

  const scrollToLocalLabel = React.useCallback(
    (labelId: string, fromVa?: string) => {
      const container = scrollContainerRef.current;
      if (!container) return;
      const lblRowIdx = asmRows.findIndex((r) => r.type === "label" && r.labelId === labelId);
      let destVa: string | undefined;
      if (lblRowIdx >= 0) {
        const r = asmRows[lblRowIdx];
        destVa = "vaHex" in r ? r.vaHex : undefined;
        onLocalJump?.(fromVa, destVa);
        updateCursor({
          rowIdx: lblRowIdx,
          va: destVa,
          tokenText: r.type === "label" ? r.labelName : undefined,
          tokenKind: "label_ref",
        });
      }
      const target = container.querySelector<HTMLElement>(`[data-asm-label="${CSS.escape(labelId)}"]`);
      if (target) {
        target.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    },
    [asmRows, onLocalJump, updateCursor],
  );

  const triggerAction = React.useCallback(
    (action: REIDAActionKind) => {
      if (!onAction) return;
      // Rename/Retype on a referenced callee/global targets that referenced VA (just like IDA!);
      // Patch/Undef/MakeCode/MakeFunc/Comment always target the CURRENT instruction VA.
      const useTargetVa = action === "rename" || action === "retype";
      const va = (useTargetVa ? cursor?.navTarget?.va : undefined) || cursor?.va || funcVa;
      const tokText = cursor?.tokenText;
      const tokKind = cursor?.tokenKind;
      const isLocalVar =
        language === "pseudocode" &&
        Boolean(tokText) &&
        tokKind === "var" &&
        !/^(?:sub_|fcn_|qword_|dword_|word_|byte_|unk_|off_)/i.test(tokText || "");
      onAction({
        action,
        language,
        va,
        rawBytes: cursor?.rawBytes,
        mnemonic: cursor?.mnemonic,
        rawOperands: cursor?.rawOperands,
        tokenText: tokText,
        tokenKind: tokKind,
        isLocalVar,
        lineNumber: cursor ? cursor.rowIdx + 1 : undefined,
      });
    },
    [cursor, funcVa, language, onAction],
  );

  const rowSegmentsAt = React.useCallback(
    (rowIdx: number): CaretSegment[] => {
      if (language === "asm") {
        const row = asmRows[rowIdx];
        return row ? getAsmRowSegments(row) : [];
      }
      const toks = pseudoLines[rowIdx];
      return toks ? getPseudoRowSegments(toks) : [];
    },
    [asmRows, language, pseudoLines],
  );

  const ensureCaretVisible = React.useCallback((rowIdx: number) => {
    window.requestAnimationFrame(() => {
      const container = scrollContainerRef.current;
      if (!container) return;
      const caretEl = container.querySelector<HTMLElement>(".ida-caret");
      if (caretEl) {
        caretEl.scrollIntoView({ behavior: "auto", block: "nearest", inline: "nearest" });
        return;
      }
      const domRow = container.querySelector<HTMLElement>(`[data-row-idx="${rowIdx}"]`);
      domRow?.scrollIntoView({ behavior: "auto", block: "nearest" });
    });
  }, []);

  const applyRowSegmentCursor = React.useCallback(
    (rowIdx: number, seg: CaretSegment | null, charOffset: number, recordPreferredCol: boolean) => {
      const segs = rowSegmentsAt(rowIdx);
      if (recordPreferredCol) {
        preferredColRef.current = seg ? segmentPosToCol(segs, seg.segKey, charOffset) : 0;
      }
      setSelectedIdent(seg?.localLabel || seg?.ident || null);

      if (language === "asm") {
        const row = asmRows[rowIdx];
        if (!row) return;
        updateCursor({
          rowIdx,
          segKey: seg?.segKey,
          charOffset: seg ? charOffset : 0,
          tokenIdx: seg?.tokenIdx,
          va: "vaHex" in row ? row.vaHex : funcVa,
          rawBytes: row.type === "insn" ? row.fullBytes : undefined,
          mnemonic: row.type === "insn" ? row.mnemonic : undefined,
          rawOperands: row.type === "insn" ? row.rawOperands : undefined,
          tokenText: seg?.tokenText,
          tokenKind: seg?.kind,
          localLabel: seg?.localLabel,
          navTarget: seg?.navTarget,
        });
      } else {
        updateCursor({
          rowIdx,
          segKey: seg?.segKey,
          charOffset: seg ? charOffset : 0,
          tokenIdx: seg?.tokenIdx,
          va: funcVa,
          tokenText: seg?.tokenText,
          tokenKind: seg?.kind,
          localLabel: seg?.localLabel,
          navTarget: seg?.navTarget,
        });
      }
      ensureCaretVisible(rowIdx);
    },
    [asmRows, ensureCaretVisible, funcVa, language, rowSegmentsAt, updateCursor],
  );

  const nextNavigableRow = React.useCallback(
    (fromIdx: number, delta: number): number => {
      if (lineCount === 0) return 0;
      let idx = Math.max(0, Math.min(lineCount - 1, fromIdx + delta));
      if (language === "asm") {
        const dir = delta >= 0 ? 1 : -1;
        while (idx > 0 && idx < asmRows.length - 1 && asmRows[idx].type === "bytes_cont") {
          idx += dir;
        }
      }
      return idx;
    },
    [asmRows, language, lineCount],
  );

  const stepCursorRow = React.useCallback(
    (delta: number) => {
      if (lineCount === 0) return;
      const start = cursor?.rowIdx ?? (delta > 0 ? -1 : lineCount);
      const nextIdx = nextNavigableRow(start, delta);
      const segs = rowSegmentsAt(nextIdx);
      const pos = colToSegmentPos(segs, preferredColRef.current);
      applyRowSegmentCursor(nextIdx, pos?.seg ?? null, pos?.charOffset ?? 0, false);
    },
    [applyRowSegmentCursor, cursor?.rowIdx, lineCount, nextNavigableRow, rowSegmentsAt],
  );

  const moveCaretHorizontal = React.useCallback(
    (delta: -1 | 1, byWord: boolean) => {
      if (lineCount === 0) return;
      const rowIdx = cursor?.rowIdx ?? 0;
      const segs = rowSegmentsAt(rowIdx);
      const curSegKey = cursor?.segKey ?? segs[0]?.segKey;
      const curOff = cursor?.charOffset ?? 0;
      const res = stepSegmentCaret(segs, curSegKey, curOff, delta, byWord);

      if (res === "next_row") {
        if (rowIdx >= lineCount - 1) return;
        const nextIdx = nextNavigableRow(rowIdx, 1);
        const nextSegs = rowSegmentsAt(nextIdx).filter((s) => s.text.length > 0);
        const first = nextSegs[0] ?? null;
        applyRowSegmentCursor(nextIdx, first, 0, true);
        return;
      }
      if (res === "prev_row") {
        if (rowIdx <= 0) return;
        const prevIdx = nextNavigableRow(rowIdx, -1);
        const prevSegs = rowSegmentsAt(prevIdx).filter((s) => s.text.length > 0);
        const last = prevSegs[prevSegs.length - 1] ?? null;
        applyRowSegmentCursor(prevIdx, last, last ? last.text.length : 0, true);
        return;
      }
      applyRowSegmentCursor(rowIdx, res.seg, res.charOffset, true);
    },
    [applyRowSegmentCursor, cursor, lineCount, nextNavigableRow, rowSegmentsAt],
  );

  const moveCaretBoundary = React.useCallback(
    (edge: "start" | "end") => {
      if (lineCount === 0) return;
      const rowIdx = cursor?.rowIdx ?? 0;
      const segs = rowSegmentsAt(rowIdx).filter((s) => s.text.length > 0);
      if (segs.length === 0) {
        applyRowSegmentCursor(rowIdx, null, 0, true);
        return;
      }
      if (edge === "end") {
        const last = segs[segs.length - 1];
        applyRowSegmentCursor(rowIdx, last, last.text.length, true);
        return;
      }
      // Smart Home: jump to first non-whitespace token (or col 0 if already there)
      const firstNonWs = segs.find((s) => s.text.trim().length > 0) ?? segs[0];
      if (cursor?.segKey === firstNonWs.segKey && (cursor.charOffset ?? 0) === 0) {
        applyRowSegmentCursor(rowIdx, segs[0], 0, true);
      } else {
        applyRowSegmentCursor(rowIdx, firstNonWs, 0, true);
      }
    },
    [applyRowSegmentCursor, cursor, lineCount, rowSegmentsAt],
  );

  // Complete Authentic IDA Pro Keyboard Shortcuts (Arrows, Home/End, PgUp/PgDn, Tab, F5, Esc, Enter, Space, G, X, N, Y, ;, E, U, C, P)
  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement | null;
    if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) {
      return;
    }

    // Tab or F5 -> flip focus & synchronize cursor between IDA View-A <-> Pseudocode-A!
    if ((e.key === "Tab" && !e.ctrlKey && !e.altKey) || e.key === "F5") {
      if (onTabSwitch) {
        e.preventDefault();
        onTabSwitch({ va: cursor?.va || funcVa, rowIdx: cursor?.rowIdx ?? 0 });
        return;
      }
    }

    if (e.key === "Escape") {
      e.preventDefault();
      if (showFind) {
        setShowFind(false);
        return;
      }
      onGoBack?.();
      return;
    }

    if (e.key === "ArrowLeft" && !e.altKey) {
      e.preventDefault();
      moveCaretHorizontal(-1, e.ctrlKey || e.metaKey);
      return;
    }
    if (e.key === "ArrowRight" && !e.altKey) {
      e.preventDefault();
      moveCaretHorizontal(1, e.ctrlKey || e.metaKey);
      return;
    }
    if (e.key === "Home" && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      moveCaretBoundary("start");
      return;
    }
    if (e.key === "End" && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      moveCaretBoundary("end");
      return;
    }
    if (e.key === "ArrowDown" && !e.altKey) {
      e.preventDefault();
      stepCursorRow(1);
      return;
    }
    if (e.key === "ArrowUp" && !e.altKey) {
      e.preventDefault();
      stepCursorRow(-1);
      return;
    }
    if (e.key === "PageDown" && !e.altKey) {
      e.preventDefault();
      stepCursorRow(20);
      return;
    }
    if (e.key === "PageUp" && !e.altKey) {
      e.preventDefault();
      stepCursorRow(-20);
      return;
    }

    if (e.key === "Enter" && !e.ctrlKey && !e.metaKey) {
      if (cursor?.localLabel) {
        e.preventDefault();
        scrollToLocalLabel(cursor.localLabel, cursor.va);
        return;
      }
      if (cursor?.navTarget && onNavigate) {
        e.preventDefault();
        onNavigate({ ...cursor.navTarget, openNewTab: language === "pseudocode" });
        return;
      }
    }

    // Ctrl+F / Cmd+F -> open inline pane search
    if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === "f") {
      e.preventDefault();
      setShowFind(true);
      return;
    }

    if (e.ctrlKey || e.metaKey || e.altKey) return;

    if (e.key === "?" && onShowShortcuts) {
      e.preventDefault();
      onShowShortcuts();
      return;
    }

    const k = e.key.toLowerCase();
    if (k === " " && language === "asm" && onToggleGraph) {
      e.preventDefault();
      onToggleGraph(cursor?.va || funcVa);
      return;
    }
    if (k === "g" && onOpenJumpModal) {
      e.preventDefault();
      onOpenJumpModal();
      return;
    }
    if (k === "x" && onShowXrefs) {
      e.preventDefault();
      onShowXrefs({
        va: cursor?.navTarget?.va || cursor?.va || funcVa,
        name: cursor?.tokenText,
      });
      return;
    }
    if (!onAction) return;
    if (k === "n") {
      e.preventDefault();
      triggerAction("rename");
    } else if (k === "y") {
      e.preventDefault();
      triggerAction("retype");
    } else if (k === ";") {
      e.preventDefault();
      triggerAction("comment");
    } else if (language === "asm" && k === "u") {
      e.preventDefault();
      triggerAction("undefine");
    } else if (language === "asm" && k === "d") {
      e.preventDefault();
      triggerAction("make_data");
    } else if (language === "asm" && k === "o") {
      e.preventDefault();
      triggerAction("make_offset");
    } else if (language === "asm" && k === "a") {
      e.preventDefault();
      triggerAction("make_string");
    } else if (language === "asm" && k === "c") {
      e.preventDefault();
      triggerAction("make_code");
    } else if (language === "asm" && k === "p") {
      e.preventDefault();
      triggerAction("make_func");
    } else if (language === "asm" && k === "e") {
      e.preventDefault();
      triggerAction("patch");
    }
  };

  const handleCopy = async () => {
    if (!trimmed) return;
    try {
      let textToCopy = code;
      if (language === "asm") {
        textToCopy = asmRows
          .map((row) => {
            switch (row.type) {
              case "addr_blank":
                return row.addr;
              case "addr_comment":
                return `${row.addr} ${row.comment}`;
              case "proc_dir":
                return `${row.addr} ${row.symName.padEnd(18, " ")}${row.directive}`;
              case "stub_def":
                return `${row.addr} ${row.varName.padEnd(18, " ")}${row.rhsTokens.map((t) => t.text).join("")}`;
              case "label":
                return row.xrefComment
                  ? `${row.addr} ${(row.labelName + ":").padEnd(36, " ")}${row.xrefComment}`
                  : `${row.addr} ${row.labelName}:`;
              case "bytes_cont":
                return showBytes ? `${row.addr} ${row.bytes}` : "";
              case "insn": {
                const ops = row.operands.map((t) => t.text).join("");
                const bytesCol = showBytes ? `${row.bytes.padEnd(18, " ")}` : "";
                const lblCol = row.dataLabel ? `${row.dataLabel.padEnd(16, " ")}` : "";
                return `${row.addr} ${bytesCol}${lblCol}${row.mnemonic.padEnd(8, " ")}${ops}`.trimEnd();
              }
              default:
                return row.rawText;
            }
          })
          .join("\n");
      }
      await navigator.clipboard.writeText(textToCopy);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* ignore */
    }
  };

  const renderTokenSpan = (
    tk: CodeToken,
    key: number,
    rowMeta: { rowIdx: number; va?: string; rawBytes?: string; mnemonic?: string; rawOperands?: string },
  ) => {
    const isHighlightedIdent =
      Boolean(selectedIdent && tk.ident && tk.ident === selectedIdent) ||
      Boolean(qLower && tk.text.toLowerCase().includes(qLower));
    const canNav = Boolean(onNavigate && tk.navTarget);
    const segKey = `tok:${key}`;
    const isCaretHere =
      isActivePane &&
      cursor?.rowIdx === rowMeta.rowIdx &&
      (cursor?.segKey === segKey || (cursor?.segKey === undefined && cursor?.tokenIdx === key));

    return (
      <span
        key={key}
        onContextMenu={(e) => {
          // Authentic IDA behavior: right-clicking a token moves the target cursor before opening ContextMenu.
          const sel = window.getSelection();
          if (sel && sel.toString().length > 0) return;
          onPaneFocus?.();
          const clickedOff = getClickedCharOffset(e, tk.text);
          const nextIdent = tk.localLabel || tk.ident || null;
          setSelectedIdent(nextIdent);
          updateCursor({
            ...rowMeta,
            segKey,
            charOffset: clickedOff,
            tokenIdx: key,
            tokenText: tk.text.trim() ? tk.text : undefined,
            tokenKind: tk.kind,
            localLabel: tk.localLabel,
            navTarget: tk.navTarget,
          });
        }}
        onClick={(e) => {
          // Do not hijack clicks if the user just finished dragging a text selection!
          const sel = window.getSelection();
          if (sel && sel.toString().length > 0) return;

          e.stopPropagation();
          scrollContainerRef.current?.focus({ preventScroll: true });
          onPaneFocus?.();

          // Ctrl+Click / Cmd+Click immediately jumps to navigable function/class/address
          if ((e.ctrlKey || e.metaKey) && canNav) {
            window.getSelection()?.removeAllRanges();
            onNavigate?.({ ...tk.navTarget!, openNewTab: language === "pseudocode" });
            return;
          }

          const clickedOff = getClickedCharOffset(e, tk.text);
          const segs = rowSegmentsAt(rowMeta.rowIdx);
          preferredColRef.current = segmentPosToCol(segs, segKey, clickedOff);

          // Authentic IDA Pro behavior: single-click ALWAYS places the blinking caret at clicked character & selects token
          // (so you can press ArrowLeft/Right, N/Y/X/;/E/Enter/Tab). NEVER jumps on single-click!
          const nextIdent = tk.localLabel || tk.ident || null;
          setSelectedIdent(nextIdent);
          updateCursor({
            ...rowMeta,
            segKey,
            charOffset: clickedOff,
            tokenIdx: key,
            tokenText: tk.text.trim() ? tk.text : undefined,
            tokenKind: tk.kind,
            localLabel: tk.localLabel,
            navTarget: tk.navTarget,
          });
        }}
        onDoubleClick={(e) => {
          // Authentic IDA Pro behavior: double-click (or Enter) follows label / symbol / address!
          if (tk.localLabel) {
            e.stopPropagation();
            window.getSelection()?.removeAllRanges();
            scrollToLocalLabel(tk.localLabel, rowMeta.va);
            return;
          }
          if (canNav) {
            e.stopPropagation();
            window.getSelection()?.removeAllRanges();
            onNavigate?.({ ...tk.navTarget!, openNewTab: language === "pseudocode" });
          }
        }}
        title={
          tk.localLabel
            ? `${tk.text} — Double-click or Enter to jump · N to rename`
            : canNav
              ? `${tk.text} — Double-click, Ctrl+Click, or Enter to open · N Rename · Y Type · X Xrefs`
              : tk.ident
                ? `${tk.text} — N Rename · Y Type · X Xrefs`
                : undefined
        }
        className={cn(
          canNav ? "cursor-pointer hover:underline decoration-current/60 underline-offset-2" : "cursor-text",
          tokenClassName(tk.kind),
          isHighlightedIdent &&
            "rounded-[2px] bg-[#fff176]/85 text-[#1f2328] ring-1 ring-[#eab308]/80 dark:bg-[#eab308]/30 dark:text-[#fef9c3] dark:ring-[#facc15]/60",
        )}
      >
        {renderTextWithCaret(tk.text, isCaretHere, cursor?.charOffset ?? 0)}
      </span>
    );
  };

  const hasActions = Boolean(onAction && trimmed && (cursor || funcVa));
  const ctxTargetLabel = cursor?.tokenText
    ? `${cursor.tokenText}${cursor.va ? ` @ ${cursor.va}` : funcVa ? ` @ ${funcVa}` : ""}`
    : cursor?.va || funcVa || "";
  const toggleStickyScroll = () => {
    setStickyScroll((v) => {
      const next = !v;
      if (next && scrollContainerRef.current) {
        measureTopVisibleRow(scrollContainerRef.current);
      }
      return next;
    });
  };
  const openXrefsAtCursor = () =>
    onShowXrefs?.({
      va: cursor?.navTarget?.va || cursor?.va || funcVa,
      name: cursor?.tokenText,
    });

  return (
    <div
      className={cn(
        "flex flex-col overflow-hidden rounded-md border bg-background text-foreground shadow-xs",
        fillHeight && "h-full min-h-0 flex-1 rounded-none border-0 shadow-none",
        "border-t-2 transition-colors",
        isActivePane ? "border-t-blue-500" : "border-t-transparent",
      )}
    >
      {/* Compact Single-Line Pane Header (h-8): custom slot (tabs or ASM mode) OR title + Find + ⋯ overflow */}
      <div className="flex h-8 shrink-0 items-center justify-between gap-2 border-b bg-muted/25 px-2 text-xs">
        {headerSlot ? (
          <div className="no-scrollbar flex h-full min-w-0 flex-1 items-center gap-1.5 overflow-x-auto">
            <span
              className={cn(
                "size-1.5 shrink-0 rounded-full transition-colors",
                isActivePane ? "bg-blue-500" : "bg-muted-foreground/30",
              )}
              title={isActivePane ? "Active IDA focus pane (Tab to switch)" : "Click or press Tab to focus"}
            />
            {headerSlot}
          </div>
        ) : (
          <div className="flex min-w-0 flex-1 items-center gap-1.5">
            <span
              className={cn(
                "size-1.5 shrink-0 rounded-full transition-colors",
                isActivePane ? "bg-blue-500" : "bg-muted-foreground/30",
              )}
              title={isActivePane ? "Active IDA focus pane (Tab to switch)" : "Click or press Tab to focus"}
            />
            <span className="truncate font-medium text-foreground">
              {title ?? (language === "pseudocode" ? "Pseudocode-A" : "IDA View-A")}
            </span>
            {headerExtra}
          </div>
        )}

        <div className="flex shrink-0 items-center gap-1">
          {badge && (
            <span className="hidden shrink-0 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground sm:inline">
              {badge}
            </span>
          )}
          {trimmed && (
            <span className="hidden shrink-0 font-mono text-[10.5px] tabular-nums text-muted-foreground md:inline">
              {lineCount}L
            </span>
          )}
          <Button
            type="button"
            variant={showFind ? "secondary" : "ghost"}
            size="icon-xs"
            onClick={() => setShowFind((v) => !v)}
            title="Find in pane (Ctrl+F)"
          >
            <SearchIcon />
          </Button>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button type="button" variant="ghost" size="icon-xs" title="Pane view & IDA actions (Right-click code)">
                <MoreHorizontalIcon />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56 text-xs">
              <DropdownMenuLabel className="text-[11px] font-medium text-muted-foreground">
                View options
              </DropdownMenuLabel>
              <DropdownMenuCheckboxItem checked={stickyScroll} onCheckedChange={toggleStickyScroll}>
                <PinIcon className="size-3.5" />
                Sticky scroll
              </DropdownMenuCheckboxItem>
              <DropdownMenuCheckboxItem checked={wrapLines} onCheckedChange={() => setWrapLines((v) => !v)}>
                <WrapTextIcon className="size-3.5" />
                Word wrap
              </DropdownMenuCheckboxItem>
              {language === "asm" && (
                <DropdownMenuCheckboxItem checked={showBytes} onCheckedChange={() => setShowBytes((v) => !v)}>
                  <EyeIcon className="size-3.5" />
                  Opcode bytes (6)
                </DropdownMenuCheckboxItem>
              )}
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={() => setShowFind((v) => !v)}>
                <SearchIcon className="size-3.5" />
                Find in pane
                <DropdownMenuShortcut>Ctrl+F</DropdownMenuShortcut>
              </DropdownMenuItem>
              <DropdownMenuItem disabled={!trimmed} onClick={() => void handleCopy()}>
                {copied ? <CheckIcon className="size-3.5 text-emerald-500" /> : <CopyIcon className="size-3.5" />}
                {copied ? "Copied!" : "Copy all code"}
              </DropdownMenuItem>
              {hasActions && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuLabel className="truncate font-mono text-[10.5px] text-muted-foreground">
                    {ctxTargetLabel || "IDA Actions"}
                  </DropdownMenuLabel>
                  <DropdownMenuItem onClick={() => triggerAction("rename")}>
                    <PencilIcon className="size-3.5" />
                    Rename symbol / var
                    <DropdownMenuShortcut>N</DropdownMenuShortcut>
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => triggerAction("retype")}>
                    <TypeIcon className="size-3.5" />
                    Set type / signature
                    <DropdownMenuShortcut>Y</DropdownMenuShortcut>
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => triggerAction("comment")}>
                    <MessageSquareIcon className="size-3.5" />
                    Add / edit comment
                    <DropdownMenuShortcut>;</DropdownMenuShortcut>
                  </DropdownMenuItem>
                  {onShowXrefs && (
                    <DropdownMenuItem onClick={openXrefsAtCursor}>
                      <GitForkIcon className="size-3.5" />
                      Cross-references
                      <DropdownMenuShortcut>X</DropdownMenuShortcut>
                    </DropdownMenuItem>
                  )}
                  {onOpenJumpModal && (
                    <DropdownMenuItem onClick={onOpenJumpModal}>
                      <NavigationIcon className="size-3.5" />
                      Jump to address…
                      <DropdownMenuShortcut>G</DropdownMenuShortcut>
                    </DropdownMenuItem>
                  )}
                  {language === "asm" && (
                    <>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem onClick={() => triggerAction("patch")}>
                        <WrenchIcon className="size-3.5" />
                        Patch bytes / NOP
                        <DropdownMenuShortcut>E</DropdownMenuShortcut>
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => triggerAction("undefine")}>
                        Undefine → db
                        <DropdownMenuShortcut>U</DropdownMenuShortcut>
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => triggerAction("make_data")}>
                        Cycle data (db/dw/dd/dq)
                        <DropdownMenuShortcut>D</DropdownMenuShortcut>
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => triggerAction("make_offset")}>
                        Make offset
                        <DropdownMenuShortcut>O</DropdownMenuShortcut>
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => triggerAction("make_string")}>
                        Make ASCII string
                        <DropdownMenuShortcut>A</DropdownMenuShortcut>
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => triggerAction("make_code")}>
                        Make code
                        <DropdownMenuShortcut>C</DropdownMenuShortcut>
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => triggerAction("make_func")}>
                        <SparklesIcon className="size-3.5" />
                        Create function
                        <DropdownMenuShortcut>P</DropdownMenuShortcut>
                      </DropdownMenuItem>
                      {onToggleGraph && (
                        <DropdownMenuItem onClick={() => onToggleGraph(cursor?.va || funcVa)}>
                          <NetworkIcon className="size-3.5" />
                          Toggle CFG Graph
                          <DropdownMenuShortcut>Space</DropdownMenuShortcut>
                        </DropdownMenuItem>
                      )}
                    </>
                  )}
                </>
              )}
              {onShowShortcuts && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onClick={onShowShortcuts}>
                    <KeyboardIcon className="size-3.5" />
                    Keyboard shortcuts
                    <DropdownMenuShortcut>?</DropdownMenuShortcut>
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Inline Find Bar */}
      {showFind && (
        <div className="flex shrink-0 items-center gap-2 border-b bg-muted/20 px-3 py-1">
          <SearchIcon className="size-3.5 text-muted-foreground" />
          <input
            type="text"
            value={findQuery}
            onChange={(e) => setFindQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                setShowFind(false);
                scrollContainerRef.current?.focus();
              }
            }}
            placeholder="Find variable, register, constant, or API… (Esc to close)"
            className="font-fira-ida min-w-0 flex-1 bg-transparent text-xs text-foreground outline-none placeholder:text-muted-foreground"
            autoFocus
          />
          {findQuery && (
            <button
              type="button"
              onClick={() => setFindQuery("")}
              className="text-muted-foreground hover:text-foreground"
            >
              <XIcon className="size-3.5" />
            </button>
          )}
        </div>
      )}

      {/* Main Scrollable IDA Code Surface wrapped in native-feel right-click ContextMenu (`select-text` preserved!) */}
      <ContextMenu>
        <ContextMenuTrigger asChild>
      <div
        ref={scrollContainerRef}
        tabIndex={0}
        onFocus={() => onPaneFocus?.()}
        onMouseDown={() => onPaneFocus?.()}
        onKeyDown={handleKeyDown}
        onScroll={handleViewportScroll}
        style={{ fontSize: `${fontSize}px`, lineHeight: 1.78 }}
        className={cn(
          "font-fira-ida relative cursor-text select-text overflow-auto bg-[#ffffff] text-[#1f2328] outline-none dark:bg-[#16191e] dark:text-[#e6edf3]",
          fillHeight ? "min-h-0 flex-1" : maxHeightClass,
        )}
      >
        {/* VS Code-style Sticky Scroll Scope Header (class / method / C prototype / XML tag / ASM proc) */}
        {activeStickyLines.length > 0 && (
          <div
            className="sticky top-0 left-0 z-20 border-b border-[#d0d7de] bg-[#f8fafc]/96 shadow-[0_2px_6px_-2px_rgba(0,0,0,0.14)] backdrop-blur-[2px] select-none dark:border-[#30363d] dark:bg-[#161920]/96 dark:shadow-[0_3px_10px_-2px_rgba(0,0,0,0.45)]"
            aria-label="Sticky scope header"
          >
            {activeStickyLines.map((sc, sIdx) => {
              const isSynthetic = sc.lineIdx < 0;
              const isXml = sc.kind === "xml" || isXmlDoc;
              const tokList =
                language === "pseudocode" ? tokenizeCodeLine(sc.text, isXml, symbolKinds) : null;
              return (
                <div
                  key={`${sc.kind}-${sc.lineIdx}-${sIdx}`}
                  onClick={() => jumpToStickyLine(sc)}
                  title={isSynthetic ? sc.text : `Jump to line ${sc.lineIdx + 1}`}
                  className={cn(
                    "flex items-baseline whitespace-pre transition-colors",
                    !isSynthetic && "cursor-pointer hover:bg-[#eef2f7] dark:hover:bg-[#232833]",
                    sIdx > 0 && "border-t border-[#e5e7eb]/60 dark:border-[#2a2f3a]/60",
                  )}
                >
                  {language === "pseudocode" && (
                    <span className="w-10 shrink-0 border-r border-[#e5e7eb] bg-[#f1f5f9] px-2 py-[1px] text-right text-[11px] text-[#8c959f] tabular-nums dark:border-[#2d323b] dark:bg-[#13161c] dark:text-[#6e7681]">
                      {isSynthetic ? "·" : sc.lineIdx + 1}
                    </span>
                  )}
                  <span
                    className={cn(
                      "min-w-0 flex-1 truncate py-[1px]",
                      language === "pseudocode" ? "px-4" : "px-3 text-[#0550ae] dark:text-[#79c0ff]",
                      isSynthetic && "italic opacity-75",
                    )}
                  >
                    {tokList
                      ? tokList.map((tk, ti) => (
                          <span key={ti} className={tokenClassName(tk.kind)}>
                            {tk.text}
                          </span>
                        ))
                      : sc.text}
                  </span>
                </div>
              );
            })}
          </div>
        )}
        {language === "asm" && hasPrev && onReachTop && (
          <div className="flex items-center justify-center border-b border-dashed border-border/70 bg-muted/20 py-1 font-sans text-[11px] text-muted-foreground">
            <button
              type="button"
              disabled={loadingPrev}
              onClick={onReachTop}
              className="cursor-pointer hover:text-foreground hover:underline disabled:opacity-60"
            >
              {loadingPrev ? "Loading earlier addresses…" : "↑ Scroll up or click to load earlier addresses"}
            </button>
          </div>
        )}
        {!trimmed ? (
          <div className="px-4 py-8 text-xs text-muted-foreground">{emptyMessage}</div>
        ) : language === "asm" ? (
          (() => {
            const hasDataLabels = asmRows.some((r) => r.type === "insn" && Boolean(r.dataLabel));
            const tailCols = (showBytes ? 1 : 0) + (hasDataLabels ? 1 : 0) + 2;
            const totalCols = tailCols + 1;
            return (
              <table className="w-full border-collapse">
                <tbody>
                  {asmRows.map((row, idx) => {
                    if (row.type === "bytes_cont" && !showBytes) {
                      return null;
                    }
                    const lineMatched = qLower !== "" && row.rawText.toLowerCase().includes(qLower);
                    const isCursorRow = cursor?.rowIdx === idx;
                    const activeSegKey = isActivePane && isCursorRow ? cursor?.segKey : undefined;
                    const activeOff = cursor?.charOffset ?? 0;
                    const showEmptyRowCaret = isActivePane && isCursorRow && !activeSegKey;
                    const rowVaHex = "vaHex" in row ? row.vaHex : undefined;
                    const rowBytes = row.type === "insn" ? row.fullBytes : undefined;
                    const rowMnemonic = row.type === "insn" ? row.mnemonic : undefined;
                    const rowOperands = row.type === "insn" ? row.rawOperands : undefined;

                    const clickNamedSegment = (
                      e: React.MouseEvent<HTMLElement>,
                      segKey: string,
                      fullText: string,
                      meta?: { ident?: string; tokenText?: string; tokenKind?: TokenKind },
                    ) => {
                      const sel = window.getSelection();
                      if (sel && sel.toString().length > 0) return;
                      e.stopPropagation();
                      scrollContainerRef.current?.focus({ preventScroll: true });
                      onPaneFocus?.();
                      const off = getClickedCharOffset(e, fullText);
                      const segs = getAsmRowSegments(row);
                      preferredColRef.current = segmentPosToCol(segs, segKey, off);
                      setSelectedIdent(meta?.ident ?? null);
                      updateCursor({
                        rowIdx: idx,
                        segKey,
                        charOffset: off,
                        va: rowVaHex,
                        rawBytes: rowBytes,
                        mnemonic: rowMnemonic,
                        rawOperands: rowOperands,
                        tokenText: meta?.tokenText,
                        tokenKind: meta?.tokenKind,
                      });
                    };

                    const selectThisRow = () => {
                      const sel = window.getSelection();
                      if (sel && sel.toString().length > 0) return;
                      scrollContainerRef.current?.focus({ preventScroll: true });
                      onPaneFocus?.();
                      const segs = getAsmRowSegments(row).filter((s) => s.text.length > 0);
                      const first = segs[0] ?? null;
                      preferredColRef.current = 0;
                      setSelectedIdent(first?.localLabel || first?.ident || null);
                      updateCursor({
                        rowIdx: idx,
                        segKey: first?.segKey,
                        charOffset: 0,
                        tokenIdx: first?.tokenIdx,
                        va: rowVaHex,
                        rawBytes: rowBytes,
                        mnemonic: rowMnemonic,
                        rawOperands: rowOperands,
                        tokenText: first?.tokenText,
                        tokenKind: first?.kind,
                        localLabel: first?.localLabel,
                        navTarget: first?.navTarget,
                      });
                    };

                    const rowCls = cn(
                      "cursor-text hover:bg-[#f0f4f9] dark:hover:bg-[#232730]",
                      isCursorRow && "bg-[#e8f0fe]/70 dark:bg-[#2a3344]/80",
                      lineMatched && "bg-amber-400/20 dark:bg-amber-400/15",
                    );

                    if (row.type === "addr_blank") {
                      return (
                        <tr key={idx} data-row-idx={idx} onClick={selectThisRow} className={rowCls}>
                          <td className="w-[15ch] py-[2px] pr-3 pl-3 whitespace-nowrap align-top">
                            <span className={tokenClassName("asm_addr")}>{row.addr}</span>
                          </td>
                          <td colSpan={tailCols} className="py-[2px] pr-4 align-top">
                            {showEmptyRowCaret && <span className="ida-caret" aria-hidden="true" />}
                            {"\u00A0"}
                          </td>
                        </tr>
                      );
                    }

                    if (row.type === "addr_comment") {
                      const caretOnComment = activeSegKey === "comment" || showEmptyRowCaret;
                      return (
                        <tr key={idx} data-row-idx={idx} onClick={selectThisRow} className={rowCls}>
                          <td className="w-[15ch] py-[2px] pr-3 pl-3 whitespace-nowrap align-top">
                            <span className={tokenClassName("asm_addr")}>{row.addr}</span>
                          </td>
                          <td colSpan={tailCols} className="py-[2px] pr-4 whitespace-pre align-top">
                            <span
                              onClick={(e) => clickNamedSegment(e, "comment", row.comment, { tokenKind: "comment" })}
                              className={tokenClassName("comment")}
                            >
                              {renderTextWithCaret(row.comment, caretOnComment, activeOff)}
                            </span>
                          </td>
                        </tr>
                      );
                    }

                    if (row.type === "proc_dir") {
                      const caretOnSym = activeSegKey === "proc_sym" || showEmptyRowCaret;
                      const caretOnDir = activeSegKey === "proc_dir";
                      return (
                        <tr key={idx} data-row-idx={idx} onClick={selectThisRow} className={rowCls}>
                          <td className="w-[15ch] py-[2px] pr-3 pl-3 whitespace-nowrap align-top">
                            <span className={tokenClassName("asm_addr")}>{row.addr}</span>
                          </td>
                          <td className={cn(showBytes ? "w-[19ch]" : "w-[13ch]", "py-[2px] pr-3 whitespace-nowrap align-top")}>
                            <span
                              onClick={(e) =>
                                clickNamedSegment(e, "proc_sym", row.symName, {
                                  ident: row.symName.toLowerCase(),
                                  tokenText: row.symName,
                                  tokenKind: "func",
                                })
                              }
                              className={tokenClassName("func")}
                            >
                              {renderTextWithCaret(row.symName, caretOnSym, activeOff)}
                            </span>
                          </td>
                          <td colSpan={tailCols - 1} className="py-[2px] pr-4 whitespace-pre align-top">
                            <span
                              onClick={(e) => clickNamedSegment(e, "proc_dir", row.directive, { tokenKind: "type" })}
                              className={tokenClassName("type")}
                            >
                              {renderTextWithCaret(row.directive, caretOnDir, activeOff)}
                            </span>
                          </td>
                        </tr>
                      );
                    }

                    if (row.type === "stub_def") {
                      const lowerVar = row.varName.toLowerCase();
                      const varHighlighted = selectedIdent === lowerVar;
                      const caretOnVar = activeSegKey === "stub_var" || showEmptyRowCaret;
                      return (
                        <tr key={idx} data-row-idx={idx} onClick={selectThisRow} className={rowCls}>
                          <td className="w-[15ch] py-[2px] pr-3 pl-3 whitespace-nowrap align-top">
                            <span className={tokenClassName("asm_addr")}>{row.addr}</span>
                          </td>
                          <td className={cn(showBytes ? "w-[19ch]" : "w-[13ch]", "py-[2px] pr-3 whitespace-nowrap align-top")}>
                            <span
                              onClick={(e) =>
                                clickNamedSegment(e, "stub_var", row.varName, {
                                  ident: lowerVar,
                                  tokenText: row.varName,
                                  tokenKind: "stack_var",
                                })
                              }
                              title="Click to highlight stack references · N to rename"
                              className={cn(
                                tokenClassName("stack_var"),
                                "cursor-text",
                                varHighlighted &&
                                  "rounded-[2px] bg-[#fff176]/85 text-[#1f2328] ring-1 ring-[#eab308]/80 dark:bg-[#eab308]/30 dark:text-[#fef9c3] dark:ring-[#facc15]/60",
                              )}
                            >
                              {renderTextWithCaret(row.varName, caretOnVar, activeOff)}
                            </span>
                          </td>
                          <td colSpan={tailCols - 1} className="py-[2px] pr-4 whitespace-pre align-top">
                            {row.rhsTokens.map((tk, tIdx) => renderTokenSpan(tk, tIdx, { rowIdx: idx, va: row.vaHex }))}
                          </td>
                        </tr>
                      );
                    }

                    if (row.type === "label") {
                      const lblHighlighted = selectedIdent === row.labelId;
                      const lblText = `${row.labelName}:`;
                      const caretOnLabel = activeSegKey === "label" || showEmptyRowCaret;
                      return (
                        <tr key={idx} data-row-idx={idx} data-asm-label={row.labelId} onClick={selectThisRow} className={rowCls}>
                          <td className="w-[15ch] py-[2px] pr-3 pl-3 whitespace-nowrap align-top">
                            <span className={tokenClassName("asm_addr")}>{row.addr}</span>
                          </td>
                          <td colSpan={tailCols - 1} className="py-[2px] pr-3 whitespace-nowrap align-top">
                            <span
                              onClick={(e) =>
                                clickNamedSegment(e, "label", lblText, {
                                  ident: row.labelId,
                                  tokenText: row.labelName,
                                  tokenKind: "label_ref",
                                })
                              }
                              title="Click to highlight branches · N to rename label · X for xrefs"
                              className={cn(
                                "cursor-text text-[#b45309] dark:text-[#ffa657]",
                                lblHighlighted &&
                                  "rounded-[2px] bg-[#fff176]/85 text-[#1f2328] ring-1 ring-[#eab308]/80 dark:bg-[#eab308]/30 dark:text-[#fef9c3] dark:ring-[#facc15]/60",
                              )}
                            >
                              {renderTextWithCaret(lblText, caretOnLabel, activeOff)}
                            </span>
                          </td>
                          <td className="py-[2px] pr-4 whitespace-pre align-top">
                            {row.xrefComment && <span className={tokenClassName("comment")}>{row.xrefComment}</span>}
                          </td>
                        </tr>
                      );
                    }

                    if (row.type === "bytes_cont") {
                      return (
                        <tr key={idx} data-row-idx={idx} onClick={selectThisRow} className={rowCls}>
                          <td className="w-[15ch] py-[2px] pr-3 pl-3 whitespace-nowrap align-top">
                            <span className={tokenClassName("asm_addr")}>{row.addr}</span>
                          </td>
                          <td className="w-[19ch] py-[2px] pr-3 whitespace-pre align-top">
                            <span className={tokenClassName("asm_bytes")}>{row.bytes}</span>
                          </td>
                          {hasDataLabels && <td className="w-[15ch] py-[2px] pr-3 align-top" />}
                          <td className={cn(hasDataLabels ? "w-[8ch]" : "w-[13ch]", "py-[2px] pr-3 align-top")} />
                          <td className="py-[2px] pr-4 align-top" />
                        </tr>
                      );
                    }

                    if (row.type === "banner") {
                      return (
                        <tr key={idx} data-row-idx={idx} onClick={selectThisRow} className={rowCls}>
                          <td colSpan={totalCols} className="px-3 py-[2px] whitespace-pre align-top">
                            {showEmptyRowCaret && <span className="ida-caret" aria-hidden="true" />}
                            {row.tokens.length === 0
                              ? "\u00A0"
                              : row.tokens.map((tk, tIdx) => renderTokenSpan(tk, tIdx, { rowIdx: idx }))}
                          </td>
                        </tr>
                      );
                    }

                    // row.type === "insn" — address and opcode bytes are FULLY selectable & copyable!
                    const caretOnDataLabel = activeSegKey === "data_label";
                    const caretOnMnemonic = activeSegKey === "mnemonic" || (!row.dataLabel && showEmptyRowCaret);
                    const dataLabelIdent = row.dataLabel?.toLowerCase();
                    const dataLabelHighlighted = Boolean(dataLabelIdent && selectedIdent === dataLabelIdent);
                    return (
                      <tr
                        key={idx}
                        data-row-idx={idx}
                        data-asm-va={row.vaHex.toLowerCase()}
                        onClick={selectThisRow}
                        className={rowCls}
                      >
                        <td className="w-[15ch] py-[2px] pr-3 pl-3 whitespace-nowrap align-top">
                          <span className={tokenClassName("asm_addr")}>{row.addr}</span>
                        </td>
                        {showBytes && (
                          <td className="w-[19ch] py-[2px] pr-3 whitespace-pre align-top">
                            <span className={tokenClassName("asm_bytes")}>{row.bytes}</span>
                          </td>
                        )}
                        {hasDataLabels && (
                          <td className="w-[15ch] py-[2px] pr-3 whitespace-nowrap align-top">
                            {row.dataLabel && (
                              <span
                                onClick={(e) =>
                                  clickNamedSegment(e, "data_label", row.dataLabel!, {
                                    ident: dataLabelIdent,
                                    tokenText: row.dataLabel,
                                    tokenKind: "global_sym",
                                  })
                                }
                                title="Click to select · N Rename · X Xrefs · D Data · O Offset"
                                className={cn(
                                  "cursor-text text-[#1f2328] dark:text-[#e6edf3]",
                                  dataLabelHighlighted &&
                                    "rounded-[2px] bg-[#fff176]/85 text-[#1f2328] ring-1 ring-[#eab308]/80 dark:bg-[#eab308]/30 dark:text-[#fef9c3] dark:ring-[#facc15]/60",
                                )}
                              >
                                {renderTextWithCaret(row.dataLabel, caretOnDataLabel || (Boolean(row.dataLabel) && showEmptyRowCaret), activeOff)}
                              </span>
                            )}
                          </td>
                        )}
                        <td
                          className={cn(
                            hasDataLabels ? "w-[8ch]" : "w-[13ch]",
                            "py-[2px] pr-3 whitespace-nowrap align-top",
                            tokenClassName(row.opKind),
                          )}
                        >
                          <span onClick={(e) => clickNamedSegment(e, "mnemonic", row.mnemonic, { tokenKind: row.opKind })}>
                            {renderTextWithCaret(row.mnemonic, caretOnMnemonic, activeOff)}
                          </span>
                        </td>
                        <td
                          className={cn(
                            "py-[2px] pr-5 align-top",
                            wrapLines ? "break-all whitespace-pre-wrap" : "whitespace-pre",
                          )}
                        >
                          {row.operands.map((tk, tIdx) =>
                            renderTokenSpan(tk, tIdx, {
                              rowIdx: idx,
                              va: row.vaHex,
                              rawBytes: row.fullBytes,
                              mnemonic: row.mnemonic,
                              rawOperands: row.rawOperands,
                            }),
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            );
          })()
        ) : (
          /* Hex-Rays C Pseudocode Table */
          <table className="w-full border-collapse">
            <tbody>
              {pseudoLines.map((tokens, lineIdx) => {
                const rawLineMatch =
                  qLower !== "" && tokens.some((tk) => tk.text.toLowerCase().includes(qLower));
                const isCursorRow = cursor?.rowIdx === lineIdx;
                const showLineCaret = isActivePane && isCursorRow && !cursor?.segKey && cursor?.tokenIdx === undefined;
                const firstCodeIdx = tokens.findIndex((tk) => tk.text.trim().length > 0);
                return (
                  <tr
                    key={lineIdx}
                    data-row-idx={lineIdx}
                    onClick={() => {
                      const sel = window.getSelection();
                      if (sel && sel.toString().length > 0) return;
                      scrollContainerRef.current?.focus({ preventScroll: true });
                      onPaneFocus?.();
                      const segs = getPseudoRowSegments(tokens).filter((s) => s.text.length > 0);
                      const last = segs[segs.length - 1] ?? null;
                      preferredColRef.current = last ? segmentPosToCol(segs, last.segKey, last.text.length) : 0;
                      setSelectedIdent(last?.localLabel || last?.ident || null);
                      updateCursor({
                        rowIdx: lineIdx,
                        segKey: last?.segKey,
                        charOffset: last ? last.text.length : 0,
                        tokenIdx: last?.tokenIdx,
                        va: funcVa,
                        tokenText: last?.tokenText,
                        tokenKind: last?.kind,
                        localLabel: last?.localLabel,
                        navTarget: last?.navTarget,
                      });
                    }}
                    className={cn(
                      "cursor-text hover:bg-[#f0f4f9] dark:hover:bg-[#232730]",
                      isCursorRow && "bg-[#e8f0fe]/70 dark:bg-[#2a3344]/80",
                      rawLineMatch && "bg-amber-400/20 dark:bg-amber-400/15",
                    )}
                  >
                    <td className="w-10 border-r border-[#e5e7eb] bg-[#f6f8fa] px-2 py-[2px] text-right text-[11px] text-[#8c959f] select-none align-top dark:border-[#2d323b] dark:bg-[#16191e] dark:text-[#6e7681]">
                      {lineIdx + 1}
                    </td>
                    <td
                      className={cn(
                        "px-4 py-[2px] align-top",
                        wrapLines ? "break-all whitespace-pre-wrap" : "whitespace-pre",
                      )}
                    >
                      {tokens.length === 0 ? (
                        <>
                          {showLineCaret && <span className="ida-caret" aria-hidden="true" />}
                          {"\u00A0"}
                        </>
                      ) : (
                        tokens.map((tk, tIdx) => (
                          <React.Fragment key={tIdx}>
                            {showLineCaret && (firstCodeIdx < 0 ? tIdx === 0 : tIdx === firstCodeIdx) && (
                              <span className="ida-caret" aria-hidden="true" />
                            )}
                            {renderTokenSpan(tk, tIdx, { rowIdx: lineIdx, va: funcVa })}
                          </React.Fragment>
                        ))
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
        {language === "asm" && hasNext && onReachBottom && (
          <div className="flex items-center justify-center border-t border-dashed border-border/70 bg-muted/20 py-1.5 font-sans text-[11px] text-muted-foreground">
            <button
              type="button"
              disabled={loadingNext}
              onClick={onReachBottom}
              className="cursor-pointer hover:text-foreground hover:underline disabled:opacity-60"
            >
              {loadingNext ? "Streaming next addresses…" : "↓ Scroll down or click to load next addresses"}
            </button>
          </div>
        )}
      </div>
        </ContextMenuTrigger>
        <ContextMenuContent className="w-60 text-xs">
          {ctxTargetLabel && (
            <>
              <ContextMenuLabel className="truncate font-mono text-[10.5px] text-muted-foreground">
                {ctxTargetLabel}
              </ContextMenuLabel>
              <ContextMenuSeparator />
            </>
          )}
          {cursor?.navTarget && onNavigate && (
            <ContextMenuItem onClick={() => onNavigate({ ...cursor.navTarget!, openNewTab: language === "pseudocode" })}>
              <NavigationIcon className="size-3.5" />
              Follow {cursor.tokenText || cursor.navTarget.va}
              <ContextMenuShortcut>Enter</ContextMenuShortcut>
            </ContextMenuItem>
          )}
          {hasActions && (
            <>
              <ContextMenuItem onClick={() => triggerAction("rename")}>
                <PencilIcon className="size-3.5" />
                Rename symbol / var
                <ContextMenuShortcut>N</ContextMenuShortcut>
              </ContextMenuItem>
              <ContextMenuItem onClick={() => triggerAction("retype")}>
                <TypeIcon className="size-3.5" />
                Set type / signature
                <ContextMenuShortcut>Y</ContextMenuShortcut>
              </ContextMenuItem>
              <ContextMenuItem onClick={() => triggerAction("comment")}>
                <MessageSquareIcon className="size-3.5" />
                Add / edit comment
                <ContextMenuShortcut>;</ContextMenuShortcut>
              </ContextMenuItem>
            </>
          )}
          {onShowXrefs && (
            <ContextMenuItem onClick={openXrefsAtCursor}>
              <GitForkIcon className="size-3.5" />
              Cross-references
              <ContextMenuShortcut>X</ContextMenuShortcut>
            </ContextMenuItem>
          )}
          {onOpenJumpModal && (
            <ContextMenuItem onClick={onOpenJumpModal}>
              <NavigationIcon className="size-3.5" />
              Jump to address / symbol…
              <ContextMenuShortcut>G</ContextMenuShortcut>
            </ContextMenuItem>
          )}
          {language === "asm" && hasActions && (
            <>
              <ContextMenuSeparator />
              <ContextMenuItem onClick={() => triggerAction("patch")}>
                <WrenchIcon className="size-3.5" />
                Patch bytes / NOP
                <ContextMenuShortcut>E</ContextMenuShortcut>
              </ContextMenuItem>
              <ContextMenuItem onClick={() => triggerAction("undefine")}>
                Undefine → db
                <ContextMenuShortcut>U</ContextMenuShortcut>
              </ContextMenuItem>
              <ContextMenuItem onClick={() => triggerAction("make_data")}>
                Cycle data (db/dw/dd/dq)
                <ContextMenuShortcut>D</ContextMenuShortcut>
              </ContextMenuItem>
              <ContextMenuItem onClick={() => triggerAction("make_offset")}>
                Make offset
                <ContextMenuShortcut>O</ContextMenuShortcut>
              </ContextMenuItem>
              <ContextMenuItem onClick={() => triggerAction("make_string")}>
                Make ASCII string
                <ContextMenuShortcut>A</ContextMenuShortcut>
              </ContextMenuItem>
              <ContextMenuItem onClick={() => triggerAction("make_code")}>
                Make code
                <ContextMenuShortcut>C</ContextMenuShortcut>
              </ContextMenuItem>
              <ContextMenuItem onClick={() => triggerAction("make_func")}>
                <SparklesIcon className="size-3.5" />
                Create function
                <ContextMenuShortcut>P</ContextMenuShortcut>
              </ContextMenuItem>
            </>
          )}
          <ContextMenuSeparator />
          {language === "asm" && onToggleGraph && (
            <ContextMenuItem onClick={() => onToggleGraph(cursor?.va || funcVa)}>
              <NetworkIcon className="size-3.5" />
              Toggle CFG Graph
              <ContextMenuShortcut>Space</ContextMenuShortcut>
            </ContextMenuItem>
          )}
          {onTabSwitch && (
            <ContextMenuItem onClick={() => onTabSwitch({ va: cursor?.va || funcVa, rowIdx: cursor?.rowIdx ?? 0 })}>
              Switch to {language === "asm" ? "Pseudocode" : "Disassembly"}
              <ContextMenuShortcut>Tab</ContextMenuShortcut>
            </ContextMenuItem>
          )}
          <ContextMenuItem onClick={() => setShowFind(true)}>
            <SearchIcon className="size-3.5" />
            Find in pane
            <ContextMenuShortcut>Ctrl+F</ContextMenuShortcut>
          </ContextMenuItem>
          <ContextMenuItem
            disabled={!trimmed}
            onClick={() => {
              const selText = window.getSelection()?.toString();
              if (selText) {
                void navigator.clipboard.writeText(selText);
              } else {
                void handleCopy();
              }
            }}
          >
            <CopyIcon className="size-3.5" />
            Copy selection / code
            <ContextMenuShortcut>Ctrl+C</ContextMenuShortcut>
          </ContextMenuItem>
        </ContextMenuContent>
      </ContextMenu>
    </div>
  );
}
