# Desktop WebView Apps (Tauri, Electron, Wails) & Embedded JS-Native Bridges

Modern desktop binaries (`15–80 MiB` stripped Rust/C++/Go executables) bundle a web frontend (`HTML/JS/WASM`) alongside native host callbacks (`tauri::command`, embedded V8/QuickJS). **Never run whole-binary auto-analysis on a 20+ MB WebView/V8 binary** — extract frontend assets first, then use targeted decompilation (`target_addresses="0x..."`) strictly on user handlers.

## 1. Tauri (`tauri-codegen` / `wry` / `tao`) — Headerless Raw-Brotli Assets

- **Why archive scanners fail**: Tauri does **not** embed `.zip`/`.tar`/`.gz`. It compresses each frontend asset at compile time using **headerless raw Brotli** (zero magic bytes) and stores a Rust slice map linking path `&str` `(path_va, path_len)` to compressed `&[u8]` `(blob_va, blob_len)` in `.data.rel.ro` / `.rdata`.
- **Static extraction workflow (`re_python_solve` with `lief` + `brotli`)**:
  1. Map section `VA <-> file_offset` via `lief`.
  2. Scan `.data.rel.ro`/`.rdata` at 8-byte alignment for `(path_va, path_len, blob_va, blob_len)` tuples (also check `+8`/`+16` stride if separated by a `phf::Map` hash/displace field) where `path` resolves to a printable asset path (e.g. `"/index.html"`, `"/assets/..."`).
  3. Run `brotli.decompress(blob)` and write extracted files into `ARTEX_EXTRACT_DIR`.
- **Native IPC commands (`#[tauri::command]`)**: search extracted JS for `__TAURI__.invoke` / `__TAURI_INTERNALS__.invoke`, locate those command name strings in native `.rodata` (`re_search_strings`), trace xrefs to the `invoke_handler` dispatcher, and decompile only the handler VAs with `target_addresses`.

## 2. Electron (`app.asar` / `.jsc`) & Wails (`embed.FS`)

- **Electron**: extract `resources/app.asar` (`[4B header_pickle_sz][4B json_pickle_sz][4B json_str_len][json]` + concatenated files starting at `8 + json_pickle_sz`). For `bytenode` `.jsc` bytecode, check the 12-byte V8 version header (`magic + version_hash`).
- **Wails (Go)**: assets live uncompressed or gzip-compressed inside Go `embed.FS` in `.rodata`; locate `index.html` via `re_search_strings` and slice using explicit Go `(ptr, len)` descriptors.

## 3. Embedded V8 / QuickJS / JSC — Host-Replaced Callback Trap

1. **Never trust standalone JS execution alone**: extracted JS may look standard (`Math.min`, `Array.prototype.sort`, `String.prototype.replaceAll`), yet running it in stock Node produces a decoy output because the native host overrides JS built-ins or injects native `FunctionTemplate` / `JS_NewCFunction` callbacks before script execution.
2. **Why naive string xrefs fail in statically linked V8**: V8 contains thousands of internal built-in name strings — xrefs to `"min"` hit V8's internal bootstrapper rather than user hooks.
3. **Locating the real native callbacks fast**:
   - Start from user entrypoint (`main` via `__libc_start_main` or Rust panic `src/main.rs` xrefs — outside V8's library bulk) and trace isolate/context initialization right before `v8::Script::Compile` / `Run`.
   - Scan that user-code region (`capstone` in `re_python_solve`) for repeated callback registrations (`lea reg, [rip + callback_fn]` feeding `FunctionTemplate::New` / `SetNativeDataProperty`, or static `(js_name_ptr, js_name_len, native_fn_va)` tables).
   - Decompile **only** the user setup function and each registered callback VA via `target_addresses="0x...,0x..."`, verify argument unwrapping (`Int32Value` vs `NumberValue`, `GetReturnValue().Set(...)`), and port the true native semantics into your solver.
