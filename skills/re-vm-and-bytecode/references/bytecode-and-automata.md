# Giant State Machines, Python Bytecode, WebAssembly & JS DSL VMs

## 1. Giant State-Machine / Maze / Automaton VMs

When a binary implements 1,000–100,000 states (`state = next_table[state][input_byte]` or mutually tail-calling state functions):
1. Extract the transition graph statically in `re_python_solve`: `(state, input_byte) -> (next_state, side_effect)`.
2. Identify `START_STATE`, `ACCEPT_STATE`, and any explicit `TRAP`/`DEAD_STATE`.
3. **Crucial State-Key Rule**: check whether transitions also mutate an auxiliary accumulator/buffer read at `ACCEPT_STATE`:
   - Pure DFA/maze: BFS over `state` finds a shortest accepting input when the reachable state graph is small.
   - Stateful transducer: BFS/Dijkstra visited key MUST be `(state_id, live_buffer_tuple)`, pruning dead states.

---

## 2. Python Bytecode (`.pyc`, PyInstaller, Opcode Remapping & PyArmor)

### PyInstaller & Packaged Python
1. Locate the `MEI\x0c\x0b\x0a\x0b\x0e` cookie near EOF (`re_python_solve`), parse the `CArchive` TOC, and extract entry `.pyc` + `PYZ-00.pyz` zlib entries into `ARTEX_EXTRACT_DIR`.
2. **Header note**: Python 3.7+ `.pyc` uses a **16-byte header** (`[magic:4][bitfield:4][timestamp/hash:8]`) before the `marshal`-serialized code object; entry scripts inside PyInstaller CArchive often strip this header — prepend the matching `PYZ` magic header before parsing.
3. **Safety rule**: **NEVER `import` untrusted `.pyc` modules** — parse serialized `marshal` structures or inspect bytecode opcodes statically.

### Remapped Python Opcodes (Modified CPython)
When bundled `libpython3.x.so` / `python3x.dll` makes stock `dis` produce nonsense, locate `_PyEval_EvalFrameDefault` (string xrefs or 256-entry dispatch table) to recover the `remapped_opcode -> standard CPython` mapping.

---

## 3. WebAssembly (`.wasm`) & JavaScript Custom DSL VMs

### WebAssembly Static Reversing
- Inspect WASM sections (`Type(1)`, `Import(2)`, `Function(3)`, `Table(4)`, `Memory(5)`, `Global(6)`, `Export(7)`, `Element(9)`, `Code(10)`, `Data(11)`).
- **Data Segments (`Section 11`)** hold initial linear-memory constants, encrypted targets, and S-boxes at explicit linear-memory offsets — extract them before reading stack code.
- **Shadow Stack Convention**: C/Rust/Go compiled to WASM tracks a linear-memory stack pointer in `global[0]` (often descending from `0x10000`); arguments are frequently pointers into linear memory rather than scalar `i32`/`i64` values.

### JavaScript Custom Opcode / DSL VMs (IIFE Switch Dispatchers)
When facing minified JSVMP / custom JS virtual machines (large single-line IIFE with single-letter constant aliases, central `switch(pc & mask)` loop, and rotated constant pool):
1. Do not beautify and read tens of thousands of lines by hand.
2. Write a small regex/AST extractor in `re_python_solve` to dump the alias table, constant/string pool + rotation decoder, opcode bit-packing layout, and handler categories (`BRANCH`, `CALL`, `LOAD/STORE`, `ARITH`, `CMP`).
3. Trace or emulate only around input consumption and final token/signature generation.
