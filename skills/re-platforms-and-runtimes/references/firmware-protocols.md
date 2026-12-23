# Raw Firmware Images, Game ROMs & Binary Protocol Reconstruction

> **Decompiler Selection**: Use `provider="ida"` or `provider="ghidra"` for standard native PE/ELF/Mach-O (using `target_addresses="0x..."` on large binaries); use `provider="ghidra"` or `provider="rizin"` for game console ROMs (GBA/NDS/N64/PSX/SNES/GB) and exotic MCU/DSP ISAs (SuperH, TriCore, Xtensa, PIC, 8051).

## 1. Determining Base Load Address of Headerless `.bin` Firmware

When analyzing a raw `.bin` MCU/bootloader image with no ELF/PE headers (`ImageBase` unknown):
1. **ARM Cortex-M Vector Table Check (Offset `0x0`)**:
   - Word `0` (`0x00`): initial `MSP` (SRAM address, e.g. `0x20020000`).
   - Word `1` (`0x04`): `Reset_Handler | 1` (Thumb bit `0` set, e.g. `0x08000189` -> Flash base `0x08000000` on STM32; common bases: STM32 `0x08000000`, nRF `0x00000000`, NXP/LPC `0x00000000`/`0x1A000000`, ESP32 `0x400D0000`/`0x3F400000`, U-Boot `LoadAddr` in `uImage` header).
2. **Literal-Pool String Pointer Alignment (`re_python_solve`)**:
   - Collect file offsets `S` of ASCII strings in the `.bin` and 32-bit aligned words `W` whose high byte matches plausible flash/ROM address space.
   - Histogram `(w - s)` across candidate pairs: the sharp mode peak is the exact base load address.

## 2. Wire Protocol & File Format State-Machine Recovery

- Trace ingress (`recv`, `read`, `fread`, `mmap`, `USB`/`UART` RX) through **`Framing -> Header Parse -> Length/Checksum Check -> Opcode Dispatch -> TLV/Field Decode`**.
- Verify endianness explicitly (`ntohl`/`ntohs`/`__builtin_bswap*` big-endian network order vs raw little-endian struct casts).
- Document recovered specs with exact byte-offset tables: `[Offset | Size | Endian | Field | Validation / Constraints | Handler VA]`.
