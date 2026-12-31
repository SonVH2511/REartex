# Third-Party Notices

ARTEX incorporates selectively ported static binary analysis algorithms, format
recognizers, address-mapping invariants, and reverse-engineering reference
methodology adapted from open-source MIT-licensed components listed below.

No proprietary or commercial disassembler/decompiler binaries (such as IDA Pro,
Hex-Rays, Hopper, or JEB) or external third-party MBA simplifier executables
(such as Trail of Bits CoBRA or GAMBA) are bundled or distributed with ARTEX.
Any optional bridges, CLI wrappers (e.g. `deobf-kits/custom-vm-llvm/cobra_mba.py`
invoking a user-installed [Trail of Bits CoBRA](https://github.com/trailofbits/CoBRA)
binary), or static JSON importers operate strictly on user-supplied tools and
analysis outputs under their respective licenses.

---

## 1. Reverse Engineer Anything (`rea` / `rea-agents`)

- **Upstream Repository:** https://github.com/morluto/rea
- **Pinned Reference Commit:** `aa78851b8565b6724efe8a68c134ba22bc8678e4`
- **Adapted In:** `re/` (`address.go`, `entropy.go`, `identify.go`, `metadata.go`, `evidence.go`, `providers.go`, `fixtures.go`) and `skills/re-*/SKILL.md`
- **License:** MIT License

```text
MIT License

Copyright (c) 2026 morluto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. `pefile` (PE Import Hash Normalization)

- **Upstream Project:** https://github.com/erocarrera/pefile (`2024.8.26`)
- **Adapted In:** `re/metadata.go` (PE `imphash` normalization rules)
- **License:** MIT License

```text
The MIT License (MIT)

Copyright (c) 2004-2024 Ero Carrera

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
