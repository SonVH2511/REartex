# Crypto Fingerprints, Exact Bit-Width Inversion & Special Challenge Archetypes

## 1. Binary Magic Constant & Structural Fingerprint Table

Scan artifact bytes in `re_python_solve` or `re_read_bytes` before reading long loop disassembly:

| Algorithm / Primitive | Signature Constants (LE Bytes / Hex Literals) | Structural Idiom & Reverser Trap |
|---|---|---|
| **AES (Rijndael)** | Forward S-Box `63 7c 77 7b f2 6b 6f c5`; Inv S-Box `52 09 6a d5 30 36 a5 38`; `Te0[0] = 0xc66363a5`; `Rcon = 01 02 04 08 10 20 40 80 1b 36` | Check for custom/permuted S-box or modified round count; AES-NI (`aesenc`/`aeskeygenassist`) has no `.rodata` S-box |
| **ChaCha20 / Salsa20** | `"expand 32-byte k"` or `"expand 16-byte k"` | ARX quarter-round (`rol 16,12,8,7` ChaCha; `7,9,13,18` Salsa); stream cipher `C1 ^ C2 == P1 ^ P2` on nonce reuse |
| **TEA / XTEA / XXTEA** | Delta `0x9E3779B9` (signed `-0x61C88647`), 32 rounds (`sum = 0xC6EF3720`) | Authors frequently alter `delta`, shift counts, or 32-bit vs 64-bit `sum` masking — verify `& 0xFFFFFFFF` in assembly |
| **RC4 (ARC4)** | No magic constant: `S[0..255] = i` -> KSA swap -> PRGA swap | Watch for `+ i` / `^ const` PRGA tweaks or persistent `S[]` across calls |
| **DES / 3DES** | IP table or S1 table (`14, 4, 13, 1, 2, 15, 11, 8...`) | Often implemented via 56/64-bit bit-slicing |
| **SHA-256 / MD5 / SHA-1** | SHA-256 IV `0x6a09e667, 0xbb67ae85...`, `K[0]=0x428a2f98`; MD5 IV `0x67452301, 0xefcdab89...` | Never feed full-input SHA/MD5 into Z3; check for 1–3 byte chunk hashing, custom IV/rounds, or pre-hash key derivation |
| **CRC32 / CRC64** | `0xEDB88320`, `0x04C11DB7`, `0x82F63B78` (`crc32` insn), `0xC96C5795D7870F42` | For fixed parameters and length, CRC is affine over `GF(2)` |
| **PRNGs** | Xorshift32 `(13,17,5)`; Xorshift64* `0x2545F4914F6CDD1D`; SplitMix64 `0x9E3779B97F4A7C15`/`0xBF58476D1CE4E5B9`; MSVC `214013`/`2531011`; glibc `1103515245`/`12345`; MT19937 `0x9908B0DF` | Time-seeded PRNG against known file magic (`PNG`/`ZIP`/prefix) enables bounded timestamp recovery or algebraic state inversion |
| **Custom Base64/85/58** | 64-char or 85-char alphabet in `.rodata` + 6-bit pack/unpack | Extract the exact alphabet at its VA and check pre-`main` constructors for runtime shuffling |

---

## 2. Exact Bit-Width Inversion Details

1. **Reverse Order**: Forward `x = rol8((x + k1) & 0xff, 3) ^ k2` -> Inverse `x = (ror8(y ^ k2, 3) - k1) & 0xff`.
2. **Non-Coprime Modular Multiplication (`y = (a * x + b) & 0xff`)**:
   - If `gcd(a, 256) == 1`: unique `x = ((y - b) * pow(a, -1, 256)) & 0xff`.
   - If `g = gcd(a, 256) = 2^k > 1`: `(y - b) % g != 0` has 0 solutions; otherwise the `k` high bits of `x` are lost, producing **`g` candidate bytes**:
     `m = 256 // g`, `x0 = (((y - b) // g) * pow(a // g, -1, m)) % m`, candidates `[(x0 + j * m) & 0xff for j in range(g)]`.
3. **x86-64 Sign-Extension (`movsx`/`cdqe`) vs Zero-Extension (`movzx`/32-bit writes)**:
   - Writing to `eax` zero-extends into `rax`, whereas `movsx eax, byte ptr [rdi]` (`char`) sign-extends bytes `>= 0x80` to negative values (`b - 256 if b >= 0x80 else b`).
4. **Loop-Boundary Carry**: verify whether `prev` updates from plaintext `input[i]` (CFB/autokey) or transformed `out[i]` (CBC).

---

## 3. Non-Standard Challenge Archetypes

- **Bitmap / Pixel / Font Rendering Comparison**: when a binary renders user text via GDI/FreeType/SDF/fractal convergence and compares against `.rdata` pixels, decode the expected pixel buffer directly into an image/ASCII grid instead of inverting the renderer.
- **Sequential Block Key-Chain (`K_{i+1} = H(K_i, block_i)`)**: when each 2–3 byte block passes an independent gate before advancing `K_{i+1}`, solve block-by-block (`O(K * 2^16)`) instead of jointly.
- **Underdetermined Bounded Integer Linear Sums (`sum(a_i * flag[i]) == S`)**: check for triangular/banded structure first; otherwise verify byte bounds and use integer `LLL` (density `< 1`) or meet-in-the-middle split.
