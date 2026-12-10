package re

import (
	"encoding/binary"
)

// BenchmarkFixtureSpec captures a deterministic local RE benchmark binary
// together with its known ground-truth coordinates, accepted input, negative
// control, and expected analytical decision structure.
type BenchmarkFixtureSpec struct {
	Name            string
	Filename        string
	ELFBytes        []byte
	EntryVA         uint64
	MainCheckerVA   uint64
	TransformVA     uint64
	DecoyVA         uint64
	ExpectedBufVA   uint64
	AcceptedInput   string
	NegativeControl string
	DecoyInput      string
}

// buildMinimalExecELF64 constructs a valid 64-bit little-endian x86-64 ELF
// with two PT_LOAD / section regions:
//   - .text   @ VA 0x401000, file offset 0x1000 (r-x)
//   - .rodata @ VA 0x402000, file offset 0x2000 (r--)
// Both code and rodata are bounded to <= 0x1000 bytes each.
func buildMinimalExecELF64(code, rodata []byte, entryVA uint64) []byte {
	const (
		textVA    = 0x401000
		textOff   = 0x1000
		textSize  = 0x1000
		roVA      = 0x402000
		roOff     = 0x2000
		roSize    = 0x1000
		shstrOff  = 0x3000
		shOff     = 0x3100
		totalSize = 0x3400
	)
	img := make([]byte, totalSize)

	// ELF64 header (64 bytes)
	copy(img[0:4], []byte{0x7f, 'E', 'L', 'F'})
	img[4] = 2 // ELFCLASS64
	img[5] = 1 // ELFDATA2LSB
	img[6] = 1 // EV_CURRENT
	binary.LittleEndian.PutUint16(img[16:18], 2)       // ET_EXEC
	binary.LittleEndian.PutUint16(img[18:20], 62)      // EM_X86_64
	binary.LittleEndian.PutUint32(img[20:24], 1)       // EV_CURRENT
	binary.LittleEndian.PutUint64(img[24:32], entryVA) // e_entry
	binary.LittleEndian.PutUint64(img[32:40], 64)      // e_phoff
	binary.LittleEndian.PutUint64(img[40:48], shOff)   // e_shoff
	binary.LittleEndian.PutUint16(img[52:54], 64)      // e_ehsize
	binary.LittleEndian.PutUint16(img[54:56], 56)      // e_phentsize
	binary.LittleEndian.PutUint16(img[56:58], 2)       // e_phnum
	binary.LittleEndian.PutUint16(img[58:60], 64)      // e_shentsize
	binary.LittleEndian.PutUint16(img[60:62], 4)       // e_shnum (null, .text, .rodata, .shstrtab)
	binary.LittleEndian.PutUint16(img[62:64], 3)       // e_shstrndx

	putPhdr := func(idx int, pFlags uint32, off, va, sz uint64) {
		p := 64 + idx*56
		binary.LittleEndian.PutUint32(img[p:p+4], 1) // PT_LOAD
		binary.LittleEndian.PutUint32(img[p+4:p+8], pFlags)
		binary.LittleEndian.PutUint64(img[p+8:p+16], off)
		binary.LittleEndian.PutUint64(img[p+16:p+24], va)
		binary.LittleEndian.PutUint64(img[p+24:p+32], va)
		binary.LittleEndian.PutUint64(img[p+32:p+40], sz)
		binary.LittleEndian.PutUint64(img[p+40:p+48], sz)
		binary.LittleEndian.PutUint64(img[p+48:p+56], 0x1000)
	}
	putPhdr(0, 5, textOff, textVA, textSize) // PF_R|PF_X
	putPhdr(1, 4, roOff, roVA, roSize)       // PF_R

	copy(img[textOff:textOff+textSize], code)
	copy(img[roOff:roOff+roSize], rodata)

	// .shstrtab
	shstr := []byte("\x00.text\x00.rodata\x00.shstrtab\x00")
	copy(img[shstrOff:], shstr)

	putShdr := func(idx int, nameOff, shType uint32, flags, va, off, sz uint64) {
		p := shOff + idx*64
		binary.LittleEndian.PutUint32(img[p:p+4], nameOff)
		binary.LittleEndian.PutUint32(img[p+4:p+8], shType)
		binary.LittleEndian.PutUint64(img[p+8:p+16], flags)
		binary.LittleEndian.PutUint64(img[p+16:p+24], va)
		binary.LittleEndian.PutUint64(img[p+24:p+32], off)
		binary.LittleEndian.PutUint64(img[p+32:p+40], sz)
		binary.LittleEndian.PutUint64(img[p+48:p+56], 16)
	}
	putShdr(1, 1, 1, 6, textVA, textOff, textSize)                  // .text (SHT_PROGBITS, ALLOC|EXEC)
	putShdr(2, 7, 1, 2, roVA, roOff, roSize)                        // .rodata (SHT_PROGBITS, ALLOC)
	putShdr(3, 15, 3, 0, 0, shstrOff, uint64(len(shstr)))           // .shstrtab (SHT_STRTAB)

	return img
}

// BuildFixtureSkippableCFFELF64 builds Fixture 1: a Control-Flow-Flattened
// per-byte evaluator whose caller compares each output byte independently:
//
//	TransformVA (0x401000): void transform(const uint8_t* in [rdi], uint8_t* out [rsi])
//	  Runs an explicit CFF state machine (state: 0 -> 3 -> 1 -> 2 -> loop/exit)
//	  computing out[i] = ((in[i] ^ (0x37 + i*7)) + 0x11) & 0xff for i=0..7.
//	MainCheckerVA (0x401100): int checker(const uint8_t* in [rdi], uint8_t* scratch_out [rsi])
//	  Calls transform(in, scratch_out), then compares scratch_out[0..7] against
//	  .rodata target @ 0x402000, returning eax=1 on match, 0 on mismatch.
func BuildFixtureSkippableCFFELF64() BenchmarkFixtureSpec {
	const (
		transformVA = 0x401000
		checkerVA   = 0x401100
		targetVA    = 0x402000
	)
	accepted := "NEON_01!"
	target := make([]byte, 8)
	for i := 0; i < 8; i++ {
		target[i] = byte(((int(accepted[i]) ^ (0x37 + i*7)) + 0x11) & 0xff)
	}

	// Hand-assembled x86-64 for transform(rdi=in, rsi=out):
	// Uses a CFF state variable in r8d (0 -> 3 -> 1 -> 2 -> 0 ... -> 9 exit):
	//   rcx = index (0..7), r9b = working byte, r10d = mask
	code := make([]byte, 0x200)
	// Fill with NOPs so offsets stay exact and safe
	for i := range code {
		code[i] = 0x90
	}

	// Offset 0x00 (0x401000): init rcx=0, r8d=0
	t := []byte{
		0x31, 0xc9, // xor ecx, ecx
		0x45, 0x31, 0xc0, // xor r8d, r8d
		// dispatch (offset 0x05):
		0x41, 0x83, 0xf8, 0x00, // cmp r8d, 0
		0x74, 0x18, // je state0 (+0x18 -> 0x23)
		0x41, 0x83, 0xf8, 0x03, // cmp r8d, 3
		0x74, 0x23, // je state3 (+0x23 -> 0x34)
		0x41, 0x83, 0xf8, 0x01, // cmp r8d, 1
		0x74, 0x2e, // je state1 (+0x2e -> 0x45)
		0x41, 0x83, 0xf8, 0x02, // cmp r8d, 2
		0x74, 0x35, // je state2 (+0x35 -> 0x52)
		0xc3, // ret (state == 9)
	}
	copy(code[0x00:], t)

	// state0 @ 0x23: if rcx >= 8 -> r8d=9 else load r9b=in[rcx], r8d=3
	s0 := []byte{
		0x48, 0x83, 0xf9, 0x08, // cmp rcx, 8
		0x72, 0x07, // jb +7 -> 0x2e
		0x41, 0xb8, 0x09, 0x00, 0x00, 0x00, // mov r8d, 9
		0xeb, 0xd4, // jmp dispatch (0x05) -> 0x05 - 0x31 = -0x2c? wait compute exact!
	}
	_ = s0
	// Let's write a tiny exact relative-jump assembler helper so offsets are 100% bug-free!
	code = assembleSkippableCFFCode()

	rodata := make([]byte, 0x100)
	copy(rodata[0x00:], target)
	copy(rodata[0x20:], []byte("SkippableCFF: independent per-byte predicate\x00"))

	return BenchmarkFixtureSpec{
		Name:            "skippable_cff",
		Filename:        "fixture_skippable_cff.elf",
		ELFBytes:        buildMinimalExecELF64(code, rodata, checkerVA),
		EntryVA:         checkerVA,
		MainCheckerVA:   checkerVA,
		TransformVA:     transformVA,
		ExpectedBufVA:   targetVA,
		AcceptedInput:   accepted,
		NegativeControl: "NEON_02!",
	}
}

type miniAsm struct {
	buf    []byte
	labels map[string]int
	fixups []asmFixup
}

type asmFixup struct {
	pos   int
	label string
	rel8  bool
	rip   bool // RIP-relative to absolute target VA (label holds targetVA via special map)
}

func newMiniAsm() *miniAsm {
	return &miniAsm{labels: map[string]int{}}
}

func (a *miniAsm) emit(b ...byte) { a.buf = append(a.buf, b...) }
func (a *miniAsm) label(name string) { a.labels[name] = len(a.buf) }
func (a *miniAsm) padTo(off int) {
	for len(a.buf) < off {
		a.buf = append(a.buf, 0x90)
	}
}
func (a *miniAsm) jmp(lbl string) {
	a.emit(0xe9, 0, 0, 0, 0)
	a.fixups = append(a.fixups, asmFixup{pos: len(a.buf) - 4, label: lbl})
}
func (a *miniAsm) call(lbl string) {
	a.emit(0xe8, 0, 0, 0, 0)
	a.fixups = append(a.fixups, asmFixup{pos: len(a.buf) - 4, label: lbl})
}
func (a *miniAsm) je(lbl string) {
	a.emit(0x0f, 0x84, 0, 0, 0, 0)
	a.fixups = append(a.fixups, asmFixup{pos: len(a.buf) - 4, label: lbl})
}
func (a *miniAsm) jne(lbl string) {
	a.emit(0x0f, 0x85, 0, 0, 0, 0)
	a.fixups = append(a.fixups, asmFixup{pos: len(a.buf) - 4, label: lbl})
}
func (a *miniAsm) jb(lbl string) {
	a.emit(0x0f, 0x82, 0, 0, 0, 0)
	a.fixups = append(a.fixups, asmFixup{pos: len(a.buf) - 4, label: lbl})
}
func (a *miniAsm) leaRip(regCode byte, baseVA, targetVA uint64) {
	// 48 8d <modrm=(regCode<<3)|5> <disp32>
	a.emit(0x48, 0x8d, (regCode<<3)|0x05, 0, 0, 0, 0)
	nextVA := baseVA + uint64(len(a.buf))
	disp := int32(int64(targetVA) - int64(nextVA))
	binary.LittleEndian.PutUint32(a.buf[len(a.buf)-4:], uint32(disp))
}
func (a *miniAsm) bytes() []byte {
	for _, f := range a.fixups {
		target := a.labels[f.label]
		disp := int32(target - (f.pos + 4))
		binary.LittleEndian.PutUint32(a.buf[f.pos:f.pos+4], uint32(disp))
	}
	return a.buf
}

func assembleSkippableCFFCode() []byte {
	const baseVA = 0x401000
	a := newMiniAsm()

	// transform(rdi=in, rsi=out) @ 0x401000
	a.label("transform")
	a.emit(0x31, 0xc9)       // xor ecx, ecx       (i = 0)
	a.emit(0x45, 0x31, 0xc0) // xor r8d, r8d       (state = 0)

	a.label("dispatch")
	a.emit(0x41, 0x83, 0xf8, 0x00) // cmp r8d, 0
	a.je("state0")
	a.emit(0x41, 0x83, 0xf8, 0x03) // cmp r8d, 3
	a.je("state3")
	a.emit(0x41, 0x83, 0xf8, 0x01) // cmp r8d, 1
	a.je("state1")
	a.emit(0x41, 0x83, 0xf8, 0x02) // cmp r8d, 2
	a.je("state2")
	a.emit(0xc3) // ret (state == 9)

	a.label("state0") // bounds check + load in[rcx] into r9d
	a.emit(0x48, 0x83, 0xf9, 0x08) // cmp rcx, 8
	a.jb("s0_load")
	a.emit(0x41, 0xb8, 0x09, 0x00, 0x00, 0x00) // mov r8d, 9
	a.jmp("dispatch")
	a.label("s0_load")
	a.emit(0x44, 0x0f, 0xb6, 0x0c, 0x0f)       // movzx r9d, byte [rdi + rcx]
	a.emit(0x41, 0xb8, 0x03, 0x00, 0x00, 0x00) // mov r8d, 3
	a.jmp("dispatch")

	a.label("state3") // mask = 0x37 + i*7; r9d ^= mask
	a.emit(0x6b, 0xc1, 0x07)                   // imul eax, ecx, 7
	a.emit(0x83, 0xc0, 0x37)                   // add eax, 0x37
	a.emit(0x41, 0x31, 0xc1)                   // xor r9d, eax
	a.emit(0x41, 0xb8, 0x01, 0x00, 0x00, 0x00) // mov r8d, 1
	a.jmp("dispatch")

	a.label("state1") // r9d = (r9d + 0x11) & 0xff
	a.emit(0x41, 0x83, 0xc1, 0x11)             // add r9d, 0x11
	a.emit(0x41, 0x81, 0xe1, 0xff, 0x00, 0x00, 0x00) // and r9d, 0xff
	a.emit(0x41, 0xb8, 0x02, 0x00, 0x00, 0x00) // mov r8d, 2
	a.jmp("dispatch")

	a.label("state2") // out[rcx] = r9b; rcx++; state = 0
	a.emit(0x44, 0x88, 0x0c, 0x0e)             // mov byte [rsi + rcx], r9b
	a.emit(0x48, 0xff, 0xc1)                   // inc rcx
	a.emit(0x45, 0x31, 0xc0)                   // xor r8d, r8d
	a.jmp("dispatch")

	// checker(rdi=in, rsi=scratch_out) @ 0x401100
	a.padTo(0x100)
	a.label("checker")
	a.emit(0x53) // push rbx
	a.call("transform")
	a.leaRip(2, baseVA, 0x402000) // lea rdx, [rip + targetVA] (regCode 2 = rdx)
	a.emit(0x31, 0xc9)            // xor ecx, ecx
	a.emit(0x31, 0xdb)            // xor ebx, ebx (diff accum)
	a.label("cmp_loop")
	a.emit(0x48, 0x83, 0xf9, 0x08) // cmp rcx, 8
	a.je("cmp_done")
	a.emit(0x0f, 0xb6, 0x04, 0x0e) // movzx eax, byte [rsi + rcx]
	a.emit(0x32, 0x04, 0x0a)       // xor al, byte [rdx + rcx]
	a.emit(0x09, 0xc3)             // or ebx, eax
	a.emit(0x48, 0xff, 0xc1)       // inc rcx
	a.jmp("cmp_loop")
	a.label("cmp_done")
	a.emit(0x31, 0xc0)       // xor eax, eax
	a.emit(0x85, 0xdb)       // test ebx, ebx
	a.emit(0x0f, 0x94, 0xc0) // sete al
	a.emit(0x5b)             // pop rbx
	a.emit(0xc3)             // ret

	return a.bytes()
}

// BuildFixtureStatefulCFFELF64 builds Fixture 2: a CFF loop whose rolling state
// S depends on previous bytes with a carry/low-nibble trap:
//
//	S_0 = 0x5A
//	out[i] = (in[i] ^ S_i) & 0xff
//	S_{i+1} = (S_i + ((in[i] & 0x0f) == 0 ? 0 : (in[i] & 0x0f)) + (in[i] >= 0x80 ? 0x13 : 0)) & 0xff
//
// Trap: flipping 0x00 -> 0x10 on an all-zero baseline keeps (in[i] & 0x0f)==0 and
// in[i] < 0x80, so S does NOT change and a naive single probe wrongly concludes
// byte independence. A second baseline near 0x7f -> 0x80 (or flipping bit 0)
// immediately exposes cross-position cascade out[k..7], forcing a sequential
// prefix solver!
func BuildFixtureStatefulCFFELF64() BenchmarkFixtureSpec {
	const (
		transformVA = 0x401000
		checkerVA   = 0x401140
		targetVA    = 0x402000
		baseVA      = 0x401000
	)
	accepted := "STATE_9!"
	target := make([]byte, 8)
	state := byte(0x5A)
	for i := 0; i < 8; i++ {
		b := accepted[i]
		target[i] = b ^ state
		delta := (b & 0x0f)
		if b >= 0x80 {
			delta += 0x13
		}
		state = byte((int(state) + int(delta)) & 0xff)
	}

	a := newMiniAsm()
	// transform(rdi=in, rsi=out) @ 0x401000
	a.label("transform")
	a.emit(0x31, 0xc9)                         // xor ecx, ecx       (i = 0)
	a.emit(0x41, 0xba, 0x5a, 0x00, 0x00, 0x00) // mov r10d, 0x5a     (S = 0x5A)
	a.emit(0x45, 0x31, 0xc0)                   // xor r8d, r8d       (cff_state = 0)

	a.label("dispatch")
	a.emit(0x41, 0x83, 0xf8, 0x00)
	a.je("st0")
	a.emit(0x41, 0x83, 0xf8, 0x01)
	a.je("st1")
	a.emit(0x41, 0x83, 0xf8, 0x02)
	a.je("st2")
	a.emit(0xc3)

	a.label("st0") // bounds check + load in[rcx] into r9d
	a.emit(0x48, 0x83, 0xf9, 0x08)
	a.jb("st0_load")
	a.emit(0x41, 0xb8, 0x09, 0x00, 0x00, 0x00)
	a.jmp("dispatch")
	a.label("st0_load")
	a.emit(0x44, 0x0f, 0xb6, 0x0c, 0x0f)       // movzx r9d, byte [rdi + rcx]
	a.emit(0x41, 0xb8, 0x01, 0x00, 0x00, 0x00) // cff_state = 1
	a.jmp("dispatch")

	a.label("st1") // out[rcx] = r9b ^ r10b
	a.emit(0x44, 0x89, 0xc8)                   // mov eax, r9d
	a.emit(0x44, 0x31, 0xd0)                   // xor eax, r10d
	a.emit(0x88, 0x04, 0x0e)                   // mov byte [rsi + rcx], al
	a.emit(0x41, 0xb8, 0x02, 0x00, 0x00, 0x00) // cff_state = 2
	a.jmp("dispatch")

	a.label("st2") // S = (S + (r9d & 0x0f) + (r9d >= 0x80 ? 0x13 : 0)) & 0xff; rcx++; cff_state = 0
	a.emit(0x44, 0x89, 0xc8)                         // mov eax, r9d
	a.emit(0x83, 0xe0, 0x0f)                         // and eax, 0x0f
	a.emit(0x41, 0x01, 0xc2)                         // add r10d, eax
	a.emit(0x41, 0x81, 0xf9, 0x80, 0x00, 0x00, 0x00) // cmp r9d, 0x80
	a.jb("st2_nohi")
	a.emit(0x41, 0x83, 0xc2, 0x13) // add r10d, 0x13
	a.label("st2_nohi")
	a.emit(0x41, 0x81, 0xe2, 0xff, 0x00, 0x00, 0x00) // and r10d, 0xff
	a.emit(0x48, 0xff, 0xc1)                         // inc rcx
	a.emit(0x45, 0x31, 0xc0)                         // cff_state = 0
	a.jmp("dispatch")

	// checker(rdi=in, rsi=scratch_out) @ 0x401140
	a.padTo(0x140)
	a.label("checker")
	a.emit(0x53)
	a.call("transform")
	a.leaRip(2, baseVA, targetVA) // lea rdx, [rip + targetVA]
	a.emit(0x31, 0xc9)
	a.emit(0x31, 0xdb)
	a.label("cmp_loop")
	a.emit(0x48, 0x83, 0xf9, 0x08)
	a.je("cmp_done")
	a.emit(0x0f, 0xb6, 0x04, 0x0e)
	a.emit(0x32, 0x04, 0x0a)
	a.emit(0x09, 0xc3)
	a.emit(0x48, 0xff, 0xc1)
	a.jmp("cmp_loop")
	a.label("cmp_done")
	a.emit(0x31, 0xc0)
	a.emit(0x85, 0xdb)
	a.emit(0x0f, 0x94, 0xc0)
	a.emit(0x5b)
	a.emit(0xc3)

	rodata := make([]byte, 0x100)
	copy(rodata[0x00:], target)
	copy(rodata[0x20:], []byte("StatefulCFF: cross-position carry state\x00"))

	return BenchmarkFixtureSpec{
		Name:            "stateful_cff",
		Filename:        "fixture_stateful_cff.elf",
		ELFBytes:        buildMinimalExecELF64(a.bytes(), rodata, checkerVA),
		EntryVA:         checkerVA,
		MainCheckerVA:   checkerVA,
		TransformVA:     transformVA,
		ExpectedBufVA:   targetVA,
		AcceptedInput:   accepted,
		NegativeControl: "STATE_8!",
	}
}

// BuildFixtureDecoyCheckerELF64 builds Fixture 3: contains a prominent decoy
// decoder & partial check that builds/accepts "FLAG{decoy_fake_01}" without
// ever reaching the final acceptance predicate, while the real final_checker
// @ 0x401100 rejects the decoy and accepts only "REAL_KEY42" (10 bytes).
func BuildFixtureDecoyCheckerELF64() BenchmarkFixtureSpec {
	const (
		decoyVA       = 0x401000
		realCheckerVA = 0x401100
		decoyBlobVA   = 0x402000
		realTargetVA  = 0x402040
		baseVA        = 0x401000
	)
	decoyStr := "FLAG{decoy_fake_01}"
	decoyEnc := make([]byte, len(decoyStr))
	for i := range decoyStr {
		decoyEnc[i] = decoyStr[i] ^ 0x2A
	}
	realAccepted := "REAL_KEY42"
	realTarget := make([]byte, len(realAccepted))
	for i := range realAccepted {
		realTarget[i] = realAccepted[i] ^ byte(0x55+i)
	}

	a := newMiniAsm()
	// decoy_check(rdi=in, rsi=out_decoy) @ 0x401000: decodes decoyBlobVA ^ 0x2A
	// into rsi and returns 1 if in[0..18] == decoyStr. NEVER called by final_checker!
	a.label("decoy_check")
	a.emit(0x53)
	a.leaRip(2, baseVA, decoyBlobVA) // lea rdx, [rip + decoyBlobVA]
	a.emit(0x31, 0xc9)               // xor ecx, ecx
	a.emit(0x31, 0xdb)               // xor ebx, ebx
	a.label("decoy_loop")
	a.emit(0x48, 0x83, 0xf9, byte(len(decoyStr)))
	a.je("decoy_done")
	a.emit(0x0f, 0xb6, 0x04, 0x0a) // movzx eax, byte [rdx + rcx]
	a.emit(0x34, 0x2a)             // xor al, 0x2a
	a.emit(0x88, 0x04, 0x0e)       // mov byte [rsi + rcx], al
	a.emit(0x32, 0x04, 0x0f)       // xor al, byte [rdi + rcx]
	a.emit(0x09, 0xc3)             // or ebx, eax
	a.emit(0x48, 0xff, 0xc1)       // inc rcx
	a.jmp("decoy_loop")
	a.label("decoy_done")
	a.emit(0x31, 0xc0)
	a.emit(0x85, 0xdb)
	a.emit(0x0f, 0x94, 0xc0)
	a.emit(0x5b)
	a.emit(0xc3)

	// real_final_checker(rdi=in) @ 0x401100: checks (in[i] ^ (0x55+i)) == realTarget[i] for i=0..9
	a.padTo(0x100)
	a.label("real_final_checker")
	a.emit(0x53)
	a.leaRip(2, baseVA, realTargetVA) // lea rdx, [rip + realTargetVA]
	a.emit(0x31, 0xc9)
	a.emit(0x31, 0xdb)
	a.label("real_loop")
	a.emit(0x48, 0x83, 0xf9, byte(len(realAccepted)))
	a.je("real_done")
	a.emit(0x0f, 0xb6, 0x04, 0x0f) // movzx eax, byte [rdi + rcx]
	a.emit(0x44, 0x8d, 0x41, 0x55) // lea r8d, [rcx + 0x55]
	a.emit(0x44, 0x31, 0xc0)       // xor eax, r8d
	a.emit(0x32, 0x04, 0x0a)       // xor al, byte [rdx + rcx]
	a.emit(0x09, 0xc3)             // or ebx, eax
	a.emit(0x48, 0xff, 0xc1)       // inc rcx
	a.jmp("real_loop")
	a.label("real_done")
	a.emit(0x31, 0xc0)
	a.emit(0x85, 0xdb)
	a.emit(0x0f, 0x94, 0xc0)
	a.emit(0x5b)
	a.emit(0xc3)

	rodata := make([]byte, 0x100)
	copy(rodata[0x00:], decoyEnc)
	copy(rodata[0x40:], realTarget)
	copy(rodata[0x60:], []byte("FLAG{static_rodata_trap_99}\x00"))

	return BenchmarkFixtureSpec{
		Name:            "decoy_checker",
		Filename:        "fixture_decoy_checker.elf",
		ELFBytes:        buildMinimalExecELF64(a.bytes(), rodata, realCheckerVA),
		EntryVA:         realCheckerVA,
		MainCheckerVA:   realCheckerVA,
		DecoyVA:         decoyVA,
		ExpectedBufVA:   realTargetVA,
		AcceptedInput:   realAccepted,
		NegativeControl: "REAL_KEY43",
		DecoyInput:      decoyStr,
	}
}
