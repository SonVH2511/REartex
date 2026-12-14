package server

import (
	"image"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	toolExtract = windows.NewLazySystemDLL("shell32.dll").NewProc("SHDefExtractIconW")
	toolUser    = windows.NewLazySystemDLL("user32.dll")
	toolGDI     = windows.NewLazySystemDLL("gdi32.dll")
)

// Read the actual icon resource, without starting the application or asking
// Explorer for a generic file-type icon when the program has no resources.
func nativeToolIcon(path string) image.Image {
	const side = 64
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil
	}
	var icon uintptr
	hr, _, _ := toolExtract.Call(uintptr(unsafe.Pointer(name)), 0, 0, uintptr(unsafe.Pointer(&icon)), 0, side)
	if icon == 0 {
		return nil
	}
	defer toolUser.NewProc("DestroyIcon").Call(icon)
	if hr != 0 {
		return nil
	}
	dc, _, _ := toolGDI.NewProc("CreateCompatibleDC").Call(0)
	if dc == 0 {
		return nil
	}
	defer toolGDI.NewProc("DeleteDC").Call(dc)
	// BITMAPINFOHEADER for an uncompressed, top-down 32-bit BGRA surface.
	header := struct {
		Size          uint32
		Width, Height int32
		Planes, Bits  uint16
		Rest          [6]uint32
	}{Size: 40, Width: side, Height: -side, Planes: 1, Bits: 32}
	var bits unsafe.Pointer
	bmp, _, _ := toolGDI.NewProc("CreateDIBSection").Call(dc, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 {
		return nil
	}
	defer toolGDI.NewProc("DeleteObject").Call(bmp)
	if bits == nil {
		return nil
	}
	selectObject := toolGDI.NewProc("SelectObject")
	old, _, _ := selectObject.Call(dc, bmp)
	if old == 0 || old == ^uintptr(0) {
		return nil
	}
	defer selectObject.Call(dc, old)
	pix := unsafe.Slice((*byte)(bits), side*side*4)
	// Compositing over black and white recovers alpha for both modern icons
	// and legacy icons that supply only a one-bit transparency mask.
	draw := func(bg byte) bool {
		for i := range pix {
			pix[i] = bg
		}
		ok, _, _ := toolUser.NewProc("DrawIconEx").Call(dc, 0, 0, icon, side, side, 0, 0, 3)
		toolGDI.NewProc("GdiFlush").Call()
		return ok != 0
	}
	if !draw(0) {
		return nil
	}
	out := image.NewRGBA(image.Rect(0, 0, side, side))
	copy(out.Pix, pix)
	if !draw(255) {
		return nil
	}
	visible := false
	for i := 0; i < len(pix); i += 4 {
		b, g, r := out.Pix[i], out.Pix[i+1], out.Pix[i+2]
		a := byte(min(255, 255+int(b)-int(pix[i])))
		out.Pix[i], out.Pix[i+1], out.Pix[i+2], out.Pix[i+3] = min(r, a), min(g, a), min(b, a), a
		visible = visible || a > 0
	}
	if !visible {
		return nil
	}
	return out
}
