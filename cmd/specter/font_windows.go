//go:build windows

package main

import (
	_ "embed"
	"runtime"
	"unsafe"
)

// Geist and Geist Mono, Latin, SIL Open Font License.
//
//go:embed fonts/Geist-Regular.ttf
var geistSans []byte

//go:embed fonts/GeistMono-Regular.ttf
var geistMono []byte

func loadFonts() {
	addFont(geistSans)
	addFont(geistMono)
}

func addFont(b []byte) {
	if len(b) == 0 || pAddFont == nil {
		return
	}
	var n uint32
	pAddFont.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, uintptr(unsafe.Pointer(&n)))
	runtime.KeepAlive(b)
}

func createFacePx(name string, px int32) uintptr {
	if px < 12 {
		px = 12
	}
	face := utf16(name)
	r, _, _ := pFont.Call(u(-px), 0, 0, 0, fwNormal, 0, 0, 0, 1, 0, 0, clearType, 0, uintptr(unsafe.Pointer(face)))
	runtime.KeepAlive(face)
	return r
}

func createFonts(dpi uint32) {
	replaceFont(&uiFont, "Geist", "Segoe UI", scale(15, dpi))
	replaceFont(&monoFont, "Geist Mono", "Consolas", scale(15, dpi))
}

func replaceFont(slot *uintptr, name, fallback string, px int32) {
	if *slot != 0 {
		pDeleteObj.Call(*slot)
	}
	f := createFacePx(name, px)
	if f == 0 {
		f = createFacePx(fallback, px)
	}
	*slot = f
}

func fitIPFont(ctrlH int32) {
	px := ctrlH * 46 / 100
	if px < 18 {
		px = 18
	}
	if px == ipPx && ipFont != 0 {
		return
	}
	ipPx = px
	if ipFont != 0 {
		pDeleteObj.Call(ipFont)
	}
	ipFont = createFacePx("Geist Mono", px)
	if ipFont == 0 {
		ipFont = createFacePx("Consolas", px)
	}
}
