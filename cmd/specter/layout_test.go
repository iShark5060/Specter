package main

import (
	"testing"
	"unsafe"
)

func TestWin32Layouts(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout is checked on 64-bit")
	}
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"MSG", unsafe.Sizeof(winMsg{}), 48},
		{"WNDCLASSEX", unsafe.Sizeof(wndClassEx{}), 80},
		{"DRAWITEMSTRUCT", unsafe.Sizeof(drawItem{}), 64},
		{"TVITEM", unsafe.Sizeof(tvItem{}), 56},
		{"MINMAXINFO", unsafe.Sizeof(minMaxInfo{}), 40},
		{"NMCUSTOMDRAW", unsafe.Sizeof(nmCustomDraw{}), 80},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s size %d, want %d", c.name, c.got, c.want)
		}
	}
}
