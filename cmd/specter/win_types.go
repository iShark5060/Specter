package main

// Win32 layouts used by the window. Sizes are asserted in layout_test.go
// so a padding mistake shows up on this machine, not only on Windows.

type rect struct {
	Left, Top, Right, Bottom int32
}

type point struct{ X, Y int32 }

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type drawItem struct {
	CtlType    uint32
	CtlID      uint32
	ItemID     uint32
	ItemAction uint32
	ItemState  uint32
	HwndItem   uintptr
	HDC        uintptr
	RcItem     rect
	ItemData   uintptr
}

type tvItem struct {
	Mask           uint32
	HItem          uintptr
	State          uint32
	StateMask      uint32
	PszText        uintptr
	CchTextMax     int32
	IImage         int32
	ISelectedImage int32
	CChildren      int32
	LParam         uintptr
}

type tvInsert struct {
	Parent      uintptr
	InsertAfter uintptr
	Item        tvItem
}

type minMaxInfo struct {
	Reserved point
	MaxSize  point
	MaxPos   point
	MinTrack point
	MaxTrack point
}

type initCtrls struct {
	Size uint32
	ICC  uint32
}

type nmhdr struct {
	HwndFrom uintptr
	IDFrom   uintptr
	Code     uint32
}

type nmCustomDraw struct {
	Hdr       nmhdr
	Stage     uint32
	Hdc       uintptr
	Rc        rect
	ItemSpec  uintptr
	ItemState uint32
	ItemParam uintptr
}
