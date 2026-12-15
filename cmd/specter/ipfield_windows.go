//go:build windows

package main

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmPaint       = 0x000F
	wmErase       = 0x0014
	wmSetFocus    = 0x0007
	wmKillFocus   = 0x0008
	wmKeyDown     = 0x0100
	wmChar        = 0x0102
	wmLButtonDown = 0x0201
	wmGetDlgCode  = 0x0087
	wmNotify      = 0x004E

	vkBack  = 0x08
	vkTab   = 0x09
	vkShift = 0x10
	vkCtrl  = 0x11
	vkLeft  = 0x25
	vkRight = 0x27
	vkV     = 0x56

	dlgcWantArrows = 0x0001
	dlgcWantTab    = 0x0002
	dlgcWantChars  = 0x0080

	colBorderWell uint32 = 0x005A5A5A
	colWell       uint32 = 0x002C2C2C
	colWellOn     uint32 = 0x00383A3C
	colPass2      uint32 = 0x00FFB4CD
	blackBrush           = 4
)

type ipField struct {
	hwnd    uintptr
	start   bool
	oct     [4]string
	cur     int
	replace bool // next digit replaces the octet, as if the text were selected
}

var (
	ipClassOK bool
	ipProcCB  uintptr
	ipFields  = map[uintptr]*ipField{}
	startIP   *ipField
	endIP     *ipField

	pAddFont   *windows.LazyProc
	pBegin     *windows.LazyProc
	pEndPaint  *windows.LazyProc
	pKeyState  *windows.LazyProc
	pOpenClip  *windows.LazyProc
	pGetClip   *windows.LazyProc
	pCloseClip *windows.LazyProc
	pLock      *windows.LazyProc
	pUnlock    *windows.LazyProc
	pExtend    *windows.LazyProc
	pGetFocus  *windows.LazyProc
	pLoadImage *windows.LazyProc
	pMetrics   *windows.LazyProc
	pMoveTo    *windows.LazyProc
	pLineTo    *windows.LazyProc
	pCreatePen *windows.LazyProc

	monoFont  uintptr
	ipFont    uintptr
	ipPx      int32
	passBrush uintptr

	barRect           rect
	barDone, barTotal int
	barDetail         bool
)

func initIPClass() {
	if ipClassOK {
		return
	}
	ipProcCB = windows.NewCallback(ipProc)
	name := utf16("SpecterIP")
	cursor, _, _ := pCursor.Call(0, 32513)
	wc := wndClassEx{
		Size:       uint32(unsafe.Sizeof(wndClassEx{})),
		Style:      csRedraw,
		WndProc:    ipProcCB,
		Instance:   instance,
		Cursor:     cursor,
		Background: bgBrush,
		ClassName:  name,
	}
	pRegister.Call(uintptr(unsafe.Pointer(&wc)))
	runtime.KeepAlive(name)
	ipClassOK = true
}

func createIP(start bool, id uintptr) uintptr {
	initIPClass()
	f := &ipField{start: start}
	hwnd := createWindow(0, "SpecterIP", "", wsChild|wsVisible|wsTabStop, 0, 0, 10, 10, hwndMain, id)
	f.hwnd = hwnd
	ipFields[hwnd] = f
	if start {
		startIP = f
	} else {
		endIP = f
	}
	return hwnd
}

func (f *ipField) set(ip string) {
	f.oct = splitIP(ip)
	pInvalidate.Call(f.hwnd, 0, 1)
	if suppress == 0 {
		noteIPChange(f.start)
	}
}

func noteIPChange(start bool) {
	if suppress > 0 || startIP == nil || endIP == nil {
		return
	}
	if start {
		if !endDirty {
			fillEnd()
		}
		return
	}
	if joinIP(endIP.oct) == "" {
		endDirty = false
		fillEnd()
		return
	}
	endDirty = true
}

func ipProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	f := ipFields[hwnd]
	switch msg {
	case wmErase:
		return 1
	case wmPaint:
		paintIP(hwnd, f)
		return 0
	case wmSetFocus:
		if f != nil {
			if shiftDown() {
				f.cur = 3
			} else {
				f.cur = 0
			}
			f.replace = true
			pInvalidate.Call(hwnd, 0, 0)
		}
		return 0
	case wmKillFocus:
		pInvalidate.Call(hwnd, 0, 0)
		return 0
	case wmGetDlgCode:
		if f == nil {
			return dlgcWantChars
		}
		if shiftDown() && f.cur == 0 || !shiftDown() && f.cur == 3 {
			return dlgcWantChars | dlgcWantArrows
		}
		return dlgcWantChars | dlgcWantArrows | dlgcWantTab
	case wmLButtonDown:
		if f != nil {
			pFocus.Call(hwnd)
			f.cur = f.hit(int32(lparam & 0xFFFF))
			f.replace = true
			pInvalidate.Call(hwnd, 0, 0)
		}
		return 0
	case wmKeyDown:
		if f != nil && f.key(wparam) {
			return 0
		}
	case wmChar:
		if f != nil && f.char(rune(wparam)) {
			return 0
		}
	}
	r, _, _ := pDefWnd.Call(hwnd, msg, wparam, lparam)
	return r
}

func (f *ipField) key(wparam uintptr) bool {
	switch wparam {
	case vkTab:
		if shiftDown() {
			if f.cur > 0 {
				f.cur--
				f.replace = true
				pInvalidate.Call(f.hwnd, 0, 0)
			}
			return true
		}
		if f.cur < 3 {
			f.cur++
			f.replace = true
			pInvalidate.Call(f.hwnd, 0, 0)
			return true
		}
		return false
	case vkLeft:
		if f.cur > 0 {
			f.cur--
			f.replace = true
			pInvalidate.Call(f.hwnd, 0, 0)
		}
		return true
	case vkRight:
		if f.cur < 3 {
			f.cur++
			f.replace = true
			pInvalidate.Call(f.hwnd, 0, 0)
		}
		return true
	case vkV:
		if ctrlDown() {
			f.paste(clipboardText())
			return true
		}
	}
	return false
}

func (f *ipField) char(r rune) bool {
	switch r {
	case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		base := f.oct[f.cur]
		if f.replace {
			base = ""
			f.replace = false
		}
		next := cleanOctet(base + string(r))
		if next == f.oct[f.cur] && !f.replace && len(f.oct[f.cur]) == 3 {
			return true
		}
		f.oct[f.cur] = next
		if len(next) == 3 && f.cur < 3 {
			f.cur++
			f.replace = true
		}
		pInvalidate.Call(f.hwnd, 0, 0)
		noteIPChange(f.start)
		return true
	case '.':
		if f.cur < 3 {
			f.cur++
			f.replace = true
			pInvalidate.Call(f.hwnd, 0, 0)
		}
		return true
	case '\b':
		if f.replace {
			f.oct[f.cur] = ""
			f.replace = false
			pInvalidate.Call(f.hwnd, 0, 0)
			noteIPChange(f.start)
			return true
		}
		if f.oct[f.cur] == "" && f.cur > 0 {
			f.cur--
			f.replace = true
		}
		if s := f.oct[f.cur]; s != "" && !f.replace {
			f.oct[f.cur] = s[:len(s)-1]
		}
		pInvalidate.Call(f.hwnd, 0, 0)
		noteIPChange(f.start)
		return true
	case '\t':
		return true
	default:
		return true
	}
}

func (f *ipField) paste(text string) {
	if text == "" {
		return
	}
	parts := splitIP(text)
	if joinIP(parts) != "" || (parts[0] != "" && parts[1] != "") {
		f.oct = parts
		f.cur = 3
	} else {
		f.oct[f.cur] = cleanOctet(text)
	}
	pInvalidate.Call(f.hwnd, 0, 0)
	noteIPChange(f.start)
}

func (f *ipField) hit(x int32) int {
	var rc rect
	pClientRect.Call(f.hwnd, uintptr(unsafe.Pointer(&rc)))
	rc.Left++
	rc.Top++
	rc.Right--
	rc.Bottom--
	boxes, _ := f.cells(rc)
	for i, b := range boxes {
		if x >= b.Left && x < b.Right {
			return i
		}
	}
	if x >= boxes[3].Right {
		return 3
	}
	return 0
}

func (f *ipField) cells(rc rect) (boxes [4]rect, dots [3]rect) {
	dpi := dpiOf(f.hwnd)
	dot := scale(16, dpi)
	usable := rc.Right - rc.Left - 3*dot
	if usable < 4 {
		usable = 4
	}
	w := usable / 4
	x := rc.Left
	for i := 0; i < 4; i++ {
		boxes[i] = rect{x, rc.Top, x + w, rc.Bottom}
		x += w
		if i < 3 {
			dots[i] = rect{x, rc.Top, x + dot, rc.Bottom}
			x += dot
		}
	}
	return boxes, dots
}

func paintIP(hwnd uintptr, f *ipField) {
	var ps [80]byte
	hdc, _, _ := pBegin.Call(hwnd, uintptr(unsafe.Pointer(&ps[0])))
	if f == nil {
		pEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps[0])))
		return
	}
	var rc rect
	pClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	pFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), bgBrush)
	frame := makeBrush(colBorderWell)
	well := makeBrush(colWell)
	pFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), frame)
	inner := rc
	inner.Left++
	inner.Top++
	inner.Right--
	inner.Bottom--
	if inner.Right > inner.Left && inner.Bottom > inner.Top {
		pFillRect.Call(hdc, uintptr(unsafe.Pointer(&inner)), well)
	}
	pDeleteObj.Call(frame)
	pDeleteObj.Call(well)
	boxes, dots := f.cells(inner)
	focused := focusedWindow() == hwnd
	if focused && f.cur >= 0 && f.cur < 4 {
		fill := uint32(colWellOn)
		if f.replace {
			fill = 0x005C4A32
		}
		mark := makeBrush(fill)
		pFillRect.Call(hdc, uintptr(unsafe.Pointer(&boxes[f.cur])), mark)
		pDeleteObj.Call(mark)
	}
	for i, b := range boxes {
		textR := b
		textR.Left += 2
		textR.Right -= 2
		drawText(hdc, ipFont, f.oct[i], textR, colText, dtCenter|dtVCenter|dtSingle)
	}
	for _, d := range dots {
		drawText(hdc, ipFont, ".", d, colMuted, dtCenter|dtVCenter|dtSingle)
	}
	pEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps[0])))
}

func drawText(hdc, font uintptr, text string, r rect, color uint32, format uintptr) {
	if text == "" || font == 0 || r.Right <= r.Left {
		return
	}
	pBkMode.Call(hdc, bkTransparent)
	pTextColor.Call(hdc, uintptr(color))
	old, _, _ := pSelect.Call(hdc, font)
	p := utf16(text)
	rc := r
	pDrawText.Call(hdc, uintptr(unsafe.Pointer(p)), ^uintptr(0), uintptr(unsafe.Pointer(&rc)), format)
	runtime.KeepAlive(p)
	if old != 0 {
		pSelect.Call(hdc, old)
	}
}

func shiftDown() bool { return keyDown(vkShift) }
func ctrlDown() bool  { return keyDown(vkCtrl) }

func keyDown(vk uintptr) bool {
	r, _, _ := pKeyState.Call(vk)
	return int16(r) < 0
}

func focusedWindow() uintptr {
	r, _, _ := pGetFocus.Call()
	return r
}

func clipboardText() string {
	if r, _, _ := pOpenClip.Call(0); r == 0 {
		return ""
	}
	defer pCloseClip.Call()
	h, _, _ := pGetClip.Call(13)
	if h == 0 {
		return ""
	}
	ptr, _, _ := pLock.Call(h)
	if ptr == 0 {
		return ""
	}
	defer pUnlock.Call(h)
	var buf []uint16
	for i := uintptr(0); i < 256; i++ {
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(ptr), i*2))
		if c == 0 {
			break
		}
		buf = append(buf, c)
	}
	return windows.UTF16ToString(buf)
}

func paintBar(hdc uintptr) {
	if barRect.Right <= barRect.Left {
		return
	}
	track := makeBrush(0x003A3A3A)
	defer pDeleteObj.Call(track)
	pFillRect.Call(hdc, uintptr(unsafe.Pointer(&barRect)), track)
	if barTotal <= 0 || barDone <= 0 {
		return
	}
	done := barDone
	if done > barTotal {
		done = barTotal
	}
	w := (barRect.Right - barRect.Left) * int32(done) / int32(barTotal)
	if w <= 0 {
		return
	}
	fill := accentBrush
	if barDetail && passBrush != 0 {
		fill = passBrush
	}
	r := barRect
	r.Right = r.Left + w
	pFillRect.Call(hdc, uintptr(unsafe.Pointer(&r)), fill)
}

func noteScanProgress(detail bool, done, total int) {
	if total <= 0 {
		return
	}
	barDetail = detail
	barDone = done
	barTotal = total
	if hwndMain != 0 {
		pInvalidate.Call(hwndMain, uintptr(unsafe.Pointer(&barRect)), 0)
	}
}
