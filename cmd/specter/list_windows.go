//go:build windows

package main

import "unsafe"

const (
	tvmGetItem = tvFirst + 62
	tvmGetRect = tvFirst + 4
	tvifState  = 0x0008
	tvifKids   = 0x0040
	tvisOpen   = 0x0020

	cdPrePaint  = 1
	cdItemPaint = 0x00010001
	cdrfNotify  = 0x20
	cdrfSkip    = 4
	cdisSel     = 1

	dtLeft      = 0x0000
	dtEndEllips = 0x8000
	dtNoPrefix  = 0x0800
	dtPad       = dtVCenter | dtSingle | dtEndEllips | dtNoPrefix
)

type viewRow struct {
	host                  bool
	ip, mac, name, osName string
	uptime, openText      string
	port, service, detail string
}

var itemRows = map[uintptr]*viewRow{}

func onNotify(lparam uintptr) uintptr {
	hdr := (*nmhdr)(unsafe.Pointer(lparam))
	if hdr.HwndFrom != hwndTree || int32(hdr.Code) != -12 {
		return 0
	}
	cd := (*nmCustomDraw)(unsafe.Pointer(lparam))
	switch cd.Stage {
	case cdPrePaint:
		return cdrfNotify
	case cdItemPaint:
		paintListItem(cd)
		return cdrfSkip
	}
	return 0
}

func paintListItem(cd *nmCustomDraw) {
	row := itemRows[cd.ItemSpec]
	rc := cd.Rc
	bg := bgBrush
	if cd.ItemState&cdisSel != 0 {
		bg = makeBrush(0x002E2E2E)
		defer pDeleteObj.Call(bg)
	}
	pFillRect.Call(cd.Hdc, uintptr(unsafe.Pointer(&rc)), bg)
	if row == nil {
		return
	}
	dpi := dpiOf(hwndTree)
	gutter := scale(28, dpi)
	x := rc.Left + gutter
	right := rc.Right - scale(8, dpi)
	ipW := scale(136, dpi)
	macW := scale(164, dpi)
	osW := scale(120, dpi)
	upW := scale(88, dpi)
	openW := scale(76, dpi)
	if row.host && row.openText != "" {
		drawChevron(cd.Hdc, rc, expanded(cd.ItemSpec))
	}
	if row.host {
		cols := []struct {
			w    int32
			text string
			font uintptr
		}{
			{ipW, row.ip, monoFont},
			{macW, row.mac, monoFont},
		}
		for _, c := range cols {
			cell := rect{x, rc.Top, x + c.w, rc.Bottom}
			drawText(cd.Hdc, c.font, c.text, inset(cell, scale(6, dpi)), colText, dtLeft|dtPad)
			x += c.w
		}
		fixed := osW + upW + openW
		nameW := right - x - fixed
		if nameW < scale(24, dpi) {
			nameW = scale(24, dpi)
		}
		nameR := rect{x, rc.Top, x + nameW, rc.Bottom}
		drawText(cd.Hdc, uiFont, row.name, inset(nameR, scale(6, dpi)), colText, dtLeft|dtPad)
		x += nameW
		drawText(cd.Hdc, uiFont, row.osName, inset(rect{x, rc.Top, x + osW, rc.Bottom}, scale(6, dpi)), colText, dtLeft|dtPad)
		x += osW
		drawText(cd.Hdc, monoFont, row.uptime, inset(rect{x, rc.Top, x + upW, rc.Bottom}, scale(6, dpi)), colMuted, dtLeft|dtPad)
		x += upW
		drawText(cd.Hdc, monoFont, row.openText, inset(rect{x, rc.Top, x + openW, rc.Bottom}, scale(6, dpi)), colText, dtLeft|dtPad)
		return
	}
	drawText(cd.Hdc, monoFont, row.port, inset(rect{x, rc.Top, x + ipW, rc.Bottom}, scale(6, dpi)), colText, dtLeft|dtPad)
	x += ipW
	drawText(cd.Hdc, uiFont, row.service, inset(rect{x, rc.Top, x + macW, rc.Bottom}, scale(6, dpi)), colText, dtLeft|dtPad)
	x += macW
	drawText(cd.Hdc, uiFont, row.detail, inset(rect{x, rc.Top, right, rc.Bottom}, scale(6, dpi)), colText, dtLeft|dtPad)
}

func inset(r rect, n int32) rect {
	r.Left += n
	if r.Left > r.Right {
		r.Left = r.Right
	}
	return r
}

func drawChevron(hdc uintptr, rc rect, open bool) {
	if pCreatePen == nil || pMoveTo == nil || pLineTo == nil {
		return
	}
	cy := (rc.Top + rc.Bottom) / 2
	cx := rc.Left + 14
	pen, _, _ := pCreatePen.Call(0, 2, uintptr(colMuted))
	if pen == 0 {
		return
	}
	old, _, _ := pSelect.Call(hdc, pen)
	if open {
		stroke(hdc, cx-5, cy-2, cx, cy+3)
		stroke(hdc, cx, cy+3, cx+5, cy-2)
	} else {
		stroke(hdc, cx-2, cy-5, cx+3, cy)
		stroke(hdc, cx+3, cy, cx-2, cy+5)
	}
	if old != 0 {
		pSelect.Call(hdc, old)
	}
	pDeleteObj.Call(pen)
}

func stroke(hdc uintptr, x1, y1, x2, y2 int32) {
	pMoveTo.Call(hdc, uintptr(x1), uintptr(y1), 0)
	pLineTo.Call(hdc, uintptr(x2), uintptr(y2))
}

func expanded(item uintptr) bool {
	it := tvItem{Mask: tvifState, HItem: item, StateMask: tvisOpen}
	send(hwndTree, tvmGetItem, 0, uintptr(unsafe.Pointer(&it)))
	return it.State&tvisOpen != 0
}
