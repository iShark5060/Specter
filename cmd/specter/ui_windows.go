//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"unsafe"

	"git.darkavianlabs.com/shark5060/Specter/internal/scan"
	"golang.org/x/sys/windows"
)

const (
	wsOverlapped = 0x00CF0000
	wsClipChild  = 0x02000000
	wsChild      = 0x40000000
	wsVisible    = 0x10000000
	wsTabStop    = 0x00010000
	wsBorder     = 0x00800000
	wsVScroll    = 0x00100000

	wmDestroy        = 0x0002
	wmSize           = 0x0005
	wmSetFont        = 0x0030
	wmGetText        = 0x000D
	wmGetTextLength  = 0x000E
	wmGetMinMaxInfo  = 0x0024
	wmDrawItem       = 0x002B
	wmNCCreate       = 0x0081
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmCtlColorEdit   = 0x0133
	wmCtlColorStatic = 0x0138
	wmDpiChanged     = 0x02E0

	dmGetDefID = 0x0400
	dcHasDefID = 0x534B
	enChange   = 0x0300
	bnClicked  = 0

	emLimit = 0x00C5
	emCue   = 0x1501

	swShow        = 5
	swpNoZOrder   = 0x0004
	swpNoActivate = 0x0010
	csRedraw      = 0x0003

	bsOwnerDraw   = 0x000B
	esAutoScroll  = 0x0080
	ssNoPrefix    = 0x0080
	ssCenter      = 0x0001
	ssCenterImage = 0x0200
	ssEndEllipsis = 0x4000
	odsSelected   = 0x0001
	odsFocus      = 0x0010

	bkTransparent = 1
	dtCenter      = 0x0001
	dtVCenter     = 0x0004
	dtSingle      = 0x0020
	fwNormal      = 400
	clearType     = 5
	nullPen       = 8

	idStart  = 1001
	idEnd    = 1002
	idScan   = 1003
	idTree   = 1004
	idStatus = 1005
	timerID  = 1

	iccTree     = 0x00000002
	iccStandard = 0x00004000

	tvFirst       = 0x1100
	tvmDelete     = tvFirst + 1
	tvmGetNext    = tvFirst + 10
	tvmItemHeight = tvFirst + 27
	tvmBk         = tvFirst + 29
	tvmText       = tvFirst + 30
	tvmLine       = tvFirst + 40
	tvmExStyle    = tvFirst + 44
	tvmInsert     = tvFirst + 50
	tvmSet        = tvFirst + 63
	tvifText      = 0x0001
	tvgnChild     = 0x0004
	tvsHasButtons = 0x0001
	tvsNoDrag     = 0x0010
	tvsShowSel    = 0x0020
	tvsFullRow    = 0x1000
	tvsExDouble   = 0x0004

	colBg         uint32 = 0x00202020
	colEdit       uint32 = 0x002C2C2C
	colText       uint32 = 0x00FFFFFF
	colMuted      uint32 = 0x00B4B4B4
	colAccent     uint32 = 0x00FFCD60
	colAccentDown uint32 = 0x00E0B43D
	colStop       uint32 = 0x003A3A3A
	colStopDown   uint32 = 0x004A4A4A
	colLine       uint32 = 0x003A3A3A
	colBorder     uint32 = 0x00454545

	cwUseDefault int32 = -2147483648
)

var (
	tviRoot  = ^uintptr(0xFFFF)
	tviFirst = ^uintptr(0xFFFE)
	tviLast  = ^uintptr(0xFFFD)

	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	comctl32 = windows.NewLazySystemDLL("comctl32.dll")
	uxtheme  = windows.NewLazySystemDLL("uxtheme.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	pRegister   = user32.NewProc("RegisterClassExW")
	pCreate     = user32.NewProc("CreateWindowExW")
	pDefWnd     = user32.NewProc("DefWindowProcW")
	pGetMsg     = user32.NewProc("GetMessageW")
	pTranslate  = user32.NewProc("TranslateMessage")
	pDispatch   = user32.NewProc("DispatchMessageW")
	pIsDialog   = user32.NewProc("IsDialogMessageW")
	pShow       = user32.NewProc("ShowWindow")
	pUpdate     = user32.NewProc("UpdateWindow")
	pMove       = user32.NewProc("MoveWindow")
	pSetText    = user32.NewProc("SetWindowTextW")
	pSend       = user32.NewProc("SendMessageW")
	pQuit       = user32.NewProc("PostQuitMessage")
	pCursor     = user32.NewProc("LoadCursorW")
	pClientRect = user32.NewProc("GetClientRect")
	pSetTimer   = user32.NewProc("SetTimer")
	pKillTimer  = user32.NewProc("KillTimer")
	pInvalidate = user32.NewProc("InvalidateRect")
	pFocus      = user32.NewProc("SetFocus")
	pMsgBox     = user32.NewProc("MessageBoxW")
	pDpi        = user32.NewProc("GetDpiForWindow")
	pSetPos     = user32.NewProc("SetWindowPos")
	pSetDpiCtx  = user32.NewProc("SetProcessDpiAwarenessContext")
	pDrawText   = user32.NewProc("DrawTextW")
	pDrawFocus  = user32.NewProc("DrawFocusRect")
	pFillRect   = user32.NewProc("FillRect")
	pBrush      = gdi32.NewProc("CreateSolidBrush")
	pDeleteObj  = gdi32.NewProc("DeleteObject")
	pSelect     = gdi32.NewProc("SelectObject")
	pStock      = gdi32.NewProc("GetStockObject")
	pTextColor  = gdi32.NewProc("SetTextColor")
	pBkColor    = gdi32.NewProc("SetBkColor")
	pBkMode     = gdi32.NewProc("SetBkMode")
	pRound      = gdi32.NewProc("RoundRect")
	pFont       = gdi32.NewProc("CreateFontW")
	pInitCommon = comctl32.NewProc("InitCommonControlsEx")
	pTheme      = uxtheme.NewProc("SetWindowTheme")
	pModule     = kernel32.NewProc("GetModuleHandleW")

	// Ordinals are not exported by name. LazyProc would look up the string "#135" and panic.
	allowDark   *windows.Proc
	preferDark  *windows.Proc
	flushThemes *windows.Proc

	wndProcCB uintptr
	classPtr  *uint16
	instance  uintptr

	hwndMain   uintptr
	hwndStart  uintptr
	hwndEnd    uintptr
	hwndScan   uintptr
	hwndStatus uintptr
	hwndDash   uintptr
	hwndTree   uintptr
	uiFont     uintptr

	bgBrush         uintptr
	editBrush       uintptr
	accentBrush     uintptr
	accentDownBrush uintptr
	stopBrush       uintptr
	stopDownBrush   uintptr

	scanning   bool
	endDirty   bool
	suppress   int
	scanCancel context.CancelFunc
	scanBus    *scan.Bus

	nodes = map[string]uintptr{}
	sigs  = map[string]string{}
	order []string
)

func main() {
	runtime.LockOSThread()
	defer func() {
		if r := recover(); r != nil {
			logf("crash: %v\n%s", r, debug.Stack())
			complain(fmt.Errorf("Specter crashed: %v", r))
			os.Exit(1)
		}
	}()
	if v := windows.RtlGetVersion(); v != nil {
		logf("windows %d.%d build %d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	}
	wndProcCB = windows.NewCallback(wndProc)
	loadThemeOrdinals()
	enableDPI()
	forceDark()
	if err := run(); err != nil {
		logf("stop: %v", err)
		complain(err)
		os.Exit(1)
	}
	logf("exit")
}

func bindExtraProcs() {
	pAddFont = gdi32.NewProc("AddFontMemResourceEx")
	pBegin = user32.NewProc("BeginPaint")
	pEndPaint = user32.NewProc("EndPaint")
	pKeyState = user32.NewProc("GetKeyState")
	pOpenClip = user32.NewProc("OpenClipboard")
	pGetClip = user32.NewProc("GetClipboardData")
	pCloseClip = user32.NewProc("CloseClipboard")
	pLock = kernel32.NewProc("GlobalLock")
	pUnlock = kernel32.NewProc("GlobalUnlock")
	pGetFocus = user32.NewProc("GetFocus")
	pLoadImage = user32.NewProc("LoadImageW")
	pMetrics = user32.NewProc("GetSystemMetrics")
	pMoveTo = gdi32.NewProc("MoveToEx")
	pLineTo = gdi32.NewProc("LineTo")
	pCreatePen = gdi32.NewProc("CreatePen")
}

func run() error {
	bindExtraProcs()
	loadFonts()
	instance, _, _ = pModule.Call(0)
	bgBrush = makeBrush(colBg)
	editBrush = makeBrush(colEdit)
	accentBrush = makeBrush(colAccent)
	accentDownBrush = makeBrush(colAccentDown)
	stopBrush = makeBrush(colStop)
	stopDownBrush = makeBrush(colStopDown)
	passBrush = makeBrush(colPass2)
	initCommon()

	cursor, _, _ := pCursor.Call(0, 32512)
	iconBig := loadAppIcon(metric(11), metric(12))
	iconSmall := loadAppIcon(metric(49), metric(50))
	classPtr = utf16("SpecterWindow")
	wc := wndClassEx{
		Size:       uint32(unsafe.Sizeof(wndClassEx{})),
		Style:      csRedraw,
		WndProc:    wndProcCB,
		Instance:   instance,
		Icon:       iconBig,
		Cursor:     cursor,
		Background: bgBrush,
		ClassName:  classPtr,
		IconSm:     iconSmall,
	}
	logf("register class")
	if r, _, _ := pRegister.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		err := windows.GetLastError()
		logf("RegisterClassExW: %v", err)
		return errors.New("Could not register the window.")
	}
	logf("create window")
	hwndMain = createWindow(0, "SpecterWindow", "Specter", wsOverlapped|wsClipChild, cwUseDefault, cwUseDefault, 1342, 847, 0, 0)
	if hwndMain == 0 {
		err := windows.GetLastError()
		logf("CreateWindowExW: %v", err)
		return errors.New("Could not open the window.")
	}
	applyChrome(hwndMain)
	callOpt(allowDark, hwndMain, 1)
	if iconBig != 0 {
		send(hwndMain, 0x0080, 1, iconBig)
	}
	if iconSmall != 0 {
		send(hwndMain, 0x0080, 0, iconSmall)
	}
	createFonts(dpiOf(hwndMain))
	createChildren()
	layout(hwndMain)
	logf("show window")
	pShow.Call(hwndMain, swShow)
	pUpdate.Call(hwndMain)
	pFocus.Call(hwndStart)
	logf("message loop")
	messageLoop()
	return nil
}

func createChildren() {
	hwndStart = createIP(true, idStart)
	hwndDash = createWindow(0, "STATIC", "-", wsChild|wsVisible|ssCenter|ssCenterImage|ssNoPrefix, 0, 0, 10, 10, hwndMain, 1006)
	hwndEnd = createIP(false, idEnd)
	hwndScan = createWindow(0, "BUTTON", "Scan", wsChild|wsVisible|wsTabStop|bsOwnerDraw, 0, 0, 10, 10, hwndMain, idScan)
	hwndStatus = createWindow(0, "STATIC", "", wsChild|wsVisible|ssNoPrefix|ssEndEllipsis, 0, 0, 10, 10, hwndMain, idStatus)
	treeStyle := uint32(wsChild | wsVisible | wsTabStop | wsVScroll | tvsHasButtons | tvsNoDrag | tvsShowSel | tvsFullRow)
	hwndTree = createWindow(0, "SysTreeView32", "", treeStyle, 0, 0, 10, 10, hwndMain, idTree)

	theme(hwndScan, "")
	useFont(hwndScan, uiFont)
	theme(hwndStatus, "DarkMode_Explorer")
	useFont(hwndStatus, uiFont)
	theme(hwndTree, "DarkMode_Explorer")
	useFont(hwndTree, uiFont)
	styleTree(dpiOf(hwndMain))
	prefill()
}

func prefill() {
	start, end := scan.LocalRange()
	if start == "" || startIP == nil {
		return
	}
	suppress++
	startIP.set(start)
	endIP.set(end)
	suppress--
}

func wndProc(hwnd, msg, wparam, lparam uintptr) (ret uintptr) {
	defer func() {
		if r := recover(); r != nil {
			logf("window message %#x crashed: %v\n%s", msg, r, debug.Stack())
			ret = 0
		}
	}()
	switch msg {
	case wmNCCreate:
		applyChrome(hwnd)
		callOpt(allowDark, hwnd, 1)
	case wmDestroy:
		pKillTimer.Call(hwnd, timerID)
		if scanCancel != nil {
			scanCancel()
		}
		if scanBus != nil {
			scanBus.Close()
		}
		for _, h := range []uintptr{bgBrush, editBrush, accentBrush, accentDownBrush, stopBrush, stopDownBrush, passBrush, uiFont, monoFont, ipFont} {
			if h != 0 {
				pDeleteObj.Call(h)
			}
		}
		pQuit.Call(0)
		return 0
	case wmSize:
		layout(hwnd)
		return 0
	case wmDpiChanged:
		if lparam != 0 {
			rc := (*rect)(unsafe.Pointer(lparam))
			pSetPos.Call(hwnd, 0, u(rc.Left), u(rc.Top), u(rc.Right-rc.Left), u(rc.Bottom-rc.Top), swpNoZOrder|swpNoActivate)
		}
		rebuildFont(dpiOf(hwnd))
		layout(hwnd)
		return 0
	case wmGetMinMaxInfo:
		info := (*minMaxInfo)(unsafe.Pointer(lparam))
		dpi := dpiOf(hwnd)
		info.MinTrack.X = ipGroupWidth(dpi)*2 + scale(20, dpi) + scale(12, dpi)*2 + scale(96, dpi) + scale(16, dpi)*2 + scale(12, dpi)
		info.MinTrack.Y = scale(420, dpi)
		return 0
	case wmCommand:
		onCommand(wparam)
		return 0
	case wmNotify:
		return onNotify(lparam)
	case wmPaint:
		var ps [96]byte
		hdc, _, _ := pBegin.Call(hwnd, uintptr(unsafe.Pointer(&ps[0])))
		paintBar(hdc)
		pEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps[0])))
		return 0
	case wmDrawItem:
		d := (*drawItem)(unsafe.Pointer(lparam))
		if d.CtlID == idScan {
			paintButton(d)
			return 1
		}
	case wmTimer:
		if scanBus != nil {
			for _, ev := range scanBus.Drain() {
				applyUpdate(ev)
			}
		}
		return 0
	case wmCtlColorEdit:
		pTextColor.Call(wparam, uintptr(colText))
		pBkColor.Call(wparam, uintptr(colEdit))
		return editBrush
	case wmCtlColorStatic:
		pTextColor.Call(wparam, uintptr(colMuted))
		pBkColor.Call(wparam, uintptr(colBg))
		return bgBrush
	case dmGetDefID:
		return (uintptr(dcHasDefID) << 16) | idScan
	}
	r, _, _ := pDefWnd.Call(hwnd, msg, wparam, lparam)
	return r
}

func onCommand(wparam uintptr) {
	id := wparam & 0xFFFF
	code := (wparam >> 16) & 0xFFFF
	if code == bnClicked && id == idScan {
		onScan()
	}
}

func fillEnd() {
	if startIP == nil || endIP == nil {
		return
	}
	end := scan.Slash24End(joinIP(startIP.oct))
	if end == "" {
		return
	}
	suppress++
	endIP.set(end)
	suppress--
}

func onScan() {
	if scanning {
		if scanCancel != nil {
			scanCancel()
		}
		return
	}
	ips, err := scan.ParseRange(joinIP(startIP.oct), joinIP(endIP.oct))
	if err != nil {
		setStatus(err.Error())
		return
	}
	resetTree()
	barDone, barTotal = 0, 0
	barDetail = false
	scanning = true
	setScanLabel("Stop")
	ctx, cancel := context.WithCancel(context.Background())
	scanCancel = cancel
	scanBus = &scan.Bus{}
	go scan.Run(ctx, ips, scanBus)
	pSetTimer.Call(hwndMain, timerID, 40, 0)
}

func applyUpdate(u scan.Update) {
	if u.Total > 0 {
		noteScanProgress(u.Phase == "detail", u.Done, u.Total)
	}
	switch u.Phase {
	case "discover":
		if u.Host != nil {
			upsert(*u.Host)
		}
		if u.Found == 0 {
			setStatus("Looking for hosts…")
		} else {
			setStatus(fmt.Sprintf("%d hosts. Still looking…", u.Found))
		}
	case "detail":
		if u.Host != nil {
			upsert(*u.Host)
		}
		if u.Found > 0 {
			setStatus(fmt.Sprintf("%d hosts. Checking ports…", u.Found))
		}
	case "done":
		finishScan()
		if barTotal > 0 {
			noteScanProgress(barDetail, barTotal, barTotal)
		}
		if u.Found == 0 {
			setStatus("Nothing answered.")
		} else {
			setStatus(fmt.Sprintf("%d hosts.", u.Found))
		}
	case "stopped":
		finishScan()
		setStatus("Stopped.")
	case "error":
		finishScan()
		if u.Err != "" {
			setStatus(u.Err)
		}
	}
}

func finishScan() {
	scanning = false
	setScanLabel("Scan")
	pKillTimer.Call(hwndMain, timerID)
}

func layout(hwnd uintptr) {
	if hwndStart == 0 {
		return
	}
	rc := clientRect(hwnd)
	dpi := dpiOf(hwnd)
	m := scale(16, dpi)
	gap := scale(8, dpi)
	h := scale(48, dpi)
	btn := scale(96, dpi)
	width := rc.Right - 2*m
	fieldW := ipGroupWidth(dpi)
	dashW := scale(20, dpi)
	space := scale(12, dpi)
	y := m
	move(hwndStart, m, y, fieldW, h)
	move(hwndDash, m+fieldW+space, y, dashW, h)
	move(hwndEnd, m+fieldW+space+dashW+space, y, fieldW, h)
	move(hwndScan, rc.Right-m-btn, y, btn, h)
	fitIPFont(h)
	if hwndDash != 0 && ipFont != 0 {
		useFont(hwndDash, ipFont)
	}
	y += h + gap
	barRect = rect{m, y, m + width, y + scale(4, dpi)}
	y += scale(4, dpi) + gap
	sh := scale(22, dpi)
	move(hwndStatus, m, y, width, sh)
	y += sh + gap
	th := rc.Bottom - y - m
	if th < 0 {
		th = 0
	}
	move(hwndTree, m, y, width, th)
}

func paintButton(d *drawItem) {
	pressed := d.ItemState&odsSelected != 0
	brush := accentBrush
	var fg uintptr
	if scanning {
		brush = stopBrush
		fg = uintptr(colText)
		if pressed {
			brush = stopDownBrush
		}
	} else if pressed {
		brush = accentDownBrush
	}
	pFillRect.Call(d.HDC, uintptr(unsafe.Pointer(&d.RcItem)), bgBrush)
	pen, _, _ := pStock.Call(nullPen)
	oldBrush, _, _ := pSelect.Call(d.HDC, brush)
	oldPen, _, _ := pSelect.Call(d.HDC, pen)
	radius := scale(8, dpiOf(hwndMain))
	pRound.Call(d.HDC, u(d.RcItem.Left), u(d.RcItem.Top), u(d.RcItem.Right), u(d.RcItem.Bottom), u(radius), u(radius))
	pSelect.Call(d.HDC, oldBrush)
	pSelect.Call(d.HDC, oldPen)
	pBkMode.Call(d.HDC, bkTransparent)
	pTextColor.Call(d.HDC, fg)
	oldFont, _, _ := pSelect.Call(d.HDC, uiFont)
	rc := d.RcItem
	label := utf16(getText(d.HwndItem))
	pDrawText.Call(d.HDC, uintptr(unsafe.Pointer(label)), ^uintptr(0), uintptr(unsafe.Pointer(&rc)), dtCenter|dtVCenter|dtSingle)
	runtime.KeepAlive(label)
	pSelect.Call(d.HDC, oldFont)
	if d.ItemState&odsFocus != 0 {
		inset := scale(4, dpiOf(hwndMain))
		rc = d.RcItem
		rc.Left += inset
		rc.Top += inset
		rc.Right -= inset
		rc.Bottom -= inset
		pDrawFocus.Call(d.HDC, uintptr(unsafe.Pointer(&rc)))
	}
}

func upsert(h scan.Host) {
	row := &viewRow{host: true, ip: h.IP, mac: h.MAC, name: h.Name, osName: h.OS, uptime: h.Uptime}
	switch n := len(h.Ports); n {
	case 0:
	case 1:
		row.openText = "1 open"
	default:
		row.openText = fmt.Sprintf("%d open", n)
	}
	item, ok := nodes[h.IP]
	if !ok {
		item = insertSorted(h.IP)
		if item == 0 {
			return
		}
		nodes[h.IP] = item
	}
	itemRows[item] = row
	sig := portSig(h.Ports)
	if sigs[h.IP] != sig {
		sigs[h.IP] = sig
		for {
			child := send(hwndTree, tvmGetNext, tvgnChild, item)
			if child == 0 {
				break
			}
			delete(itemRows, child)
			send(hwndTree, tvmDelete, 0, child)
		}
		for _, p := range h.Ports {
			child := insertItem(item, tviLast, " ")
			detail := p.Detail
			if strings.EqualFold(detail, p.Service) {
				detail = ""
			}
			itemRows[child] = &viewRow{port: fmt.Sprintf("%d", p.Number), service: p.Service, detail: detail}
		}
	}
	pInvalidate.Call(hwndTree, 0, 0)
}

func insertSorted(ip string) uintptr {
	v := ipValue(ip)
	idx := 0
	for idx < len(order) && ipValue(order[idx]) < v {
		idx++
	}
	after := tviFirst
	if idx > 0 {
		after = nodes[order[idx-1]]
	}
	item := insertItem(tviRoot, after, " ")
	order = append(order, "")
	copy(order[idx+1:], order[idx:])
	order[idx] = ip
	return item
}

func resetTree() {
	send(hwndTree, tvmDelete, 0, tviRoot)
	nodes = map[string]uintptr{}
	sigs = map[string]string{}
	itemRows = map[uintptr]*viewRow{}
	order = nil
}

func insertItem(parent, after uintptr, text string) uintptr {
	buf := utf16s(text)
	ins := tvInsert{
		Parent:      parent,
		InsertAfter: after,
		Item:        tvItem{Mask: tvifText, PszText: uintptr(unsafe.Pointer(&buf[0]))},
	}
	r := send(hwndTree, tvmInsert, 0, uintptr(unsafe.Pointer(&ins)))
	runtime.KeepAlive(buf)
	return r
}

func setItemText(item uintptr, text string) {
	buf := utf16s(text)
	it := tvItem{Mask: tvifText, HItem: item, PszText: uintptr(unsafe.Pointer(&buf[0]))}
	send(hwndTree, tvmSet, 0, uintptr(unsafe.Pointer(&it)))
	runtime.KeepAlive(buf)
}

func portSig(ports []scan.Port) string {
	var b strings.Builder
	for _, p := range ports {
		fmt.Fprintf(&b, "%d\t%s\t%s\n", p.Number, p.Service, p.Detail)
	}
	return b.String()
}

func ipValue(s string) uint32 {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}

func styleTree(dpi uint32) {
	send(hwndTree, tvmExStyle, tvsExDouble, tvsExDouble)
	send(hwndTree, tvmBk, 0, uintptr(colBg))
	send(hwndTree, tvmText, 0, uintptr(colText))
	send(hwndTree, tvmLine, 0, uintptr(colLine))
	send(hwndTree, tvmItemHeight, uintptr(scale(32, dpi)), 0)
}

func messageLoop() {
	for {
		var m winMsg
		r, _, _ := pGetMsg.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		if d, _, _ := pIsDialog.Call(hwndMain, uintptr(unsafe.Pointer(&m))); d != 0 {
			continue
		}
		pTranslate.Call(uintptr(unsafe.Pointer(&m)))
		pDispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func createWindow(ex uint32, class, title string, style uint32, x, y, w, h int32, parent, id uintptr) uintptr {
	c := utf16(class)
	t := utf16(title)
	r, _, _ := pCreate.Call(uintptr(ex), uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(t)), uintptr(style), u(x), u(y), u(w), u(h), parent, id, instance, 0)
	runtime.KeepAlive(c)
	runtime.KeepAlive(t)
	return r
}

func layoutMove(hwnd uintptr, x, y, w, h int32) {
	pMove.Call(hwnd, u(x), u(y), u(w), u(h), 1)
}

func move(hwnd uintptr, x, y, w, h int32) { layoutMove(hwnd, x, y, w, h) }

func send(hwnd, msg, w, l uintptr) uintptr {
	r, _, _ := pSend.Call(hwnd, msg, w, l)
	return r
}

func setText(hwnd uintptr, s string) {
	p := utf16(s)
	pSetText.Call(hwnd, uintptr(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
}

func setStatus(s string) { setText(hwndStatus, s) }

func setScanLabel(s string) {
	setText(hwndScan, s)
	pInvalidate.Call(hwndScan, 0, 1)
}

func getText(hwnd uintptr) string {
	n := send(hwnd, wmGetTextLength, 0, 0)
	buf := make([]uint16, n+1)
	send(hwnd, wmGetText, n+1, uintptr(unsafe.Pointer(&buf[0])))
	return windows.UTF16ToString(buf)
}

func cue(hwnd uintptr, s string) {
	p := utf16(s)
	send(hwnd, emCue, 1, uintptr(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
}

func useFont(hwnd, font uintptr) { send(hwnd, wmSetFont, font, 1) }

func clientRect(hwnd uintptr) rect {
	var rc rect
	pClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	return rc
}

func dpiOf(hwnd uintptr) uint32 {
	r, _, _ := pDpi.Call(hwnd)
	if r == 0 {
		return 96
	}
	return uint32(r)
}

func scale(px int32, dpi uint32) int32 {
	if dpi == 0 {
		dpi = 96
	}
	return px * int32(dpi) / 96
}

func u(v int32) uintptr { return uintptr(v) }

func makeBrush(c uint32) uintptr {
	r, _, _ := pBrush.Call(uintptr(c))
	return r
}

func rebuildFont(dpi uint32) {
	createFonts(dpi)
	for _, h := range []uintptr{hwndScan, hwndStatus, hwndTree} {
		if h != 0 {
			useFont(h, uiFont)
		}
	}
	if hwndTree != 0 {
		send(hwndTree, tvmItemHeight, uintptr(scale(32, dpi)), 0)
	}
	if hwndStart != 0 {
		pInvalidate.Call(hwndStart, 0, 1)
	}
	if hwndEnd != 0 {
		pInvalidate.Call(hwndEnd, 0, 1)
	}
}

func initCommon() {
	ic := initCtrls{Size: uint32(unsafe.Sizeof(initCtrls{})), ICC: iccTree | iccStandard}
	pInitCommon.Call(uintptr(unsafe.Pointer(&ic)))
}

func theme(hwnd uintptr, sub string) {
	callOpt(allowDark, hwnd, 1)
	if sub == "" {
		pTheme.Call(hwnd, 0, 0)
		return
	}
	name := utf16(sub)
	pTheme.Call(hwnd, uintptr(unsafe.Pointer(name)), 0)
	runtime.KeepAlive(name)
}

func enableDPI() {
	// -4 is per-monitor v2. The manifest already asks for this. A failure here is not fatal.
	if err := pSetDpiCtx.Find(); err != nil {
		logf("SetProcessDpiAwarenessContext: %v", err)
		return
	}
	pSetDpiCtx.Call(^uintptr(3))
}

func loadThemeOrdinals() {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		logf("system directory: %v", err)
		return
	}
	// Full path so this cannot pick up a same-named DLL beside the exe.
	dll, err := windows.LoadDLL(dir + `\uxtheme.dll`)
	if err != nil {
		logf("uxtheme.dll: %v", err)
		return
	}
	if allowDark, err = dll.FindProcByOrdinal(133); err != nil {
		logf("AllowDarkModeForWindow: %v", err)
	}
	if preferDark, err = dll.FindProcByOrdinal(135); err != nil {
		logf("SetPreferredAppMode: %v", err)
	}
	if flushThemes, err = dll.FindProcByOrdinal(136); err != nil {
		logf("FlushMenuThemes: %v", err)
	}
}

func callOpt(p *windows.Proc, a ...uintptr) {
	if p == nil {
		return
	}
	p.Call(a...)
}

func forceDark() {
	// 2 forces dark mode. 135 sets it, 136 flushes cached theme data.
	callOpt(preferDark, 2)
	callOpt(flushThemes)
}

var micaOn bool

func metric(i uintptr) int32 {
	if pMetrics == nil {
		return 32
	}
	r, _, _ := pMetrics.Call(i)
	if r == 0 {
		return 32
	}
	return int32(r)
}

func loadAppIcon(cx, cy int32) uintptr {
	if pLoadImage == nil || instance == 0 {
		return 0
	}
	// The manifest is resource 1, so the icon group from rsrc is 2. Try 1 as well.
	for _, id := range []uintptr{2, 1} {
		h, _, _ := pLoadImage.Call(instance, id, 1, uintptr(cx), uintptr(cy), 0)
		if h != 0 {
			return h
		}
	}
	return 0
}

func ipGroupWidth(dpi uint32) int32 {
	return 4*scale(58, dpi) + 3*scale(16, dpi)
}

func applyChrome(hwnd uintptr) {
	h := windows.HWND(hwnd)
	var dark int32 = 1
	// 20 is the dark title bar. 19 is the older attribute and is ignored where 20 exists.
	_ = windows.DwmSetWindowAttribute(h, 20, unsafe.Pointer(&dark), 4)
	_ = windows.DwmSetWindowAttribute(h, 19, unsafe.Pointer(&dark), 4)
	var round int32 = 2
	_ = windows.DwmSetWindowAttribute(h, 33, unsafe.Pointer(&round), 4)
	// 4 is Mica Alt, the same material as Settings, and it picks up less wallpaper blue than full Mica.
	// The frame is not extended over the client. Controls keep their own pixels, so they stay visible.
	backdrop := int32(4)
	err := windows.DwmSetWindowAttribute(h, 38, unsafe.Pointer(&backdrop), 4)
	if err != nil {
		logf("mica alt: %v", err)
		backdrop = 2
		err = windows.DwmSetWindowAttribute(h, 38, unsafe.Pointer(&backdrop), 4)
		if err != nil {
			logf("mica: %v", err)
		}
	}
	micaOn = err == nil
}

func utf16(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		p, _ = windows.UTF16PtrFromString("")
	}
	return p
}

func utf16s(s string) []uint16 {
	b, err := windows.UTF16FromString(s)
	if err != nil || len(b) == 0 {
		return []uint16{0}
	}
	return b
}

func complain(err error) {
	text := err.Error()
	if logName != "" {
		text += "\n\nDetails were written to\n" + logName
	}
	t := utf16(text)
	c := utf16("Specter")
	pMsgBox.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), 0x10)
	runtime.KeepAlive(t)
	runtime.KeepAlive(c)
}
