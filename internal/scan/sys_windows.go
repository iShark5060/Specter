//go:build windows

package scan

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi           = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho   = iphlpapi.NewProc("IcmpSendEcho")
	procSendARP        = iphlpapi.NewProc("SendARP")
)

var icmpPool struct {
	once sync.Once
	ch   chan windows.Handle
	ok   bool
}

func borrowICMP(ctx context.Context) (windows.Handle, bool) {
	icmpPool.once.Do(func() {
		icmpPool.ch = make(chan windows.Handle, 32)
		for i := 0; i < 32; i++ {
			h, _, _ := procIcmpCreateFile.Call()
			if h == 0 || h == uintptr(windows.InvalidHandle) {
				continue
			}
			icmpPool.ch <- windows.Handle(h)
			icmpPool.ok = true
		}
	})
	if !icmpPool.ok {
		return 0, false
	}
	select {
	case h := <-icmpPool.ch:
		return h, true
	case <-ctx.Done():
		return 0, false
	}
}

func releaseICMP(h windows.Handle) { icmpPool.ch <- h }

func realPing(ctx context.Context, ip net.IP) pingResult {
	v4 := ip.To4()
	if v4 == nil {
		return pingResult{}
	}
	h, ok := borrowICMP(ctx)
	if !ok {
		return pingResult{}
	}
	defer releaseICMP(h)
	if ctx.Err() != nil {
		return pingResult{}
	}
	payload := []byte("specter")
	buf := make([]byte, 128)
	dest := binary.LittleEndian.Uint32(v4)
	r, _, _ := procIcmpSendEcho.Call(
		uintptr(h),
		uintptr(dest),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		300,
	)
	if r == 0 || len(buf) < int(unsafe.Offsetof(echoReply{}.TTL))+1 {
		return pingResult{}
	}
	status := binary.LittleEndian.Uint32(buf[unsafe.Offsetof(echoReply{}.Status):])
	if status != 0 {
		return pingResult{}
	}
	return pingResult{Up: true, TTL: int(buf[unsafe.Offsetof(echoReply{}.TTL)])}
}

func realMAC(ip net.IP) string {
	v4 := ip.To4()
	if v4 == nil || !onLink(v4) {
		return ""
	}
	dest := binary.LittleEndian.Uint32(v4)
	mac := make([]byte, 8)
	n := uint32(len(mac))
	r, _, _ := procSendARP.Call(
		uintptr(dest),
		0,
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&n)),
	)
	if r != 0 || n < 6 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}
