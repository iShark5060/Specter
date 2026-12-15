package scan

import (
	"testing"
	"unsafe"
)

func TestEchoReplyLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout is checked on 64-bit")
	}
	var e echoReply
	if unsafe.Offsetof(e.Status) != 4 || unsafe.Offsetof(e.RoundTripTime) != 8 || unsafe.Offsetof(e.TTL) != 24 || unsafe.Sizeof(e) != 40 {
		t.Fatalf("status %d rtt %d ttl %d size %d", unsafe.Offsetof(e.Status), unsafe.Offsetof(e.RoundTripTime), unsafe.Offsetof(e.TTL), unsafe.Sizeof(e))
	}
}
