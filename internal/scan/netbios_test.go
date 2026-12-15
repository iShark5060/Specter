package scan

import (
	"bytes"
	"testing"
)

func TestNetBIOSName(t *testing.T) {
	got := encodeNetBIOSName("*")
	want := "CK" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if got != want {
		t.Fatalf("%s", got)
	}
	if !bytes.Contains(netbiosQuery(), []byte(want)) {
		t.Fatal("query missing encoded name")
	}
}

func TestParseNetBIOS(t *testing.T) {
	q := netbiosQuery()
	// Trim the header the query already has and rebuild a response around it.
	pkt := append([]byte(nil), q...)
	pkt = append(pkt, 0xC0, 0x0C)       // pointer at the question name
	pkt = append(pkt, 0x00, 0x21)       // NBSTAT
	pkt = append(pkt, 0x00, 0x01)       // IN
	pkt = append(pkt, 0x00, 0x00, 0, 0) // ttl
	pkt = append(pkt, 0x00, 19)         // rdlength
	pkt = append(pkt, 1)                // one name
	name := make([]byte, 15)
	copy(name, "MYPC")
	for i := 4; i < 15; i++ {
		name[i] = ' '
	}
	pkt = append(pkt, name...)
	pkt = append(pkt, 0x00, 0x00, 0x00) // workstation, unique
	if parseNetBIOS(pkt) != "MYPC" {
		t.Fatalf("got %q", parseNetBIOS(pkt))
	}
}
