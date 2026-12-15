package scan

import (
	"bytes"
	"testing"
)

func TestSNMPOID(t *testing.T) {
	got := encodeOID(oidSysUpTime)
	want := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x03, 0x00}
	if !bytes.Equal(got, want) {
		t.Fatalf("oid %x", got)
	}
	pkt := snmpGet("public", oidSysUpTime)
	if pkt[0] != 0x30 || !bytes.Contains(pkt, want) {
		t.Fatalf("packet %x", pkt)
	}
	if decodeOID(want[2:]) != "1.3.6.1.2.1.1.3.0" {
		t.Fatal(decodeOID(want[2:]))
	}
}

func TestParseSNMPResponse(t *testing.T) {
	// Response PDU (0xA2) with sysName "printer" and sysUpTime 1 day.
	nameOID := encodeOID(oidSysName)
	upOID := encodeOID(oidSysUpTime)
	nameVal := tlv(0x04, []byte("printer"))
	ticks := tlv(0x43, []byte{0x00, 0x83, 0xd6, 0x00}) // 8640000
	binds := tlv(0x30, append(nameOID, nameVal...))
	binds = append(binds, tlv(0x30, append(upOID, ticks...))...)
	pdu := append(encodeInt(1), encodeInt(0)...)
	pdu = append(pdu, encodeInt(0)...)
	pdu = append(pdu, tlv(0x30, binds)...)
	msg := append(encodeInt(1), encodeString("public")...)
	msg = append(msg, tlv(0xA2, pdu)...)
	pkt := tlv(0x30, msg)

	vals := parseSNMP(pkt)
	if snmpString(vals["1.3.6.1.2.1.1.5.0"]) != "printer" {
		t.Fatalf("name %+v", vals)
	}
	up := vals["1.3.6.1.2.1.1.3.0"]
	if up.tag != 0x43 || formatUptime(snmpUint(up.raw)) != "up 1d 0h" {
		t.Fatalf("uptime %+v %d", up, snmpUint(up.raw))
	}
}
