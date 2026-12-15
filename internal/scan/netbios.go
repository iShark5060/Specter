package scan

import (
	"net"
	"strings"
	"time"
)

func netbiosName(ip string) string {
	raddr := &net.UDPAddr{IP: net.ParseIP(ip), Port: 137}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, err = conn.Write(netbiosQuery()); err != nil {
		return ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	return parseNetBIOS(buf[:n])
}

func encodeNetBIOSName(name string) string {
	nb := make([]byte, 16)
	if name == "*" {
		nb[0] = '*'
	} else {
		copy(nb, name)
	}
	var b strings.Builder
	for _, c := range nb {
		b.WriteByte('A' + (c >> 4))
		b.WriteByte('A' + (c & 0x0F))
	}
	return b.String()
}

func netbiosQuery() []byte {
	name := encodeNetBIOSName("*")
	pkt := []byte{
		0x13, 0x37,
		0x00, 0x00,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
		32,
	}
	pkt = append(pkt, name...)
	pkt = append(pkt, 0x00, 0x00, 0x21, 0x00, 0x01)
	return pkt
}

func parseNetBIOS(pkt []byte) string {
	if len(pkt) < 12 {
		return ""
	}
	off := skipDNSName(pkt, 12)
	off += 4 // question type and class
	off = skipDNSName(pkt, off)
	if off+10 > len(pkt) {
		return ""
	}
	off += 8 // type, class, ttl
	rdlen := int(pkt[off])<<8 | int(pkt[off+1])
	off += 2
	if rdlen < 1 || off+rdlen > len(pkt) {
		return ""
	}
	count := int(pkt[off])
	off++
	fallback := ""
	for i := 0; i < count; i++ {
		if off+18 > len(pkt) {
			break
		}
		raw := pkt[off : off+15]
		suffix := pkt[off+15]
		flags := int(pkt[off+16])<<8 | int(pkt[off+17])
		off += 18
		name := strings.TrimRight(string(raw), " \x00")
		if name == "" || name == "*" {
			continue
		}
		group := flags&0x8000 != 0
		if !group && (suffix == 0x00 || suffix == 0x20) {
			return name
		}
		if fallback == "" && !group {
			fallback = name
		}
	}
	return fallback
}

func skipDNSName(pkt []byte, off int) int {
	for off < len(pkt) {
		n := int(pkt[off])
		if n == 0 {
			return off + 1
		}
		if n&0xC0 == 0xC0 {
			return off + 2
		}
		off += 1 + n
		if off > len(pkt) {
			return len(pkt)
		}
	}
	return off
}
