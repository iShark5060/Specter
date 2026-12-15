package scan

import (
	"net"
	"strings"
	"time"
)

var (
	oidSysDescr  = []int{1, 3, 6, 1, 2, 1, 1, 1, 0}
	oidSysUpTime = []int{1, 3, 6, 1, 2, 1, 1, 3, 0}
	oidSysName   = []int{1, 3, 6, 1, 2, 1, 1, 5, 0}
)

func snmpInfo(ctxDone <-chan struct{}, ip string) (name, osName, uptime string) {
	raddr := &net.UDPAddr{IP: net.ParseIP(ip), Port: 161}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return "", "", ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	pkt := snmpGet("public", oidSysDescr, oidSysUpTime, oidSysName)
	if _, err = conn.Write(pkt); err != nil {
		return "", "", ""
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", "", ""
	}
	select {
	case <-ctxDone:
		return "", "", ""
	default:
	}
	vals := parseSNMP(buf[:n])
	name = snmpString(vals[oidString(oidSysName)])
	descr := snmpString(vals[oidString(oidSysDescr)])
	if descr != "" {
		osName = osFromDescr(descr)
	}
	if v, ok := vals[oidString(oidSysUpTime)]; ok && v.tag == 0x43 {
		uptime = formatUptime(snmpUint(v.raw))
	}
	return name, osName, uptime
}

type snmpVal struct {
	tag byte
	raw []byte
}

func snmpString(v snmpVal) string {
	if v.tag != 0x04 || len(v.raw) == 0 {
		return ""
	}
	return oneLine(strings.TrimRight(string(v.raw), "\x00"))
}

func snmpUint(b []byte) uint32 {
	var v uint32
	for _, c := range b {
		v = v<<8 | uint32(c)
	}
	return v
}

func snmpGet(community string, oids ...[]int) []byte {
	var binds []byte
	for _, oid := range oids {
		vb := append(encodeOID(oid), []byte{0x05, 0x00}...)
		binds = append(binds, tlv(0x30, vb)...)
	}
	pdu := append(encodeInt(1), encodeInt(0)...)
	pdu = append(pdu, encodeInt(0)...)
	pdu = append(pdu, tlv(0x30, binds)...)
	msg := append(encodeInt(1), encodeString(community)...)
	msg = append(msg, tlv(0xA0, pdu)...)
	return tlv(0x30, msg)
}

func encodeInt(v int) []byte {
	if v == 0 {
		return tlv(0x02, []byte{0})
	}
	var b []byte
	x := v
	for x > 0 {
		b = append([]byte{byte(x)}, b...)
		x >>= 8
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return tlv(0x02, b)
}

func encodeString(s string) []byte { return tlv(0x04, []byte(s)) }

func encodeOID(parts []int) []byte {
	body := []byte{byte(parts[0]*40 + parts[1])}
	for _, p := range parts[2:] {
		body = append(body, encodeBase128(p)...)
	}
	return tlv(0x06, body)
}

func encodeBase128(v int) []byte {
	if v < 128 {
		return []byte{byte(v)}
	}
	var tmp []byte
	for v > 0 {
		tmp = append(tmp, byte(v&0x7f))
		v >>= 7
	}
	for i, j := 0, len(tmp)-1; i < j; i, j = i+1, j-1 {
		tmp[i], tmp[j] = tmp[j], tmp[i]
	}
	for i := 0; i < len(tmp)-1; i++ {
		tmp[i] |= 0x80
	}
	return tmp
}

func tlv(tag byte, val []byte) []byte {
	out := []byte{tag}
	out = append(out, encodeLength(len(val))...)
	return append(out, val...)
}

func encodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	return []byte{0x81, byte(n)}
}

func oidString(parts []int) string {
	s := make([]byte, 0, 24)
	for i, p := range parts {
		if i > 0 {
			s = append(s, '.')
		}
		s = append(s, []byte(itoa(p))...)
	}
	return string(s)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func parseSNMP(b []byte) map[string]snmpVal {
	out := map[string]snmpVal{}
	walkSNMP(b, out)
	return out
}

func walkSNMP(b []byte, out map[string]snmpVal) {
	var lastOID string
	for len(b) > 0 {
		tag, val, rest, ok := readTLV(b)
		if !ok {
			return
		}
		switch tag {
		case 0x06:
			lastOID = decodeOID(val)
		case 0x02, 0x04, 0x40, 0x41, 0x42, 0x43, 0x44:
			if lastOID != "" {
				out[lastOID] = snmpVal{tag: tag, raw: append([]byte(nil), val...)}
				lastOID = ""
			}
		default:
			if tag&0x20 != 0 {
				walkSNMP(val, out)
			} else {
				lastOID = ""
			}
		}
		b = rest
	}
}

func readTLV(b []byte) (tag byte, val, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	n := int(b[1])
	i := 2
	if n&0x80 != 0 {
		ln := n & 0x7f
		if ln == 0 || ln > 2 || len(b) < 2+ln {
			return 0, nil, nil, false
		}
		n = 0
		for k := 0; k < ln; k++ {
			n = n<<8 | int(b[2+k])
		}
		i = 2 + ln
	}
	if len(b) < i+n {
		return 0, nil, nil, false
	}
	return tag, b[i : i+n], b[i+n:], true
}

func decodeOID(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := []int{int(b[0]) / 40, int(b[0]) % 40}
	v := 0
	for _, c := range b[1:] {
		v = v<<7 | int(c&0x7f)
		if c&0x80 == 0 {
			parts = append(parts, v)
			v = 0
		}
	}
	return oidString(parts)
}
