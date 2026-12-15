package scan

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// ponytail: 4096 is a few seconds of timeouts on a dead subnet. A larger cap wants a worker pool and a progress estimate, not a bigger blast.
const maxHosts = 4096

func IsPrivate(ip net.IP) bool {
	ip = ip.To4()
	if ip == nil {
		return false
	}
	return blockOf(binary.BigEndian.Uint32(ip)) != 0
}

func blockOf(v uint32) int {
	switch {
	case v>>24 == 10:
		return 1
	case v&0xFFF00000 == 0xAC100000: // 172.16.0.0/12
		return 2
	case v&0xFFFF0000 == 0xC0A80000: // 192.168.0.0/16
		return 3
	default:
		return 0
	}
}

func u32ip(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
}

func slash24(ip net.IP) (first, last net.IP) {
	v := binary.BigEndian.Uint32(ip.To4())
	base := v &^ 0xFF
	return u32ip(base), u32ip(base + 255)
}

// Slash24End is the last address of the /24 that contains start.
// Empty when start is not a private IPv4 address.
func Slash24End(start string) string {
	ip := net.ParseIP(strings.TrimSpace(start)).To4()
	if ip == nil || !IsPrivate(ip) {
		return ""
	}
	_, last := slash24(ip)
	return last.String()
}

// LocalRange is the /24 around a private address on this computer.
func LocalRange() (start, end string) {
	ip := localPrivateIPv4()
	if ip == nil {
		return "", ""
	}
	first, last := slash24(ip)
	return first.String(), last.String()
}

// onLink reports whether ip is on a subnet this computer is attached to.
// ARP only reaches that far, so a MAC from outside it is the gateway's.
func onLink(ip net.IP) bool {
	ip = ip.To4()
	if ip == nil {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	var nets []net.IPNet
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			n, ok := addr.(*net.IPNet)
			if ok && n.IP.To4() != nil {
				nets = append(nets, *n)
			}
		}
	}
	return ipOnLink(ip, nets)
}

func ipOnLink(ip net.IP, nets []net.IPNet) bool {
	ip = ip.To4()
	if ip == nil {
		return false
	}
	for i := range nets {
		if nets[i].Contains(ip) {
			return true
		}
	}
	return false
}

func localPrivateIPv4() net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var found net.IP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			var ip net.IP
			switch a := addr.(type) {
			case *net.IPNet:
				ip = a.IP
			case *net.IPAddr:
				ip = a.IP
			}
			ip = ip.To4()
			if ip == nil || !IsPrivate(ip) {
				continue
			}
			if found == nil || blockRank(ip) < blockRank(found) {
				found = append(net.IP(nil), ip...)
			}
		}
	}
	return found
}

func blockRank(ip net.IP) int {
	switch blockOf(binary.BigEndian.Uint32(ip.To4())) {
	case 3:
		return 0
	case 1:
		return 1
	default:
		return 2
	}
}

// ParseRange returns every address from start through end, inclusive.
// Both ends must sit in the same private block.
func ParseRange(start, end string) ([]net.IP, error) {
	s, err := parsePrivate(start, "Start")
	if err != nil {
		return nil, err
	}
	e, err := parsePrivate(end, "End")
	if err != nil {
		return nil, err
	}
	sv := binary.BigEndian.Uint32(s)
	ev := binary.BigEndian.Uint32(e)
	if sv > ev {
		return nil, fmt.Errorf("Start is after the end.")
	}
	if blockOf(sv) != blockOf(ev) {
		return nil, fmt.Errorf("That range leaves the private network. Specter only scans 10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16.")
	}
	n := ev - sv + 1
	if n > maxHosts {
		return nil, fmt.Errorf("That range is %d addresses. The limit is %d.", n, maxHosts)
	}
	out := make([]net.IP, 0, n)
	for v := sv; v <= ev; v++ {
		out = append(out, u32ip(v))
	}
	return out, nil
}

func parsePrivate(text, which string) (net.IP, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, fmt.Errorf("Enter a start and end address.")
	}
	ip := net.ParseIP(text).To4()
	if ip == nil {
		return nil, fmt.Errorf("%s isn't an IPv4 address.", which)
	}
	if !IsPrivate(ip) {
		return nil, fmt.Errorf("That range leaves the private network. Specter only scans 10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16.")
	}
	return ip, nil
}
