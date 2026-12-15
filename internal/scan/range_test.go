package scan

import (
	"net"
	"strings"
	"testing"
)

func TestSlash24(t *testing.T) {
	cases := []struct{ ip, first, last string }{
		{"192.168.1.50", "192.168.1.0", "192.168.1.255"},
		{"192.168.0.0", "192.168.0.0", "192.168.0.255"},
		{"10.0.0.255", "10.0.0.0", "10.0.0.255"},
		{"10.1.2.3", "10.1.2.0", "10.1.2.255"},
		{"172.16.5.9", "172.16.5.0", "172.16.5.255"},
	}
	for _, c := range cases {
		first, last := slash24(net.ParseIP(c.ip))
		if first.String() != c.first || last.String() != c.last {
			t.Fatalf("%s -> %s-%s, want %s-%s", c.ip, first, last, c.first, c.last)
		}
		if Slash24End(c.ip) != c.last {
			t.Fatalf("Slash24End(%s)=%s", c.ip, Slash24End(c.ip))
		}
	}
	if Slash24End("8.8.8.8") != "" || Slash24End("not-an-ip") != "" {
		t.Fatal("public or junk should not produce an end address")
	}
}

func TestParseRange(t *testing.T) {
	ips, err := ParseRange("192.168.1.1", "192.168.1.1")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.168.1.1" {
		t.Fatalf("single: %v %v", ips, err)
	}
	ips, err = ParseRange("10.0.0.1", "10.0.0.4")
	if err != nil || len(ips) != 4 || ips[0].String() != "10.0.0.1" || ips[3].String() != "10.0.0.4" {
		t.Fatalf("four: %v %v", ips, err)
	}
	ips, err = ParseRange("192.168.1.0", "192.168.1.255")
	if err != nil || len(ips) != 256 || ips[0].String() != "192.168.1.0" || ips[255].String() != "192.168.1.255" {
		t.Fatalf("/24: %d %v", len(ips), err)
	}

	for _, c := range []struct{ a, b, want string }{
		{"8.8.8.8", "8.8.8.10", "private"},
		{"192.168.1.1", "8.8.8.8", "private"},
		{"192.168.1.1", "nope", "IPv4"},
		{"10.1.1.1", "192.168.1.1", "private"},
		{"172.15.1.1", "172.15.1.5", "private"},
		{"172.32.0.1", "172.32.0.2", "private"},
		{"192.168.1.20", "192.168.1.10", "after"},
		{"", "192.168.0.1", "Enter"},
		{"10.0.0.0", "10.0.16.0", "limit"},
	} {
		_, err = ParseRange(c.a, c.b)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("ParseRange(%q,%q)=%v, want %q", c.a, c.b, err, c.want)
		}
	}

	ips, err = ParseRange("172.16.0.1", "172.16.0.2")
	if err != nil || len(ips) != 2 {
		t.Fatalf("172.16: %v %v", ips, err)
	}
	// 10.0.0.0 through 10.0.15.255 is exactly the cap.
	ips, err = ParseRange("10.0.0.0", "10.0.15.255")
	if err != nil || len(ips) != maxHosts {
		t.Fatalf("cap edge: %d %v", len(ips), err)
	}
}

func TestIPOnLink(t *testing.T) {
	_, local, err := net.ParseCIDR("10.50.60.0/24")
	if err != nil {
		t.Fatal(err)
	}
	nets := []net.IPNet{*local}
	if !ipOnLink(net.ParseIP("10.50.60.1"), nets) || !ipOnLink(net.ParseIP("10.50.60.20"), nets) {
		t.Fatal("hosts on this subnet should keep a MAC")
	}
	if ipOnLink(net.ParseIP("10.50.50.1"), nets) || ipOnLink(net.ParseIP("10.1.1.1"), nets) {
		t.Fatal("hosts behind the gateway are not on this link")
	}
}

func TestLocalRangeStaysPrivate(t *testing.T) {
	start, end := LocalRange()
	if start == "" && end == "" {
		return
	}
	if _, err := ParseRange(start, end); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateEdges(t *testing.T) {
	ok := []string{"10.0.0.0", "10.255.255.255", "172.16.0.0", "172.31.255.255", "192.168.0.0", "192.168.255.255"}
	bad := []string{"9.255.255.255", "11.0.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0", "127.0.0.1", "100.64.0.1", "169.254.1.1"}
	for _, s := range ok {
		if !IsPrivate(net.ParseIP(s)) {
			t.Fatalf("%s should be private", s)
		}
	}
	for _, s := range bad {
		if IsPrivate(net.ParseIP(s)) {
			t.Fatalf("%s should be refused", s)
		}
	}
}
