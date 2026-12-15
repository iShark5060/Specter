package scan

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

var portServices = map[int]string{
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	25:    "SMTP",
	53:    "DNS",
	80:    "HTTP",
	110:   "POP3",
	111:   "Portmap",
	135:   "Windows RPC",
	139:   "NetBIOS",
	143:   "IMAP",
	389:   "LDAP",
	443:   "HTTPS",
	445:   "SMB",
	465:   "SMTPS",
	515:   "Printer",
	548:   "AFP",
	554:   "RTSP",
	587:   "SMTP",
	631:   "IPP",
	636:   "LDAPS",
	993:   "IMAPS",
	995:   "POP3S",
	1433:  "SQL Server",
	1883:  "MQTT",
	2049:  "NFS",
	2375:  "Docker",
	3000:  "HTTP",
	3306:  "MySQL",
	3389:  "RDP",
	5000:  "HTTP",
	5432:  "Postgres",
	5672:  "AMQP",
	5900:  "VNC",
	5985:  "WinRM",
	5986:  "WinRM",
	6379:  "Redis",
	6443:  "Kubernetes",
	7000:  "AirPlay",
	8000:  "HTTP",
	8008:  "HTTP",
	8080:  "HTTP",
	8081:  "HTTP",
	8443:  "HTTPS",
	8888:  "HTTP",
	9000:  "HTTP",
	9090:  "HTTP",
	9100:  "Printer",
	9200:  "Elasticsearch",
	9443:  "HTTPS",
	10000: "HTTP",
	11434: "Ollama",
	25565: "Minecraft",
	27017: "MongoDB",
	32400: "Plex",
	62078: "iPhone sync",
}

var discoveryPorts = []int{80, 443, 22, 445, 139, 135, 8080, 3389, 53, 9100, 62078, 548}

var detailPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465,
	515, 548, 554, 587, 631, 636, 993, 995, 1433, 1883, 2049, 2375, 3000,
	3306, 3389, 5000, 5432, 5672, 5900, 5985, 5986, 6379, 6443, 7000, 8000,
	8008, 8080, 8081, 8443, 8888, 9000, 9090, 9100, 9200, 9443, 10000, 11434,
	25565, 27017, 32400, 62078,
}

func serviceName(port int) string {
	if s, ok := portServices[port]; ok {
		return s
	}
	return "Open"
}

func httpPort(port int) bool {
	switch port {
	case 80, 3000, 5000, 5985, 631, 2375, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200, 10000, 11434, 32400:
		return true
	default:
		return false
	}
}

func tlsPort(port int) bool {
	switch port {
	case 443, 465, 636, 993, 995, 5986, 6443, 8443, 9443:
		return true
	default:
		return false
	}
}

func identify(ip string, port int, conn net.Conn) (service, detail, osHint string) {
	_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if tlsPort(port) {
		return identifyTLS(ip, port, conn)
	}
	if httpPort(port) {
		return identifyHTTP(ip, port, conn)
	}
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	return classifyBanner(port, string(buf[:n]))
}

func identifyHTTP(ip string, port int, conn net.Conn) (string, string, string) {
	fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", ip)
	var raw []byte
	buf := make([]byte, 1024)
	for len(raw) < 2048 {
		n, err := conn.Read(buf)
		raw = append(raw, buf[:n]...)
		if err != nil || bytes.Contains(raw, []byte("\r\n\r\n")) {
			break
		}
	}
	text := string(raw)
	svc, detail, osHint := classifyBanner(port, text)
	if !strings.Contains(text, "HTTP/") && serverHeader(text) == "" {
		if detail == "" {
			return serviceName(port), "", ""
		}
	}
	if svc == "" || svc == "Open" {
		svc = "HTTP"
	}
	return svc, detail, osHint
}

func identifyTLS(ip string, port int, conn net.Conn) (string, string, string) {
	svc := serviceName(port)
	// The certificate is only a name to show. This is not a trust decision.
	tc := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         ip,
		MinVersion:         tls.VersionTLS10,
	})
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		return svc, "", ""
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return svc, "", ""
	}
	c := certs[0]
	name := c.Subject.CommonName
	if name == "" && len(c.DNSNames) > 0 {
		name = c.DNSNames[0]
	}
	osHint := ""
	blob := strings.ToLower(name + " " + c.Issuer.CommonName)
	if strings.Contains(blob, "microsoft") {
		osHint = "Windows"
	}
	return svc, oneLine(name), osHint
}

func classifyBanner(port int, banner string) (service, detail, osHint string) {
	service = serviceName(port)
	b := strings.TrimSpace(banner)
	if b == "" {
		return service, "", ""
	}
	if strings.HasPrefix(b, "SSH-") {
		line := oneLine(b)
		return "SSH", line, osFromSSH(line)
	}
	if strings.HasPrefix(b, "RFB ") {
		return "VNC", oneLine(b), ""
	}
	if srv := serverHeader(b); srv != "" || strings.HasPrefix(b, "HTTP/") {
		if service == "Open" {
			service = "HTTP"
		}
		return service, oneLine(srv), osFromServer(srv)
	}
	line := oneLine(b)
	if strings.HasPrefix(line, "220") || strings.HasPrefix(line, "+OK") || strings.HasPrefix(line, "* OK") {
		return service, line, ""
	}
	if len(line) < 4 {
		return service, "", ""
	}
	return service, line, ""
}

func serverHeader(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) >= 8 && strings.EqualFold(line[:7], "Server:") {
			return strings.TrimSpace(line[7:])
		}
	}
	return ""
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	var b strings.Builder
	for _, r := range s {
		if r < 32 || r == 127 {
			continue
		}
		b.WriteRune(r)
	}
	s = strings.TrimSpace(b.String())
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

func osFromSSH(banner string) string {
	switch {
	case strings.Contains(banner, "Ubuntu"):
		return "Ubuntu"
	case strings.Contains(banner, "Debian"):
		return "Debian"
	case strings.Contains(banner, "Raspbian"), strings.Contains(banner, "Raspberry"):
		return "Raspberry Pi"
	case strings.Contains(banner, "OpenWrt"):
		return "OpenWrt"
	case strings.Contains(banner, "FreeBSD"):
		return "FreeBSD"
	case strings.Contains(banner, "Windows"):
		return "Windows"
	case strings.HasPrefix(banner, "SSH-"):
		return "Unix"
	default:
		return ""
	}
}

func osFromServer(server string) string {
	s := strings.ToLower(server)
	switch {
	case strings.Contains(s, "microsoft"), strings.Contains(s, "win32"), strings.Contains(s, "iis"):
		return "Windows"
	case strings.Contains(s, "mikrotik"), strings.Contains(s, "routeros"):
		return "RouterOS"
	case strings.Contains(s, "openwrt"):
		return "OpenWrt"
	default:
		return ""
	}
}

func osFromPorts(ports []Port) string {
	has := func(n int) bool {
		for _, p := range ports {
			if p.Number == n {
				return true
			}
		}
		return false
	}
	if has(3389) || has(135) || has(5985) || has(5986) {
		return "Windows"
	}
	if has(62078) || has(548) || (has(7000) && has(5000)) {
		return "Apple"
	}
	return ""
}

func osFromTTL(ttl int) string {
	switch {
	case ttl >= 250:
		return "Network"
	case ttl >= 100 && ttl <= 128:
		return "Windows"
	case ttl >= 50 && ttl <= 64:
		return "Unix"
	default:
		return ""
	}
}

func osFromDescr(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "windows"):
		return "Windows"
	case strings.Contains(l, "routeros"):
		return "RouterOS"
	case strings.Contains(l, "openwrt"):
		return "OpenWrt"
	case strings.Contains(l, "linux"):
		return "Linux"
	case strings.Contains(l, "darwin"), strings.Contains(l, "apple"):
		return "Apple"
	default:
		return oneLine(s)
	}
}

func preferOS(current, next string) string {
	if osRank(next) > osRank(current) {
		return next
	}
	return current
}

func osRank(s string) int {
	switch s {
	case "":
		return 0
	case "Unix", "Network":
		return 1
	case "Windows", "Apple", "Linux":
		return 2
	default:
		return 3
	}
}

func formatUptime(ticks uint32) string {
	sec := int(ticks / 100)
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	switch {
	case d > 0:
		return fmt.Sprintf("up %dd %dh", d, h)
	case h > 0:
		return fmt.Sprintf("up %dh %dm", h, m)
	default:
		return fmt.Sprintf("up %dm", m)
	}
}
