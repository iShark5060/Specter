package scan

import "testing"

func TestClassifyBanner(t *testing.T) {
	svc, detail, osHint := classifyBanner(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
	if svc != "SSH" || osHint != "Ubuntu" || detail == "" {
		t.Fatalf("ssh: %s %s %s", svc, detail, osHint)
	}
	svc, detail, osHint = classifyBanner(80, "HTTP/1.0 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n")
	if svc != "HTTP" || detail != "Microsoft-IIS/10.0" || osHint != "Windows" {
		t.Fatalf("http: %s %q %s", svc, detail, osHint)
	}
	svc, detail, _ = classifyBanner(5900, "RFB 003.008\n")
	if svc != "VNC" || detail != "RFB 003.008" {
		t.Fatalf("vnc: %s %s", svc, detail)
	}
	if _, detail, _ = classifyBanner(3306, "\x00\x00\x00"); detail != "" {
		t.Fatalf("binary detail %q", detail)
	}
}

func TestPreferOS(t *testing.T) {
	if preferOS("Unix", "Ubuntu") != "Ubuntu" {
		t.Fatal("banner should beat ttl")
	}
	if preferOS("Ubuntu", "Windows") != "Ubuntu" {
		t.Fatal("specific should stick")
	}
	if preferOS("Unix", "Windows") != "Windows" {
		t.Fatal("windows should beat unix")
	}
	if osFromTTL(64) != "Unix" || osFromTTL(128) != "Windows" || osFromTTL(255) != "Network" || osFromTTL(10) != "" {
		t.Fatal("ttl buckets")
	}
	ports := []Port{{Number: 135}, {Number: 445}}
	if osFromPorts(ports) != "Windows" {
		t.Fatal("rpc")
	}
	if formatUptime(86400*100) != "up 1d 0h" {
		t.Fatal(formatUptime(86400 * 100))
	}
	if formatUptime(90*100) != "up 1m" {
		t.Fatal(formatUptime(90 * 100))
	}
}
