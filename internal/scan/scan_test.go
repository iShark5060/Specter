package scan

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type scriptConn struct {
	in   []byte
	read int
}

func (c *scriptConn) Read(p []byte) (int, error) {
	if c.read >= len(c.in) {
		return 0, io.EOF
	}
	n := copy(p, c.in[c.read:])
	c.read += n
	return n, nil
}

func (c *scriptConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *scriptConn) Close() error                { return nil }
func (c *scriptConn) LocalAddr() net.Addr         { return nil }
func (c *scriptConn) RemoteAddr() net.Addr        { return nil }
func (c *scriptConn) SetDeadline(time.Time) error { return nil }
func (c *scriptConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *scriptConn) SetWriteDeadline(time.Time) error { return nil }

func TestRunRefusesPublic(t *testing.T) {
	called := false
	orig := dialHost
	dialHost = func(context.Context, string, int, time.Duration) (net.Conn, error) {
		called = true
		return nil, errors.New("no")
	}
	t.Cleanup(func() { dialHost = orig })

	b := &Bus{}
	Run(context.Background(), []net.IP{net.ParseIP("8.8.8.8")}, b)
	if called {
		t.Fatal("dialed a public address")
	}
	sawErr := false
	for _, u := range b.Drain() {
		if u.Phase == "error" {
			sawErr = true
		}
		if u.Host != nil {
			t.Fatal("host from public scan")
		}
	}
	if !sawErr {
		t.Fatal("missing error")
	}
}

func TestRunFindsHTTP(t *testing.T) {
	origD, origP, origM, origN := dialHost, pingHost, macHost, namesHost
	t.Cleanup(func() {
		dialHost, pingHost, macHost, namesHost = origD, origP, origM, origN
	})
	pingHost = func(context.Context, net.IP) pingResult { return pingResult{Up: true, TTL: 64} }
	macHost = func(net.IP) string { return "aa:bb:cc:dd:ee:ff" }
	namesHost = func(context.Context, string) (string, string, string) { return "desk", "", "" }
	dialHost = func(_ context.Context, ip string, port int, _ time.Duration) (net.Conn, error) {
		if !IsPrivate(net.ParseIP(ip)) {
			t.Errorf("dialed %s", ip)
			return nil, errors.New("refused")
		}
		if port != 80 {
			return nil, errors.New("closed")
		}
		return &scriptConn{in: []byte("HTTP/1.0 200 OK\r\nServer: nginx\r\n\r\n")}, nil
	}

	ips, err := ParseRange("192.168.9.10", "192.168.9.10")
	if err != nil {
		t.Fatal(err)
	}
	b := &Bus{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	Run(ctx, ips, b)

	var host *Host
	phases := []string{}
	var sawDiscover, sawDetail bool
	for _, u := range b.Drain() {
		phases = append(phases, u.Phase)
		if u.Host != nil {
			host = u.Host
		}
		if u.Phase == "discover" && u.Total == 1 && u.Done == 1 {
			sawDiscover = true
		}
		if u.Phase == "detail" && u.Total == 1 && u.Done == 1 {
			sawDetail = true
		}
	}
	if !sawDiscover || !sawDetail {
		t.Fatalf("progress discover %v detail %v phases %v", sawDiscover, sawDetail, phases)
	}
	if host == nil {
		t.Fatalf("no host, phases %v", phases)
	}
	if host.OS != "Unix" && host.OS != "" {
		// TTL 64 is Unix. nginx does not override it.
		if host.OS != "Unix" {
			t.Fatalf("os %s", host.OS)
		}
	}
	if host.Name != "desk" || host.MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("identity %+v", host)
	}
	var http Port
	for _, p := range host.Ports {
		if p.Number == 80 {
			http = p
		}
	}
	if http.Service != "HTTP" || !strings.Contains(http.Detail, "nginx") {
		t.Fatalf("port %+v", host.Ports)
	}
	if phases[len(phases)-1] != "done" {
		t.Fatalf("phases %v", phases)
	}
}
