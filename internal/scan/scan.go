package scan

import (
	"context"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Port struct {
	Number  int
	Service string
	Detail  string
}

type Host struct {
	IP     string
	Name   string
	MAC    string
	OS     string
	Uptime string
	Ports  []Port
}

func (h Host) clone() Host {
	out := h
	if len(h.Ports) > 0 {
		out.Ports = append([]Port(nil), h.Ports...)
	}
	return out
}

type Update struct {
	Phase string
	Host  *Host
	Found int
	Done  int
	Total int
	Err   string
}

type Bus struct {
	mu     sync.Mutex
	queue  []Update
	closed bool
}

func (b *Bus) Push(u Update) {
	b.mu.Lock()
	if !b.closed {
		b.queue = append(b.queue, u)
	}
	b.mu.Unlock()
}

func (b *Bus) Drain() []Update {
	b.mu.Lock()
	q := b.queue
	b.queue = nil
	b.mu.Unlock()
	return q
}

func (b *Bus) Close() {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
}

type pingResult struct {
	Up  bool
	TTL int
}

type dialFunc func(ctx context.Context, ip string, port int, timeout time.Duration) (net.Conn, error)

var (
	dialHost  = realDial
	pingHost  = realPing
	macHost   = realMAC
	namesHost = realNames
)

func realDial(ctx context.Context, ip string, port int, timeout time.Duration) (net.Conn, error) {
	if !IsPrivate(net.ParseIP(ip)) {
		return nil, errNotPrivate
	}
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, itoaPort(port)))
}

func itoaPort(port int) string {
	return itoa(port)
}

var errNotPrivate = errString("refusing non-private address")

type errString string

func (e errString) Error() string { return string(e) }

func realNames(ctx context.Context, ip string) (name, osName, uptime string) {
	var nb, ptr, snmpName, snmpOS, snmpUp string
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		nb = netbiosName(ip)
	}()
	go func() {
		defer wg.Done()
		ptr = reverseDNS(ctx, ip)
	}()
	go func() {
		defer wg.Done()
		snmpName, snmpOS, snmpUp = snmpInfo(ctx.Done(), ip)
	}()
	wg.Wait()
	if ctx.Err() != nil {
		return "", "", ""
	}
	switch {
	case snmpName != "":
		name = snmpName
	case nb != "":
		name = nb
	default:
		name = ptr
	}
	return name, snmpOS, snmpUp
}

func reverseDNS(ctx context.Context, ip string) string {
	ctx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	if n := names[0]; len(n) > 0 && n[len(n)-1] == '.' {
		return n[:len(n)-1]
	}
	return names[0]
}

// Run scans ips. Every address must already be private. Hosts show up as soon
// as one probe answers. Port details, names, and uptime follow.
func Run(ctx context.Context, ips []net.IP, sink *Bus) {
	for _, ip := range ips {
		if !IsPrivate(ip) {
			sink.Push(Update{Phase: "error", Err: "That range leaves the private network. Specter only scans 10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16."})
			return
		}
	}
	sink.Push(Update{Phase: "discover", Total: len(ips)})
	if len(ips) == 0 {
		sink.Push(Update{Phase: "done"})
		return
	}

	dialSem := make(chan struct{}, 400)
	hostSem := make(chan struct{}, 64)
	var found atomic.Int32
	var checked atomic.Int32
	total := len(ips)
	var mu sync.Mutex
	var live []Host
	var wg sync.WaitGroup
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(ip net.IP) {
			defer wg.Done()
			if !take(ctx, hostSem) {
				return
			}
			defer give(hostSem)
			h, ok := sweep(ctx, ip, dialSem, sink, &found)
			n := int(checked.Add(1))
			sink.Push(Update{Phase: "discover", Done: n, Total: total, Found: int(found.Load())})
			if !ok || ctx.Err() != nil {
				return
			}
			mu.Lock()
			live = append(live, h)
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	if ctx.Err() != nil {
		sink.Push(Update{Phase: "stopped", Found: int(found.Load())})
		return
	}
	if len(live) == 0 {
		sink.Push(Update{Phase: "done"})
		return
	}
	n := len(live)
	var detailed atomic.Int32
	sink.Push(Update{Phase: "detail", Done: 0, Total: n, Found: n})
	var eg sync.WaitGroup
	for _, h := range live {
		eg.Add(1)
		go func(h Host) {
			defer eg.Done()
			if ctx.Err() != nil {
				return
			}
			enrich(ctx, h, dialSem, sink, n)
			d := int(detailed.Add(1))
			sink.Push(Update{Phase: "detail", Done: d, Total: n, Found: n})
		}(h)
	}
	eg.Wait()
	if ctx.Err() != nil {
		sink.Push(Update{Phase: "stopped", Found: n})
		return
	}
	sink.Push(Update{Phase: "done", Found: n})
}

func sweep(ctx context.Context, ip net.IP, sem chan struct{}, sink *Bus, found *atomic.Int32) (Host, bool) {
	h := Host{IP: ip.String()}
	hits := make(chan probeHit, len(discoveryPorts)+1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r := pingHost(ctx, ip)
		if r.Up {
			hits <- probeHit{up: true, os: osFromTTL(r.TTL)}
		}
	}()
	for _, port := range discoveryPorts {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			p, osHint, ok := grabPort(ctx, h.IP, port, 250*time.Millisecond, sem)
			if ok {
				hits <- probeHit{up: true, port: p, os: osHint}
			}
		}(port)
	}
	go func() {
		wg.Wait()
		close(hits)
	}()

	up := false
	emitted := false
	for hit := range hits {
		if hit.up {
			up = true
		}
		if hit.port.Number != 0 {
			h.Ports = append(h.Ports, hit.port)
			sortPorts(h.Ports)
		}
		h.OS = preferOS(h.OS, hit.os)
		if up && !emitted {
			emitted = true
			pushHost(sink, "discover", h, int(found.Add(1)))
		}
	}
	if !up {
		return h, false
	}
	h.OS = preferOS(h.OS, osFromPorts(h.Ports))
	n := int(found.Load())
	if !emitted {
		n = int(found.Add(1))
	}
	pushHost(sink, "discover", h, n)
	return h, true
}

type probeHit struct {
	up   bool
	port Port
	os   string
}

func enrich(ctx context.Context, h Host, sem chan struct{}, sink *Bus, found int) {
	var mu sync.Mutex
	emit := func() {
		mu.Lock()
		cp := h.clone()
		mu.Unlock()
		pushHost(sink, "detail", cp, found)
	}
	known := map[int]bool{}
	for _, p := range h.Ports {
		known[p.Number] = true
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		macCh := make(chan string, 1)
		go func() { macCh <- macHost(net.ParseIP(h.IP)) }()
		name, osName, uptime := namesHost(ctx, h.IP)
		var mac string
		select {
		case mac = <-macCh:
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
		mu.Lock()
		changed := false
		if name != "" && h.Name == "" {
			h.Name = name
			changed = true
		}
		if uptime != "" && h.Uptime == "" {
			h.Uptime = uptime
			changed = true
		}
		if mac != "" && h.MAC == "" {
			h.MAC = mac
			changed = true
		}
		before := h.OS
		h.OS = preferOS(h.OS, osName)
		if h.OS != before {
			changed = true
		}
		mu.Unlock()
		if changed {
			emit()
		}
	}()

	for _, port := range detailPorts {
		if known[port] {
			continue
		}
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			p, osHint, ok := grabPort(ctx, h.IP, port, 300*time.Millisecond, sem)
			if !ok {
				return
			}
			mu.Lock()
			h.Ports = append(h.Ports, p)
			sortPorts(h.Ports)
			h.OS = preferOS(h.OS, osHint)
			h.OS = preferOS(h.OS, osFromPorts(h.Ports))
			mu.Unlock()
			emit()
		}(port)
	}
	wg.Wait()
}

func grabPort(ctx context.Context, ip string, port int, timeout time.Duration, sem chan struct{}) (Port, string, bool) {
	if !take(ctx, sem) {
		return Port{}, "", false
	}
	defer give(sem)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialHost(cctx, ip, port, timeout)
	if err != nil {
		return Port{}, "", false
	}
	defer conn.Close()
	svc, detail, osHint := identify(ip, port, conn)
	if svc == "" {
		svc = serviceName(port)
	}
	return Port{Number: port, Service: svc, Detail: detail}, osHint, true
}

func pushHost(sink *Bus, phase string, h Host, found int) {
	cp := new(Host)
	*cp = h.clone()
	sink.Push(Update{Phase: phase, Host: cp, Found: found})
}

func sortPorts(p []Port) {
	sort.Slice(p, func(i, j int) bool { return p[i].Number < p[j].Number })
}

func take(ctx context.Context, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func give(sem chan struct{}) { <-sem }
