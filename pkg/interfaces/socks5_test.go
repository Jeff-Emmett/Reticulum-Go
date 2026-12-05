// SPDX-License-Identifier: LicenseRef-Reticulum
// Copyright (c) 2024-2026 Quad4.io

package interfaces

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.quad4.io/reticulum/Reticulum-Go/pkg/common"
)

// socksRequest is what the fake proxy saw for one CONNECT.
type socksRequest struct {
	methods []byte
	user    string
	pass    string
	atyp    byte
	host    string
	port    int
}

// fakeSOCKS5 is an in-process SOCKS5 server. Names in resolve are the only
// hostnames it can reach, which is how the tests show that resolution happened
// at the proxy: none of those names resolve on this host.
type fakeSOCKS5 struct {
	t        *testing.T
	ln       net.Listener
	resolve  map[string]string // hostname -> 127.0.0.1:port
	forceSel int               // >=0: reply with this method regardless of the offer
	reply    byte              // CONNECT reply code
	mu       sync.Mutex
	reqs     []socksRequest
}

func newFakeSOCKS5(t *testing.T) *fakeSOCKS5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSOCKS5{t: t, ln: ln, resolve: map[string]string{}, forceSel: -1}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSOCKS5) addr() string { return f.ln.Addr().String() }

func (f *fakeSOCKS5) requests() []socksRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]socksRequest(nil), f.reqs...)
}

func (f *fakeSOCKS5) serve(c net.Conn) {
	defer c.Close()
	var r socksRequest
	recorded := false
	record := func() {
		if !recorded {
			recorded = true
			f.mu.Lock()
			f.reqs = append(f.reqs, r)
			f.mu.Unlock()
		}
	}
	defer record()
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 5 {
		return
	}
	r.methods = make([]byte, h[1])
	if _, err := io.ReadFull(c, r.methods); err != nil {
		return
	}
	sel := byte(0xFF)
	for _, m := range r.methods {
		if m == 0x02 || (m == 0x00 && sel == 0xFF) {
			sel = m
		}
	}
	if f.forceSel >= 0 {
		sel = byte(f.forceSel)
	}
	_, _ = c.Write([]byte{5, sel})
	if sel == 0xFF {
		return
	}
	if sel == 0x02 {
		var v [2]byte
		if _, err := io.ReadFull(c, v[:]); err != nil {
			return
		}
		u := make([]byte, v[1])
		_, _ = io.ReadFull(c, u)
		var pl [1]byte
		_, _ = io.ReadFull(c, pl[:])
		p := make([]byte, pl[0])
		_, _ = io.ReadFull(c, p)
		r.user, r.pass = string(u), string(p)
		_, _ = c.Write([]byte{1, 0})
	}
	var rq [4]byte
	if _, err := io.ReadFull(c, rq[:]); err != nil {
		return
	}
	r.atyp = rq[3]
	switch rq[3] {
	case 0x01:
		b := make([]byte, 4)
		_, _ = io.ReadFull(c, b)
		r.host = net.IP(b).String()
	case 0x04:
		b := make([]byte, 16)
		_, _ = io.ReadFull(c, b)
		r.host = net.IP(b).String()
	case 0x03:
		var l [1]byte
		_, _ = io.ReadFull(c, l[:])
		b := make([]byte, l[0])
		_, _ = io.ReadFull(c, b)
		r.host = string(b)
	}
	var pb [2]byte
	_, _ = io.ReadFull(c, pb[:])
	r.port = int(binary.BigEndian.Uint16(pb[:]))
	record() // what the client asked for, before any upstream dial

	if f.reply != 0 {
		_, _ = c.Write([]byte{5, f.reply, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	dest := f.resolve[r.host]
	if dest == "" && r.atyp != 0x03 {
		dest = net.JoinHostPort(r.host, strconv.Itoa(r.port))
	}
	up, err := net.Dial("tcp", dest)
	if err != nil {
		_, _ = c.Write([]byte{5, 0x04, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	// Reply with a DOMAINNAME bound address to exercise that parse path.
	_, _ = c.Write([]byte{5, 0, 0, 3, 4, 'b', 'n', 'd', 'x', 0x12, 0x34})
	go func() { _, _ = io.Copy(up, c) }()
	_, _ = io.Copy(c, up)
}

// countingTarget accepts connections, counts them, and echoes.
func countingTarget(t *testing.T) (net.Listener, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln, &n
}

func portOf(ln net.Listener) int { return ln.Addr().(*net.TCPAddr).Port }

func TestSOCKS5HostnameResolvedByProxy(t *testing.T) {
	target, accepts := countingTarget(t)
	p := newFakeSOCKS5(t)
	// .invalid never resolves (RFC 6761): only the proxy can map it.
	p.resolve["hub.example.invalid"] = target.Addr().String()

	conn, err := dialSOCKS5(SOCKSConfig{Proxy: p.addr()}, "hub.example.invalid", 4242, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo through proxy: %q %v", buf, err)
	}
	reqs := p.requests()
	if len(reqs) != 1 || reqs[0].atyp != 0x03 || reqs[0].host != "hub.example.invalid" || reqs[0].port != 4242 {
		t.Fatalf("proxy saw %+v; want one DOMAINNAME request for hub.example.invalid:4242", reqs)
	}
	if string(reqs[0].methods) != "\x00" {
		t.Fatalf("offered methods %x; want only no-auth", reqs[0].methods)
	}
	if accepts.Load() != 1 {
		t.Fatalf("target accepts %d; want 1 (via the proxy)", accepts.Load())
	}
}

func TestSOCKS5OnionNameGoesToProxyVerbatim(t *testing.T) {
	p := newFakeSOCKS5(t)
	onion := strings.Repeat("a", 56) + ".onion"
	_, err := dialSOCKS5(SOCKSConfig{Proxy: p.addr()}, onion, 4965, 2*time.Second)
	if err == nil {
		t.Fatal("fake proxy cannot reach an onion; dial should report host unreachable")
	}
	if !strings.Contains(err.Error(), "host unreachable") {
		t.Fatalf("error %v; want the proxy's host-unreachable reply", err)
	}
	reqs := p.requests()
	if len(reqs) != 1 || reqs[0].atyp != 0x03 || reqs[0].host != onion {
		t.Fatalf("proxy saw %+v", reqs)
	}
}

func TestSOCKS5IPLiteralsUseAddressTypes(t *testing.T) {
	target, _ := countingTarget(t)
	p := newFakeSOCKS5(t)
	conn, err := dialSOCKS5(SOCKSConfig{Proxy: p.addr()}, "127.0.0.1", portOf(target), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if r := p.requests(); len(r) != 1 || r[0].atyp != 0x01 || r[0].host != "127.0.0.1" {
		t.Fatalf("proxy saw %+v; want ATYP IPv4", r)
	}
	req, err := socksConnectRequest("2001:db8::1", 80)
	if err != nil || req[3] != 0x04 || len(req) != 4+16+2 {
		t.Fatalf("ipv6 request %x %v", req, err)
	}
}

func TestSOCKS5UsernamePasswordIsolation(t *testing.T) {
	target, _ := countingTarget(t)
	p := newFakeSOCKS5(t)
	p.resolve["hub.invalid"] = target.Addr().String()
	for _, user := range []string{"identity-a", "identity-b"} {
		c, err := dialSOCKS5(SOCKSConfig{Proxy: p.addr(), Username: user, Password: "x"}, "hub.invalid", 1, 2*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", user, err)
		}
		c.Close()
	}
	reqs := p.requests()
	if len(reqs) != 2 {
		t.Fatalf("requests %d", len(reqs))
	}
	for i, want := range []string{"identity-a", "identity-b"} {
		if reqs[i].user != want || reqs[i].pass != "x" {
			t.Fatalf("request %d user %q pass %q", i, reqs[i].user, reqs[i].pass)
		}
		if string(reqs[i].methods) != "\x02" {
			t.Fatalf("offered %x; with credentials only user/pass may be offered", reqs[i].methods)
		}
	}
}

func TestSOCKS5RefusesDowngradeToNoAuth(t *testing.T) {
	target, accepts := countingTarget(t)
	p := newFakeSOCKS5(t)
	p.resolve["hub.invalid"] = target.Addr().String()
	p.forceSel = 0x00
	_, err := dialSOCKS5(SOCKSConfig{Proxy: p.addr(), Username: "a", Password: "b"}, "hub.invalid", 1, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "auth method") {
		t.Fatalf("err %v; want refusal of the no-auth downgrade", err)
	}
	if accepts.Load() != 0 {
		t.Fatal("target reached despite refused downgrade")
	}
}

func TestSOCKS5ProxyRefusalIsAnError(t *testing.T) {
	p := newFakeSOCKS5(t)
	p.reply = 0x05
	_, err := dialSOCKS5(SOCKSConfig{Proxy: p.addr()}, "hub.invalid", 1, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err %v", err)
	}
}

func TestSOCKSConfigValidate(t *testing.T) {
	bad := []SOCKSConfig{
		{Username: "u", Password: "p"},
		{Proxy: "127.0.0.1"},
		{Proxy: ":9050"},
		{Proxy: "127.0.0.1:0"},
		{Proxy: "127.0.0.1:9050", Username: "u"},
		{Proxy: "127.0.0.1:9050", Username: strings.Repeat("u", 256), Password: "p"},
	}
	for _, c := range bad {
		if c.Validate() == nil {
			t.Errorf("%+v validated", c)
		}
	}
	if _, err := socksConnectRequest("fe80::1%eth0", 80); err == nil {
		t.Error("zoned address accepted")
	}
	for _, typ := range []string{"BackboneClientInterface", "UDPInterface", "I2PInterface"} {
		cfg := &common.InterfaceConfig{Type: typ, TargetHost: "127.0.0.1", TargetPort: 1, SOCKSProxy: "127.0.0.1:9050"}
		if _, err := NewFromConfig("x", cfg); err == nil || !strings.Contains(err.Error(), "socks_proxy") {
			t.Errorf("%s with socks_proxy: err %v; want refusal", typ, err)
		}
	}
	if _, err := NewTCPClientInterfaceViaSOCKS("x", "hub.invalid", 1, false, false, false, 0, SOCKSConfig{Proxy: "nope"}); err == nil {
		t.Fatal("constructor accepted a malformed proxy")
	}
}

// Proxy down: the interface keeps trying the proxy and never dials the target.
func TestTCPClientViaSOCKSProxyDownFailsClosed(t *testing.T) {
	target, accepts := countingTarget(t)
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()

	cfg := &common.InterfaceConfig{
		Type:           "TCPClientInterface",
		Enabled:        true,
		TargetHost:     "127.0.0.1",
		TargetPort:     portOf(target),
		MaxReconnTries: 2,
		SOCKSProxy:     deadAddr,
	}
	iface, err := NewFromConfig("socks-down", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = iface.Stop() }()
	time.Sleep(1500 * time.Millisecond)
	if iface.IsOnline() {
		t.Fatal("online with the proxy down")
	}
	if n := accepts.Load(); n != 0 {
		t.Fatalf("target saw %d direct connection(s); want 0", n)
	}
}

// Positive control for the test above: same target, a live proxy, the
// interface comes online and the target sees exactly the proxied connection.
func TestTCPClientViaSOCKSConnects(t *testing.T) {
	target, accepts := countingTarget(t)
	p := newFakeSOCKS5(t)
	p.resolve["hub.example.invalid"] = target.Addr().String()
	cfg := &common.InterfaceConfig{
		Type:       "TCPClientInterface",
		Enabled:    true,
		TargetHost: "hub.example.invalid",
		TargetPort: 4242,
		SOCKSProxy: p.addr(),
	}
	iface, err := NewFromConfig("socks-up", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = iface.Stop() }()
	deadline := time.Now().Add(3 * time.Second)
	for !iface.IsOnline() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !iface.IsOnline() {
		t.Fatal("not online through a live proxy")
	}
	if n := accepts.Load(); n != 1 {
		t.Fatalf("target accepts %d; want 1", n)
	}
	if r := p.requests(); len(r) != 1 || r[0].atyp != 0x03 || r[0].host != "hub.example.invalid" {
		t.Fatalf("proxy saw %+v", r)
	}
}
