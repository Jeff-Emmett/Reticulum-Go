// SPDX-License-Identifier: LicenseRef-Reticulum
// Copyright (c) 2024-2026 Quad4.io

package interfaces

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// SOCKSConfig routes a TCP client interface through a SOCKS5 proxy (RFC 1928),
// typically a local Tor client.
//
// The target host is always handed to the proxy as given: a hostname (including
// a .onion name) goes out as ATYP DOMAINNAME and is resolved BY THE PROXY, never
// by this host. When the proxy is unreachable or refuses, the dial fails; there
// is no fallback to a direct connection.
//
// Username/Password select RFC 1929 authentication. Tor uses the pair only to
// isolate streams onto separate circuits, so it is a label, not a secret. When
// set, only the username/password method is offered: a proxy that would pick
// "no auth" instead is refused, because that would silently drop isolation.
type SOCKSConfig struct {
	Proxy    string // host:port of the SOCKS5 proxy
	Username string
	Password string
}

// Enabled reports whether a proxy is configured.
func (s SOCKSConfig) Enabled() bool { return s.Proxy != "" }

// Validate rejects a configuration that cannot be used as given.
func (s SOCKSConfig) Validate() error {
	if s.Proxy == "" {
		if s.Username != "" || s.Password != "" {
			return errors.New("socks: socks_username/socks_password set without socks_proxy")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(s.Proxy)
	if err != nil {
		return fmt.Errorf("socks: socks_proxy %q: want host:port: %w", s.Proxy, err)
	}
	if host == "" {
		return fmt.Errorf("socks: socks_proxy %q: empty host", s.Proxy)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("socks: socks_proxy %q: bad port", s.Proxy)
	}
	if len(s.Username) > 255 || len(s.Password) > 255 {
		return errors.New("socks: username and password must each be at most 255 bytes")
	}
	// Stricter than RFC 1929, which allows an empty password: a half-set pair
	// is far more likely a config mistake than an intent.
	if (s.Username == "") != (s.Password == "") {
		return errors.New("socks: socks_username and socks_password must be set together")
	}
	return nil
}

const (
	socksVersion5      = 0x05
	socksMethodNone    = 0x00
	socksMethodUserPw  = 0x02
	socksMethodNoMatch = 0xFF
	socksCmdConnect    = 0x01
	socksAtypIPv4      = 0x01
	socksAtypDomain    = 0x03
	socksAtypIPv6      = 0x04
	socksUserPwVersion = 0x01
)

var socksReplyText = map[byte]string{
	0x01: "general failure",
	0x02: "connection not allowed by ruleset",
	0x03: "network unreachable",
	0x04: "host unreachable",
	0x05: "connection refused",
	0x06: "TTL expired",
	0x07: "command not supported",
	0x08: "address type not supported",
}

// socksDialTarget is tcpDialTarget through a SOCKS5 proxy. The config and the
// CONNECT request are checked once here; a bad one fails every attempt and
// never falls back to a direct dial.
func socksDialTarget(s SOCKSConfig, host string, port int) func() (net.Conn, error) {
	req, err := socksPrepare(s, host, port)
	return func() (net.Conn, error) {
		if err != nil {
			return nil, err
		}
		return socksDial(s, req, TCPConnectTimeout)
	}
}

// dialSOCKS5 connects to host:port through the proxy. The only connection it
// opens is the one to s.Proxy.
func dialSOCKS5(s SOCKSConfig, host string, port int, timeout time.Duration) (net.Conn, error) {
	req, err := socksPrepare(s, host, port)
	if err != nil {
		return nil, err
	}
	return socksDial(s, req, timeout)
}

func socksPrepare(s SOCKSConfig, host string, port int) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if !s.Enabled() {
		return nil, errors.New("socks: no proxy configured")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks: bad target port %d", port)
	}
	return socksConnectRequest(host, port)
}

func socksDial(s SOCKSConfig, req []byte, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", s.Proxy, timeout)
	if err != nil {
		return nil, fmt.Errorf("socks: proxy %s: %w", s.Proxy, err)
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	if err := socksHandshake(conn, s, req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socksConnectRequest(host string, port int) ([]byte, error) {
	if host == "" {
		return nil, errors.New("socks: empty target host")
	}
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("socks: target %q: a zoned address cannot go through a proxy", host)
	}
	req := []byte{socksVersion5, socksCmdConnect, 0x00}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			req = append(req, socksAtypIPv4)
		} else {
			req = append(req, socksAtypIPv6)
		}
		req = append(req, ip.AsSlice()...)
	} else {
		if len(host) > 255 {
			return nil, errors.New("socks: target hostname longer than 255 bytes")
		}
		req = append(req, socksAtypDomain, byte(len(host)))
		req = append(req, host...)
	}
	return binary.BigEndian.AppendUint16(req, uint16(port)), nil
}

func socksHandshake(conn net.Conn, s SOCKSConfig, req []byte) error {
	method := byte(socksMethodNone)
	if s.Username != "" {
		method = socksMethodUserPw
	}
	if _, err := conn.Write([]byte{socksVersion5, 0x01, method}); err != nil {
		return fmt.Errorf("socks: greeting: %w", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return fmt.Errorf("socks: greeting reply: %w", err)
	}
	if sel[0] != socksVersion5 {
		return fmt.Errorf("socks: proxy speaks version %d, not 5", sel[0])
	}
	switch {
	case sel[1] == socksMethodNoMatch:
		return errors.New("socks: proxy accepted none of the offered auth methods")
	case sel[1] != method:
		return fmt.Errorf("socks: proxy chose auth method %#x, offered only %#x", sel[1], method)
	}

	if method == socksMethodUserPw {
		auth := []byte{socksUserPwVersion, byte(len(s.Username))}
		auth = append(auth, s.Username...)
		auth = append(auth, byte(len(s.Password)))
		auth = append(auth, s.Password...)
		if _, err := conn.Write(auth); err != nil {
			return fmt.Errorf("socks: auth: %w", err)
		}
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil {
			return fmt.Errorf("socks: auth reply: %w", err)
		}
		if ar[0] != socksUserPwVersion || ar[1] != 0x00 {
			return errors.New("socks: proxy rejected the username/password")
		}
	}

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks: connect request: %w", err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks: connect reply: %w", err)
	}
	if hdr[0] != socksVersion5 {
		return fmt.Errorf("socks: connect reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		txt := socksReplyText[hdr[1]]
		if txt == "" {
			txt = "unknown error"
		}
		return fmt.Errorf("socks: proxy could not connect: %s (%#x)", txt, hdr[1])
	}
	var skip int
	switch hdr[3] {
	case socksAtypIPv4:
		skip = 4
	case socksAtypIPv6:
		skip = 16
	case socksAtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fmt.Errorf("socks: connect reply: %w", err)
		}
		skip = int(l[0])
	default:
		return fmt.Errorf("socks: connect reply address type %#x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip+2)); err != nil {
		return fmt.Errorf("socks: connect reply: %w", err)
	}
	return nil
}
