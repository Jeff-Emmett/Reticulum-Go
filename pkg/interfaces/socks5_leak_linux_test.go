// SPDX-License-Identifier: LicenseRef-Reticulum
// Copyright (c) 2024-2026 Quad4.io

//go:build linux

package interfaces

import (
	"encoding/binary"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Leak capture for the SOCKS5 dialer. It runs only inside a throwaway network
// namespace whose sole interface is lo and whose resolver points at 127.0.0.53,
// so every packet the dialer could emit (DNS or a SYN to the target) crosses lo
// and the AF_PACKET capture below sees it. scripts/socks-leak-capture.sh sets
// that up without root (unshare -rnm).
//
// The direct-dial phase is the positive control: the same capture, filter and
// duration must see the DNS query and the SYN, or the clean result of the
// SOCKS phase proves nothing.

const (
	leakTargetName = "hub.leakprobe.example"
	leakTargetIP   = "127.0.0.2"
	leakTargetPort = 4242
)

type leakCounts struct {
	dns      atomic.Int32 // UDP or TCP to port 53
	synToTgt atomic.Int32 // TCP SYN to leakTargetPort
	synAny   atomic.Int32 // any TCP SYN (instrument check)
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// captureLo counts packets on lo until stop is closed.
func captureLo(t *testing.T, c *leakCounts, stop <-chan struct{}) *sync.WaitGroup {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		t.Fatalf("AF_PACKET socket (needs CAP_NET_RAW in this netns): %v", err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: lo.Index}); err != nil {
		t.Fatal(err)
	}
	tv := syscall.NsecToTimeval(int64(50 * time.Millisecond))
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer syscall.Close(fd)
		buf := make([]byte, 65536)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil || n < 14 {
				continue
			}
			classifyFrame(buf[:n], c)
		}
	}()
	return &wg
}

func classifyFrame(f []byte, c *leakCounts) {
	eth := binary.BigEndian.Uint16(f[12:14])
	p := f[14:]
	var proto byte
	var l4 []byte
	switch eth {
	case 0x0800:
		if len(p) < 20 {
			return
		}
		ihl := int(p[0]&0x0f) * 4
		if len(p) < ihl+4 {
			return
		}
		proto, l4 = p[9], p[ihl:]
	case 0x86DD:
		if len(p) < 44 {
			return
		}
		proto, l4 = p[6], p[40:]
	default:
		return
	}
	if proto != 6 && proto != 17 {
		return
	}
	dport := binary.BigEndian.Uint16(l4[2:4])
	if dport == 53 {
		c.dns.Add(1)
	}
	if proto == 6 && len(l4) >= 14 {
		flags := l4[13]
		if flags&0x02 != 0 && flags&0x10 == 0 { // SYN, not SYN-ACK
			c.synAny.Add(1)
			if dport == leakTargetPort {
				c.synToTgt.Add(1)
			}
		}
	}
}

func runLeakPhase(t *testing.T, dial func(host string)) *leakCounts {
	t.Helper()
	c := &leakCounts{}
	stop := make(chan struct{})
	wg := captureLo(t, c, stop)
	time.Sleep(100 * time.Millisecond)
	dial(leakTargetName)
	dial(leakTargetIP)
	time.Sleep(500 * time.Millisecond)
	close(stop)
	wg.Wait()
	return c
}

func TestSOCKS5LeakCapture(t *testing.T) {
	if os.Getenv("RNS_SOCKS_LEAK_NETNS") != "1" {
		t.Skip("runs only inside the namespace scripts/socks-leak-capture.sh builds")
	}
	// A proxy that answers every CONNECT with "host unreachable" and never
	// dials: any SYN to the target port can only have come from the client.
	p := newFakeSOCKS5(t)
	p.reply = 0x04
	viaSOCKS := runLeakPhase(t, func(host string) {
		if c, err := dialSOCKS5(SOCKSConfig{Proxy: p.addr()}, host, leakTargetPort, 2*time.Second); err == nil {
			c.Close()
		}
	})
	direct := runLeakPhase(t, func(host string) {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(host, "4242"), 2*time.Second); err == nil {
			c.Close()
		}
	})
	t.Logf("socks:  dns=%d syn->target=%d syn(any)=%d proxy-requests=%d",
		viaSOCKS.dns.Load(), viaSOCKS.synToTgt.Load(), viaSOCKS.synAny.Load(), len(p.requests()))
	t.Logf("direct: dns=%d syn->target=%d syn(any)=%d",
		direct.dns.Load(), direct.synToTgt.Load(), direct.synAny.Load())

	// Positive control first: the instrument must see both kinds of leak.
	if direct.dns.Load() == 0 || direct.synToTgt.Load() == 0 {
		t.Fatal("positive control failed: the capture did not see the direct DNS query and SYN, so a clean SOCKS run proves nothing")
	}
	if viaSOCKS.synAny.Load() == 0 || len(p.requests()) != 2 {
		t.Fatal("SOCKS phase did not reach the proxy; nothing was exercised")
	}
	if viaSOCKS.dns.Load() != 0 {
		t.Fatalf("SOCKS phase leaked %d DNS packet(s)", viaSOCKS.dns.Load())
	}
	if viaSOCKS.synToTgt.Load() != 0 {
		t.Fatalf("SOCKS phase sent %d SYN(s) to the target", viaSOCKS.synToTgt.Load())
	}
}
