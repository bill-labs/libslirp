// SPDX-License-Identifier: GPL-3.0-or-later
//go:build cgo && (linux || darwin) && !android && !ios

// Package slirp provides a userspace Ethernet link.
package slirp

// #cgo pkg-config: glib-2.0
// #cgo CFLAGS: -std=gnu99 -DBUILDING_LIBSLIRP -I${SRCDIR}/../go-headers
// #cgo linux LDFLAGS: -pthread
// #cgo darwin LDFLAGS: -lresolv
// #include <stdlib.h>
// #include "go_link.h"
import "C"

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime/cgo"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Config contains the guest network and optional forwarding rules.
// A zero Network or Network6 disables that address family.
type Config struct {
	Network                  netip.Prefix
	Host, DHCPStart, DNS     netip.Addr
	Network6                 netip.Prefix
	Host6, DNS6              netip.Addr
	Restrict                 bool
	Hostname, Domain         string
	DNSSearch                []string
	TFTP, TFTPName, Bootfile string
	HostForwards             []HostForward
}

type HostForward struct {
	UDP         bool
	Host, Guest netip.AddrPort
}

// Link carries Ethernet frames between the caller and libslirp.
type Link struct {
	fromGuest, toGuest chan []byte
	wake               [2]int
	done, stopped      chan struct{}
	closeOnce          sync.Once
	sendMu             sync.Mutex // protects the wake pipe against concurrent Close
	err                error
}

// Open starts a link for 10.0.2.0/24 with DHCP, gateway 10.0.2.2 and DNS
// 10.0.2.3. Each link owns a separate libslirp instance.
func Open() (*Link, error) {
	return OpenWithConfig(Config{
		Network:   netip.MustParsePrefix("10.0.2.0/24"),
		Host:      netip.MustParseAddr("10.0.2.2"),
		DHCPStart: netip.MustParseAddr("10.0.2.15"),
		DNS:       netip.MustParseAddr("10.0.2.3"),
	})
}

// OpenWithConfig starts a link and installs its forwarding rules before
// processing frames.
func OpenWithConfig(config Config) (*Link, error) {
	nativeConfig, release, err := nativeConfig(config)
	if err != nil {
		return nil, err
	}
	defer release()
	link := &Link{
		fromGuest: make(chan []byte, 64), toGuest: make(chan []byte, 64),
		done: make(chan struct{}), stopped: make(chan struct{}),
	}
	if err := unix.Pipe(link.wake[:]); err != nil {
		return nil, err
	}
	for _, fd := range link.wake {
		unix.CloseOnExec(fd)
		if err := unix.SetNonblock(fd, true); err != nil {
			link.closePipe()
			return nil, err
		}
	}
	handle := cgo.NewHandle(link)
	var native *C.go_slirp
	if status := syscall.Errno(C.go_slirp_open(&native, C.int(link.wake[0]), C.uintptr_t(handle), &nativeConfig)); status != 0 {
		handle.Delete()
		link.closePipe()
		return nil, status
	}
	for _, rule := range config.HostForwards {
		if !config.Network.IsValid() || !rule.Host.Addr().Is4() || !rule.Guest.Addr().Is4() ||
			rule.Host.Port() == 0 || rule.Guest.Port() == 0 {
			err = fmt.Errorf("invalid IPv4 host forwarding rule %s to %s", rule.Host, rule.Guest)
		} else if C.go_slirp_forward(native, nativeBool(rule.UDP), ipv4(rule.Host.Addr()), C.int(rule.Host.Port()),
			ipv4(rule.Guest.Addr()), C.int(rule.Guest.Port())) != 0 {
			err = fmt.Errorf("cannot install host forwarding rule %s to %s", rule.Host, rule.Guest)
		}
		if err != nil {
			C.go_slirp_close(native)
			handle.Delete()
			link.closePipe()
			return nil, err
		}
	}
	go link.run(native, handle)
	return link, nil
}

func nativeBool(enabled bool) C.int {
	if enabled {
		return 1
	}
	return 0
}

func ipv4(addr netip.Addr) C.uint32_t {
	data := addr.As4()
	return C.uint32_t(binary.BigEndian.Uint32(data[:]))
}

func nativeConfig(config Config) (C.go_slirp_config, func(), error) {
	n := C.go_slirp_config{restricted: nativeBool(config.Restrict)}
	if config.Network.IsValid() {
		if !config.Network.Addr().Is4() || !config.Host.Is4() || !config.DHCPStart.Is4() || !config.DNS.Is4() {
			return n, nil, fmt.Errorf("libslirp requires IPv4 network, host, DHCP and DNS addresses")
		}
		n.ipv4 = 1
		n.network = ipv4(config.Network.Masked().Addr())
		n.mask = C.uint32_t(binary.BigEndian.Uint32(net.CIDRMask(config.Network.Bits(), 32)))
		n.host, n.dhcp_start, n.dns = ipv4(config.Host), ipv4(config.DHCPStart), ipv4(config.DNS)
	}
	if config.Network6.IsValid() {
		if !config.Network6.Addr().Is6() || !config.Host6.Is6() || !config.DNS6.Is6() {
			return n, nil, fmt.Errorf("libslirp requires IPv6 network, host and DNS addresses")
		}
		n.ipv6, n.prefix_len = 1, C.uint8_t(config.Network6.Bits())
		for i, b := range config.Network6.Masked().Addr().As16() {
			n.prefix6[i] = C.uint8_t(b)
		}
		for i, b := range config.Host6.As16() {
			n.host6[i] = C.uint8_t(b)
		}
		for i, b := range config.DNS6.As16() {
			n.dns6[i] = C.uint8_t(b)
		}
	}
	var strings []*C.char
	cstring := func(s string) *C.char {
		if s == "" {
			return nil
		}
		p := C.CString(s)
		strings = append(strings, p)
		return p
	}
	n.hostname, n.domain = cstring(config.Hostname), cstring(config.Domain)
	n.tftp, n.tftp_name, n.bootfile = cstring(config.TFTP), cstring(config.TFTPName), cstring(config.Bootfile)
	if len(config.DNSSearch) != 0 {
		n.dnssearch = (**C.char)(C.calloc(C.size_t(len(config.DNSSearch)+1), C.size_t(unsafe.Sizeof(n.hostname))))
		if n.dnssearch == nil {
			for _, s := range strings {
				C.free(unsafe.Pointer(s))
			}
			return n, nil, syscall.ENOMEM
		}
		search := unsafe.Slice(n.dnssearch, len(config.DNSSearch))
		for i, s := range config.DNSSearch {
			search[i] = cstring(s)
		}
	}
	return n, func() {
		for _, s := range strings {
			C.free(unsafe.Pointer(s))
		}
		C.free(unsafe.Pointer(n.dnssearch))
	}, nil
}

func (l *Link) run(native *C.go_slirp, handle cgo.Handle) {
	defer close(l.stopped)
	defer handle.Delete()
	defer C.go_slirp_close(native)
	var wake [64]byte
	for {
		select {
		case <-l.done:
			return
		default:
		}
		_, err := unix.Read(l.wake[0], wake[:])
		if err != nil && err != unix.EAGAIN && err != unix.EINTR {
			l.err = err
			return
		}
		// Process the current batch, then give host sockets and timers a turn.
		for range len(l.fromGuest) {
			frame := <-l.fromGuest
			C.go_slirp_input(native, unsafe.Pointer(&frame[0]), C.int(len(frame)))
		}
		var pending C.int
		if len(l.fromGuest) > 0 {
			pending = 1
		}
		if status := syscall.Errno(C.go_slirp_poll(native, pending)); status != 0 {
			l.err = status
			return
		}
	}
}

//export goSlirpReceive
func goSlirpReceive(handle C.uintptr_t, frame unsafe.Pointer, size C.size_t) C.ssize_t {
	l := cgo.Handle(handle).Value().(*Link)
	if size >= 14 && size <= 1514 && len(l.toGuest) < cap(l.toGuest) {
		l.toGuest <- C.GoBytes(frame, C.int(size))
	}
	// libslirp treats a full receive queue like an Ethernet frame drop.
	return C.ssize_t(size)
}

func (l *Link) Recv(buf []byte) (int, error) {
	select {
	case <-l.done:
		return 0, io.ErrClosedPipe
	case <-l.stopped:
		return 0, io.ErrClosedPipe
	case frame := <-l.toGuest:
		return copy(buf, frame), nil
	}
}

func (l *Link) Send(frame []byte) (int, error) {
	l.sendMu.Lock()
	defer l.sendMu.Unlock()
	select {
	case <-l.done:
		return 0, io.ErrClosedPipe
	case <-l.stopped:
		return 0, io.ErrClosedPipe
	default:
	}
	if len(frame) >= 14 && len(frame) <= 1514 && len(l.fromGuest) < cap(l.fromGuest) {
		l.fromGuest <- append([]byte(nil), frame...)
		if err := l.signal(); err != nil {
			return 0, err
		}
	}
	return len(frame), nil
}

func (l *Link) signal() error {
	for {
		_, err := unix.Write(l.wake[1], []byte{1})
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN {
			return nil // The worker already has a wakeup pending.
		}
		return err
	}
}

func (l *Link) Close() error {
	l.closeOnce.Do(func() {
		l.sendMu.Lock()
		close(l.done)
		_ = l.signal()
		l.sendMu.Unlock()
		<-l.stopped
		l.closePipe()
	})
	return l.err
}

func (l *Link) closePipe() {
	_ = unix.Close(l.wake[0])
	_ = unix.Close(l.wake[1])
}
